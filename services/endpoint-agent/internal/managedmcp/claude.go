// Package managedmcp normalizes metadata from managed MCP client hooks.
package managedmcp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/inventoryreport"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

const MaxHookBytes = 256 << 10

var errPolicy = errors.New("invalid managed MCP policy revision")
var claudeAlias = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type Call struct {
	ID          string
	Tool        string
	Phase       string
	Outcome     string
	ServerAlias string
}

func Normalize(raw []byte, key ed25519.PrivateKey, adapter string) (Call, bool) {
	var fields map[string]json.RawMessage
	if len(key) != ed25519.PrivateKeySize || len(raw) > MaxHookBytes || !inventoryreport.UniqueJSON(raw) || json.Unmarshal(raw, &fields) != nil {
		return Call{}, false
	}
	var event, session, id, tool string
	for name, value := range map[string]*string{
		"hook_event_name": &event,
		"session_id":      &session,
		"tool_use_id":     &id,
		"tool_name":       &tool,
	} {
		if json.Unmarshal(fields[name], value) != nil {
			return Call{}, false
		}
	}
	if !endpointprotocol.Label.MatchString(session) || !endpointprotocol.Label.MatchString(id) || !endpointprotocol.ValidMCPTool(tool) || !endpointprotocol.ValidMCPAdapter(endpointprotocol.MCPClientClaudeCode, adapter) {
		return Call{}, false
	}

	call := Call{ID: inventoryreport.OpaqueID(key.Seed(), "managed-claude-mcp-call-v1", adapter, session, id), Tool: tool}
	switch event {
	case "PreToolUse":
		call.Phase, call.Outcome = "pre", "attempted"
	case "PostToolUse":
		call.Phase, call.Outcome = "post", postOutcome(fields["tool_response"])
	case "PostToolUseFailure":
		call.Phase, call.Outcome = "post", "client_error"
		switch string(bytes.TrimSpace(fields["is_interrupt"])) {
		case "", "false":
		case "true":
			call.Outcome = "outcome_unknown"
		default:
			return Call{}, false
		}
	default:
		return Call{}, false
	}
	var server struct {
		Name    string `json:"name"`
		Source  string `json:"source"`
		BuiltIn bool   `json:"built_in,omitempty"`
	}
	if endpointprotocol.StrictPolicyJSON(fields["mcp_server"], &server) && claudeAlias.MatchString(server.Name) && strings.HasPrefix(tool, "mcp__"+server.Name+"__") {
		switch server.Source {
		case "user", "project", "local", "managed", "plugin", "sdk", "dynamic", "enterprise", "claudeai", "agent":
			call.ServerAlias = server.Name
		}
	}
	return call, true
}

func postOutcome(response json.RawMessage) string {
	response = bytes.TrimSpace(response)
	if len(response) == 0 {
		return "outcome_unknown"
	}
	switch response[0] {
	case '[':
		return "completed"
	case '{':
		var fields map[string]json.RawMessage
		if json.Unmarshal(response, &fields) == nil {
			switch string(bytes.TrimSpace(fields["isError"])) {
			case "true":
				return "client_error"
			case "false":
				return "completed"
			case "":
				if bytes.HasPrefix(bytes.TrimSpace(fields["content"]), []byte("[")) {
					return "completed"
				}
			}
		}
	case '"':
		// The pinned Claude release also emits a regular post callback for
		// MCP errors, using this prefix instead of a structured success result.
		if bytes.HasPrefix(response, []byte(`"Error: `)) {
			return "client_error"
		}
	}
	return "outcome_unknown"
}

func (c Call) Sign(key ed25519.PrivateKey, binding endpointprotocol.Binding, adapter string, now time.Time, outcome string, revision uint64) (endpointprotocol.Signed, error) {
	source := "unknown"
	if c.ServerAlias != "" {
		source = "client_reported"
	}
	return Sign(key, endpointprotocol.MCPEvent{
		Audience: endpointprotocol.MCPEventAudience, Binding: binding, Client: endpointprotocol.MCPClientClaudeCode,
		Adapter: adapter, CallID: c.ID, EventID: endpointprotocol.MCPStageID(c.ID, c.Phase), Tool: c.Tool,
		ServerAlias: c.ServerAlias, SourceClass: source, Transport: "unknown", ObservedAt: now, Phase: c.Phase,
		Outcome: outcome, PolicyRevision: revision,
	})
}

func Sign(key ed25519.PrivateKey, value any) (endpointprotocol.Signed, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return endpointprotocol.Signed{}, err
	}
	return endpointprotocol.Signed{Payload: payload, Signature: ed25519.Sign(key, payload)}, nil
}

// Evaluate returns the revision of the currently verified policy and its exact-name decision.
func Evaluate(bundle endpointprotocol.Signed, issuer ed25519.PublicKey, binding endpointprotocol.Binding, now time.Time, adapter, tool string) (revision uint64, outcome string) {
	policy, ok := bundle.MCPPolicyFor(issuer, binding, now)
	if !ok {
		return 0, "attempted"
	}
	return policy.Revision, policy.Decision(endpointprotocol.MCPClientClaudeCode, adapter, tool)
}

// Admit checks signature, binding, lifetime, and a durable per-audience high-water mark.
// Redelivery of the current envelope leaves the original acknowledgment untouched.
func Admit(current, candidate endpointprotocol.Signed, issuer ed25519.PublicKey, binding endpointprotocol.Binding, now time.Time) (endpointprotocol.MCPAck, bool, error) {
	policy, ok := candidate.AuthenticatedMCPPolicyFor(issuer, binding, now)
	if !ok || !policy.ExpiresAt.After(now) {
		return endpointprotocol.MCPAck{}, false, errPolicy
	}
	if len(current.Payload) > 0 {
		previous, valid := current.AuthenticatedMCPPolicyFor(issuer, binding, now)
		if !valid || previous.Revision > policy.Revision || previous.Revision == policy.Revision && !bytes.Equal(current.Payload, candidate.Payload) {
			return endpointprotocol.MCPAck{}, false, errPolicy
		}
		if previous.Revision == policy.Revision {
			return endpointprotocol.MCPAck{}, false, nil
		}
	}
	return endpointprotocol.MCPAck{Audience: endpointprotocol.MCPAckAudience, Binding: binding, Revision: policy.Revision, Digest: endpointprotocol.MCPPayloadDigest(candidate.Payload), ObservedAt: now}, true, nil
}
