package endpointprotocol

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"regexp"
	"time"
)

const (
	MCPEventAudience     = "zasp.endpoint-mcp-usage.v1"
	MCPPolicyAudience    = "zasp.endpoint-mcp-policy.v1"
	MCPAckAudience       = "zasp.endpoint-mcp-policy-ack.v1"
	MCPClientClaudeCode  = "claude_code"
	MCPAdapterMacOS      = "macos_claude_mcp"
	MCPAdapterWindows    = "windows_claude_mcp"
	MCPAdapterSimulation = "linux_claude_mcp_simulation"
	MCPEventMaxAge       = 7 * 24 * time.Hour
	MCPEventMaxBytes     = 4 << 10
	MCPRequestMaxBytes   = 96 << 10
	MCPBatchMaxEvents    = 16
)

var exactMCPTool = regexp.MustCompile(`^mcp__[A-Za-z0-9_-]{1,64}__[A-Za-z0-9_-]{1,80}$`)
var boundedMCPAlias = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

type MCPEvent struct {
	Audience       string    `json:"audience"`
	Binding        Binding   `json:"binding"`
	Client         string    `json:"client"`
	Adapter        string    `json:"adapter"`
	EventID        string    `json:"event_id"`
	CallID         string    `json:"call_id,omitempty"`
	Tool           string    `json:"tool_name"`
	ServerAlias    string    `json:"server_alias,omitempty"`
	SourceClass    string    `json:"source_class"`
	Transport      string    `json:"transport"`
	ObservedAt     time.Time `json:"observed_at"`
	Phase          string    `json:"stage"`
	Outcome        string    `json:"outcome,omitempty"`
	PolicyRevision uint64    `json:"bundle_revision,omitempty"`
}

type MCPSelector struct {
	Client  string `json:"client"`
	Adapter string `json:"adapter"`
	Tool    string `json:"tool"`
	Mode    string `json:"mode"`
}

type MCPPolicy struct {
	Audience       string        `json:"audience"`
	Binding        Binding       `json:"binding"`
	Revision       uint64        `json:"revision"`
	IntentRevision uint64        `json:"intent_revision"`
	IssuedAt       time.Time     `json:"issued_at"`
	ExpiresAt      time.Time     `json:"expires_at"`
	Rules          []MCPSelector `json:"rules"`
}

type MCPAck struct {
	Audience   string    `json:"audience"`
	Binding    Binding   `json:"binding"`
	Revision   uint64    `json:"revision"`
	Digest     string    `json:"digest"`
	ObservedAt time.Time `json:"observed_at"`
}

// MCPHealth reports adapter coverage independently of a bundle acknowledgment.
type MCPHealth struct {
	Client         string `json:"client"`
	Adapter        string `json:"adapter"`
	Status         string `json:"client_status"`
	PolicyRevision uint64 `json:"bundle_revision"`
	Queued         int    `json:"queued_events"`
	Gaps           uint64 `json:"dropped_events"`
}

func (health MCPHealth) Valid() bool {
	if !ValidMCPAdapter(health.Client, health.Adapter) || health.Queued < 0 || health.Queued > 256 ||
		health.Gaps > 1<<53 || health.PolicyRevision > 1<<53 {
		return false
	}
	switch health.Status {
	case "client_pending", "unsupported":
		return health.PolicyRevision == 0
	case "active", "degraded", "policy_expired":
		return true
	default:
		return false
	}
}

func ValidMCPTool(tool string) bool {
	return exactMCPTool.MatchString(tool)
}

func ValidMCPAdapter(client, adapter string) bool {
	return client == MCPClientClaudeCode && (adapter == MCPAdapterMacOS || adapter == MCPAdapterWindows || adapter == MCPAdapterSimulation)
}

func (selector MCPSelector) Valid() bool {
	return ValidMCPAdapter(selector.Client, selector.Adapter) && ValidMCPTool(selector.Tool) && (selector.Mode == "monitor" || selector.Mode == "enforce")
}

func (policy MCPPolicy) Decision(client, adapter, tool string) string {
	for _, rule := range policy.Rules {
		if rule.Client == client && rule.Adapter == adapter && rule.Tool == tool {
			if rule.Mode == "enforce" {
				return "blocked"
			}
			return "would_block"
		}
	}
	return "attempted"
}

func (policy MCPPolicy) Blocks(client, adapter, tool string) bool {
	return policy.Decision(client, adapter, tool) == "blocked"
}

func MCPPayloadDigest(payload []byte) string {
	return digest(payload)
}

// The input call ID is already a device-keyed, versioned opaque tag.
func MCPStageID(callID, stage string) string {
	return digest([]byte("zasp.endpoint-mcp-stage.v1\x00" + callID + "\x00" + stage))
}

func (s Signed) authenticatedMCP(key []byte, out any) bool {
	return len(key) == ed25519.PublicKeySize && len(s.Payload) > 0 && len(s.Payload) <= 32<<10 &&
		ed25519.Verify(key, s.Payload, s.Signature) && StrictPolicyJSON(s.Payload, out)
}

func (s Signed) AuthenticatedMCPEventFor(key []byte, binding Binding, now time.Time) (MCPEvent, bool) {
	var event MCPEvent
	if len(s.Payload) > MCPEventMaxBytes || !s.authenticatedMCP(key, &event) || event.Audience != MCPEventAudience || event.Binding != binding ||
		!validPretoolBinding(binding) || !ValidMCPAdapter(event.Client, event.Adapter) || !ValidMCPTool(event.Tool) ||
		!Digest.MatchString(event.EventID) || event.ObservedAt.IsZero() || event.ObservedAt.After(now.Add(30*time.Second)) ||
		now.Sub(event.ObservedAt) > MCPEventMaxAge || event.PolicyRevision > 1<<53 ||
		event.ServerAlias != "" && !boundedMCPAlias.MatchString(event.ServerAlias) {
		return event, false
	}
	// Acceptance and deduplication use the same encoding the brokers sign.
	// This also rejects explicit nulls in optional scalar fields.
	canonical, err := json.Marshal(event)
	if err != nil || !bytes.Equal(canonical, s.Payload) {
		return event, false
	}
	switch event.SourceClass {
	case "unknown":
		if event.ServerAlias != "" || event.Transport != "unknown" {
			return event, false
		}
	case "client_reported", "configured":
		switch event.Transport {
		case "unknown", "stdio", "streamable_http", "sse":
		default:
			return event, false
		}
	default:
		return event, false
	}
	if event.Phase == "configured" {
		return event, event.SourceClass == "configured" && event.CallID == "" && event.Outcome == "" && event.PolicyRevision == 0
	}
	if event.SourceClass == "configured" || !Digest.MatchString(event.CallID) || event.EventID != MCPStageID(event.CallID, event.Phase) {
		return event, false
	}
	switch event.Phase {
	case "pre":
		return event, event.Outcome == "attempted" || (event.Outcome == "would_block" || event.Outcome == "blocked") && event.PolicyRevision > 0
	case "post":
		return event, event.PolicyRevision == 0 && (event.Outcome == "completed" || event.Outcome == "client_error" || event.Outcome == "outcome_unknown")
	default:
		return event, false
	}
}

// AuthenticatedMCPPolicyFor preserves the revision of an expired signed policy
// so callers can compare it with the revision of candidate replacements.
func (s Signed) AuthenticatedMCPPolicyFor(key []byte, binding Binding, now time.Time) (MCPPolicy, bool) {
	var policy MCPPolicy
	if !s.authenticatedMCP(key, &policy) || policy.Audience != MCPPolicyAudience || policy.Binding != binding ||
		!validPretoolBinding(binding) || policy.Revision == 0 || policy.Revision > 1<<53 ||
		policy.IntentRevision == 0 || policy.IntentRevision > 1<<53 || policy.IssuedAt.IsZero() ||
		policy.IssuedAt.After(now) || !policy.ExpiresAt.After(policy.IssuedAt) || policy.ExpiresAt.Sub(policy.IssuedAt) > 24*time.Hour ||
		policy.Rules == nil || len(policy.Rules) > 32 {
		return policy, false
	}
	seen := make(map[[3]string]struct{}, len(policy.Rules))
	for _, rule := range policy.Rules {
		selector := [3]string{rule.Client, rule.Adapter, rule.Tool}
		if _, duplicate := seen[selector]; duplicate || !rule.Valid() {
			return policy, false
		}
		seen[selector] = struct{}{}
	}
	return policy, true
}

func (s Signed) MCPPolicyFor(key []byte, binding Binding, now time.Time) (MCPPolicy, bool) {
	policy, ok := s.AuthenticatedMCPPolicyFor(key, binding, now)
	return policy, ok && policy.ExpiresAt.After(now)
}

func (s Signed) AuthenticatedMCPAckFor(key []byte, binding Binding, now time.Time) (MCPAck, bool) {
	var ack MCPAck
	valid := s.authenticatedMCP(key, &ack) && ack.Audience == MCPAckAudience && ack.Binding == binding &&
		validPretoolBinding(binding) && ack.Revision > 0 && ack.Revision <= 1<<53 && Digest.MatchString(ack.Digest) &&
		!ack.ObservedAt.IsZero() && !ack.ObservedAt.After(now.Add(30*time.Second))
	return ack, valid
}
