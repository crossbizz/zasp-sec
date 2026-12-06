package endpointprotocol

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func signedMCP(t *testing.T, v any, key ed25519.PrivateKey) Signed {
	t.Helper()
	payload, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return Signed{Payload: payload, Signature: ed25519.Sign(key, payload)}
}

func TestMCPHealthAllowsPendingWithoutAnyClaimOfProtection(t *testing.T) {
	health := MCPHealth{Client: MCPClientClaudeCode, Adapter: MCPAdapterWindows, Status: "client_pending"}
	if !health.Valid() {
		t.Fatal("missing employee mapping must be reportable as client pending")
	}
	health.PolicyRevision = 3
	if health.Valid() {
		t.Fatal("client pending must not report an applied revision")
	}
	health.Status = "active"
	if !health.Valid() {
		t.Fatal("healthy adapter must be able to report coverage")
	}
	health.Queued = 257
	if health.Valid() {
		t.Fatal("queue count exceeded its bound")
	}
}

func TestMCPEventIsBoundAndDoesNotAssertDestinationEffect(t *testing.T) {
	public, key, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC()
	binding := Binding{Organization: "org", Workspace: "work", Environment: "test", Device: "device", Generation: 1}
	callID := strings.Repeat("b", 64)
	event := MCPEvent{Audience: MCPEventAudience, Binding: binding, Client: MCPClientClaudeCode,
		Adapter: MCPAdapterMacOS, CallID: callID, EventID: MCPStageID(callID, "pre"), Tool: "mcp__server__perform_action",
		SourceClass: "unknown", Transport: "unknown", ObservedAt: now, Phase: "pre", Outcome: "blocked", PolicyRevision: 2}
	k := signedMCP(t, event, key)
	if got, ok := k.AuthenticatedMCPEventFor(public, binding, now); !ok || got != event {
		t.Fatalf("expected authenticated event, got %#v %v", got, ok)
	}
	reject := func(v MCPEvent) {
		t.Helper()
		if _, ok := signedMCP(t, v, key).AuthenticatedMCPEventFor(public, binding, now); ok {
			t.Fatalf("accepted invalid event: %#v", v)
		}
	}
	v := event
	v.Binding.Generation++
	reject(v)
	v = event
	v.PolicyRevision = 0
	reject(v)
	v = event
	v.Outcome = "completed"
	reject(v)
	v = event
	v.EventID = strings.Repeat("a", 64)
	reject(v)
	v = event
	v.ObservedAt = now.Add(-8 * 24 * time.Hour)
	reject(v)
	v = event
	v.EventID, v.Phase, v.Outcome, v.PolicyRevision = MCPStageID(callID, "post"), "post", "completed", 0
	if _, ok := signedMCP(t, v, key).AuthenticatedMCPEventFor(public, binding, now); !ok {
		t.Fatal("expected client's post-completion evidence")
	}
	v.Outcome = "destination_confirmed"
	reject(v)
	payload := append(append([]byte{}, k.Payload[:len(k.Payload)-1]...), []byte(`,"tool_input":{"secret":"discard"}}`)...)
	if _, ok := (Signed{Payload: payload, Signature: ed25519.Sign(key, payload)}).AuthenticatedMCPEventFor(public, binding, now); ok {
		t.Fatal("accepted raw hook data")
	}
	payload = append(append([]byte{}, k.Payload[:len(k.Payload)-1]...), []byte(`,"server_alias":null}`)...)
	if _, ok := (Signed{Payload: payload, Signature: ed25519.Sign(key, payload)}).AuthenticatedMCPEventFor(public, binding, now); ok {
		t.Fatal("accepted an ill-typed optional signed field")
	}
}

func TestMCPPolicyExactSelectorsAndExplicitRollback(t *testing.T) {
	public, key, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC()
	binding := Binding{Organization: "org", Workspace: "work", Environment: "test", Device: "device", Generation: 1}
	policy := MCPPolicy{Audience: MCPPolicyAudience, Binding: binding, Revision: 1, IntentRevision: 1, IssuedAt: now,
		ExpiresAt: now.Add(time.Hour), Rules: []MCPSelector{{Client: MCPClientClaudeCode, Adapter: MCPAdapterMacOS, Tool: "mcp__Server__exact", Mode: "enforce"}}}
	signed := signedMCP(t, policy, key)
	verified, ok := signed.AuthenticatedMCPPolicyFor(public, binding, now)
	if !ok || !verified.Blocks(MCPClientClaudeCode, MCPAdapterMacOS, "mcp__Server__exact") || verified.Blocks(MCPClientClaudeCode, MCPAdapterMacOS, "mcp__server__exact") || verified.Blocks(MCPClientClaudeCode, MCPAdapterWindows, "mcp__Server__exact") {
		t.Fatal("policy did not use an exact client/tool selector")
	}
	monitored := policy.Rules[0]
	monitored.Mode = "monitor"
	for _, rules := range [][]MCPSelector{nil, {{Client: MCPClientClaudeCode, Adapter: MCPAdapterMacOS, Tool: "mcp__Server__*", Mode: "enforce"}}, {policy.Rules[0], monitored}} {
		bad := policy
		bad.Rules = rules
		if _, ok := signedMCP(t, bad, key).AuthenticatedMCPPolicyFor(public, binding, now); ok {
			t.Fatalf("accepted invalid rules: %#v", rules)
		}
	}
	policy.Rules[0] = monitored
	if got, ok := signedMCP(t, policy, key).AuthenticatedMCPPolicyFor(public, binding, now); !ok || got.Decision(MCPClientClaudeCode, MCPAdapterMacOS, "mcp__Server__exact") != "would_block" {
		t.Fatal("monitor did not evaluate to would-block")
	}
	policy.Revision++
	policy.IntentRevision++
	policy.Rules = []MCPSelector{}
	rolledBack := signedMCP(t, policy, key)
	if got, ok := rolledBack.AuthenticatedMCPPolicyFor(public, binding, now); !ok || got.Blocks(MCPClientClaudeCode, MCPAdapterMacOS, "mcp__Server__exact") {
		t.Fatal("explicit signed rollback was not accepted")
	}
	ack := MCPAck{Audience: MCPAckAudience, Binding: binding, Revision: policy.Revision,
		Digest: MCPPayloadDigest(rolledBack.Payload), ObservedAt: now}
	if got, ok := signedMCP(t, ack, key).AuthenticatedMCPAckFor(public, binding, now); !ok || got.Digest == MCPPayloadDigest(signed.Payload) {
		t.Fatal("ack did not bind the exact rollback payload")
	}
	if _, ok := signed.AuthenticatedMCPAckFor(public, binding, now); ok {
		t.Fatal("policy crossed the acknowledgment audience")
	}
}
