package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

const managedTestTool = "mcp__billing__read"

func managedTestHook(phase, tool, id string) []byte {
	raw, _ := json.Marshal(map[string]any{"hook_event_name": phase, "tool_name": tool, "session_id": "local-only-session", "tool_use_id": id, "tool_input": map[string]string{"private": "local-only-arguments"}, "tool_response": []any{}})
	return raw
}

func (f *fixture) managedPolicy(t *testing.T, revision uint64, tools ...string) endpointprotocol.Signed {
	t.Helper()
	p := endpointprotocol.MCPPolicy{Audience: endpointprotocol.MCPPolicyAudience, Binding: endpointprotocol.Binding(f.b.binding), Revision: revision, IntentRevision: revision, IssuedAt: f.now.Add(-time.Minute), ExpiresAt: f.now.Add(time.Hour), Rules: []endpointprotocol.MCPSelector{}}
	for _, tool := range tools {
		p.Rules = append(p.Rules, endpointprotocol.MCPSelector{Client: endpointprotocol.MCPClientClaudeCode, Adapter: managedMCPAdapter(), Tool: tool, Mode: "enforce"})
	}
	s, err := sign(p, f.signer)
	if err != nil {
		t.Fatal(err)
	}
	return endpointprotocol.Signed(s)
}

func TestManagedMCPPolicyKeepsLegacyControlAndQueuesSignedOutcomes(t *testing.T) {
	f := newFixture(t)
	mcp, err := openManagedMCP(f.b.store)
	if err != nil {
		t.Fatal(err)
	}
	f.b.managedMCP = mcp
	f.b.mcpPolicyKey = f.b.policyKey
	f.p.Mode = "enforce"
	f.publish(t, f.p)
	invoke := func(phase, tool, id string) response {
		t.Helper()
		operation := "mcp-pre-tool"
		if phase != "PreToolUse" {
			operation = "mcp-post-tool"
		}
		value := f.b.process(request{Operation: operation, Harness: "claude", Hook: managedTestHook(phase, tool, id)}, f.b.uid)
		if value.Error != "" {
			t.Fatal(value.Error)
		}
		return value
	}
	if got := invoke("PreToolUse", managedTestTool, "allow").Decision; got == nil || got.Verdict != "continue" {
		t.Fatalf("expected normal client permission flow: %+v", got)
	}
	invoke("PostToolUse", managedTestTool, "allow")
	blocked := f.managedPolicy(t, 2, managedTestTool)
	if err := f.b.admitManagedMCP(blocked); err != nil {
		t.Fatal(err)
	}
	if got := invoke("PreToolUse", managedTestTool, "block").Decision; got == nil || got.Verdict != "deny" || got.Revision != 2 || got.Reason != "managed_mcp_tool_blocked" {
		t.Fatalf("policy did not block: %+v", got)
	}
	if got := invoke("PreToolUse", "mcp__Billing__read", "case").Decision; got == nil || got.Verdict != "continue" {
		t.Fatalf("policy matched another selector: %+v", got)
	}
	if got := f.b.process(request{Operation: "pre-tool", Harness: "claude", Hook: event("legacy", "ticket", "external")}, f.b.uid).Decision; got == nil || got.Verdict != "deny" || got.Reason != "destination_not_approved" {
		t.Fatalf("old ticket control was replaced: %+v", got)
	}
	if err := f.b.admitManagedMCP(f.managedPolicy(t, 3)); err != nil {
		t.Fatal(err)
	}
	if err := f.b.admitManagedMCP(blocked); err == nil {
		t.Fatal("accepted policy downgrade")
	}
	reopened, err := openManagedMCP(f.b.store)
	if err != nil {
		t.Fatal(err)
	}
	f.b.managedMCP = reopened
	if got := invoke("PreToolUse", managedTestTool, "rollback").Decision; got == nil || got.Verdict != "continue" {
		t.Fatalf("rollback did not survive restart: %+v", got)
	}
	var ack endpointprotocol.MCPAck
	pub := f.b.key.Public().(ed25519.PublicKey)
	if !ed25519.Verify(pub, reopened.state.Ack.Payload, reopened.state.Ack.Signature) || json.Unmarshal(reopened.state.Ack.Payload, &ack) != nil || ack.Revision != 3 {
		t.Fatal("missing durable revision acknowledgment")
	}
	var pre, post endpointprotocol.MCPEvent
	for i, item := range reopened.state.Events {
		if !ed25519.Verify(pub, item.Payload, item.Signature) || bytes.Contains(item.Payload, []byte("local-only")) {
			t.Fatal("invalid signed evidence")
		}
		if i == 0 {
			if err := json.Unmarshal(item.Payload, &pre); err != nil {
				t.Fatal(err)
			}
		}
		if i == 1 {
			if err := json.Unmarshal(item.Payload, &post); err != nil {
				t.Fatal(err)
			}
		}
	}
	if pre.CallID == "" || pre.CallID != post.CallID || pre.Outcome != "attempted" || post.Outcome != "completed" {
		t.Fatalf("invalid correlated usage: %+v %+v", pre, post)
	}
	if len(reopened.state.Events) < 3 {
		t.Fatal("missing denial evidence")
	}
	var deny endpointprotocol.MCPEvent
	if json.Unmarshal(reopened.state.Events[2].Payload, &deny) != nil || deny.PolicyRevision != 2 || deny.Outcome != "blocked" {
		t.Fatalf("incorrect denial evidence: %+v", deny)
	}
}

func TestManagedMCPAdmissionKeepsRevisionFloorAfterExpiry(t *testing.T) {
	f := newFixture(t)
	mcp, err := openManagedMCP(f.b.store)
	if err != nil {
		t.Fatal(err)
	}
	f.b.managedMCP = mcp
	f.b.mcpPolicyKey = f.b.policyKey
	a := f.managedPolicy(t, 7, managedTestTool)
	if err := f.b.admitManagedMCP(a); err != nil {
		t.Fatal(err)
	}
	ack := mcp.state.Ack
	f.now = f.now.Add(10 * time.Second)
	if err := f.b.admitManagedMCP(a); err != nil || !bytes.Equal(ack.Payload, mcp.state.Ack.Payload) {
		t.Fatal("identical delivery altered the durable ack")
	}
	f.now = f.now.Add(2 * time.Hour)
	if err := f.b.admitManagedMCP(f.managedPolicy(t, 6)); err == nil {
		t.Fatal("expired cache lost the admitted revision floor")
	}
	if decision, err := f.b.captureManagedMCP(managedTestHook("PreToolUse", managedTestTool, "after-expiry"), "pre"); decision != nil || err != nil {
		t.Fatalf("expired MCP block did not return to monitor-only behavior: %+v %v", decision, err)
	}
}

func TestManagedMCPKeepsKnownDenyWhenSpoolIsFull(t *testing.T) {
	f := newFixture(t)
	mcp, err := openManagedMCP(f.b.store)
	if err != nil {
		t.Fatal(err)
	}
	f.b.managedMCP, f.b.mcpPolicyKey = mcp, f.b.policyKey
	if err := f.b.admitManagedMCP(f.managedPolicy(t, 1, managedTestTool)); err != nil {
		t.Fatal(err)
	}
	for i := range maxManagedMCPEvents {
		mcp.state.Events = append(mcp.state.Events, queuedMCPEvent{ID: fmt.Sprint(i), ObservedAt: f.now})
	}
	raw := managedTestHook("PreToolUse", managedTestTool, "spool-full")
	decision, err := f.b.captureManagedMCP(raw, "pre")
	if decision == nil || decision.Verdict != "deny" || decision.ReceiptID != "" || err == nil || mcp.state.Gaps != 1 {
		t.Fatalf("queue lost the local denial or claimed evidence: %+v %v", decision, err)
	}
}

func TestManagedMCPCallbackHealthAgesIndependentlyOfAcknowledgment(t *testing.T) {
	f := newFixture(t)
	m, err := openManagedMCP(f.b.store)
	if err != nil {
		t.Fatal(err)
	}
	f.b.managedMCP, f.b.mcpPolicyKey = m, f.b.policyKey
	check := func(want string, revision uint64) {
		t.Helper()
		var h health
		f.b.managedMCPHealth(&h)
		if h.MCPClientStatus != want || h.MCPRevision != revision {
			t.Fatalf("status %q at revision %d, want %q at %d", h.MCPClientStatus, h.MCPRevision, want, revision)
		}
	}
	check("client_pending", 0)
	legacy := m.state
	legacy.SeenHook = true
	if err := m.commit(legacy); err != nil {
		t.Fatal(err)
	}
	f.b.managedMCP, err = openManagedMCP(f.b.store)
	if err != nil {
		t.Fatal(err)
	}
	check("degraded", 0)
	if _, err := f.b.captureManagedMCP(managedTestHook("PreToolUse", managedTestTool, "initial"), "pre"); err != nil {
		t.Fatal(err)
	}
	m, err = openManagedMCP(f.b.store)
	if err != nil {
		t.Fatal(err)
	}
	f.b.managedMCP = m
	check("active", 0)
	f.now = f.now.Add(24*time.Hour + time.Second)
	if err := f.b.admitManagedMCP(f.managedPolicy(t, 1)); err != nil {
		t.Fatal(err)
	}
	check("degraded", 1)
	if _, err := f.b.captureManagedMCP(managedTestHook("PreToolUse", managedTestTool, "fresh"), "pre"); err != nil {
		t.Fatal(err)
	}
	check("active", 1)
}
