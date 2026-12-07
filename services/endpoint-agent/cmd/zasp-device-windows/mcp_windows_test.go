//go:build windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/managedmcp"
	"github.com/zasp-ai/zasp-sec/services/endpoint-agent/internal/windowsinventory"
	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestWindowsMCPQueueKeepsStableStageBytes(t *testing.T) {
	public, device, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binding := endpointprotocol.Binding{Organization: "org", Workspace: "workspace", Environment: "stage", Device: "device", Generation: 1}
	raw := fixtureEvent("mcp__fixture__write")
	call, ok := managedmcp.Normalize(raw, device, endpointprotocol.MCPAdapterWindows)
	if !ok {
		t.Fatal("fixture did not normalize")
	}
	now := time.Now().UTC()
	first, err := call.Sign(device, binding, endpointprotocol.MCPAdapterWindows, now, "attempted", 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := call.Sign(device, binding, endpointprotocol.MCPAdapterWindows, now.Add(time.Second), "attempted", 0)
	if err != nil {
		t.Fatal(err)
	}
	stage, ok := first.AuthenticatedMCPEventFor(public, binding, now)
	if !ok {
		t.Fatal("invalid fixture event")
	}
	spool := mcpSpool{}
	spool.admit(first, stage.EventID, now)
	spool.admit(second, stage.EventID, now.Add(time.Second))
	if len(spool.Pending) != 1 || !bytes.Equal(spool.Pending[0].Payload, first.Payload) {
		t.Fatal("duplicate callback changed durable event bytes")
	}
	spool.remove(first)
	spool.admit(second, stage.EventID, now.Add(time.Second))
	if len(spool.Pending) != 0 {
		t.Fatal("acknowledged event was queued again")
	}
}

func TestWindowsMCPRejectedHookInputUsesBodyFreeGap(t *testing.T) {
	valid := []byte(`{"hook_event_name":"PreToolUse","tool_name":"mcp__fixture__write"}`)
	if raw, accepted := readMCPHook(bytes.NewReader(valid)); !accepted || !bytes.Equal(raw, valid) {
		t.Fatal("valid hook input changed")
	}
	for _, raw := range [][]byte{nil, []byte(`{"tool_input":"private-incomplete`), bytes.Repeat([]byte{'x'}, managedmcp.MaxHookBytes+1)} {
		message, accepted := readMCPHook(bytes.NewReader(raw))
		if accepted || string(message) != "ZASP-MCP-HOOK-LOSS-V1" {
			t.Fatal("rejected input did not produce a body-free notification")
		}
	}
}

func writeNativeMCPPolicy(t *testing.T, root string, binding endpointprotocol.Binding, issuer, device ed25519.PrivateKey) {
	t.Helper()
	now := time.Now().UTC()
	policy := endpointprotocol.MCPPolicy{Audience: endpointprotocol.MCPPolicyAudience, Binding: binding, Revision: 2, IntentRevision: 2,
		IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour), Rules: []endpointprotocol.MCPSelector{
			{Client: endpointprotocol.MCPClientClaudeCode, Adapter: mcpAdapter, Tool: "mcp__fixture__write", Mode: "enforce"},
			{Client: endpointprotocol.MCPClientClaudeCode, Adapter: mcpAdapter, Tool: "mcp__fixture__review", Mode: "monitor"},
		}}
	bundle, err := managedmcp.Sign(issuer, policy)
	if err != nil {
		t.Fatal(err)
	}
	ack, admitted, err := managedmcp.Admit(endpointprotocol.Signed{}, bundle, issuer.Public().(ed25519.PublicKey), binding, now)
	if err != nil || !admitted {
		t.Fatalf("could not admit fixture policy: %v", err)
	}
	signed, err := managedmcp.Sign(device, ack)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(mcpCache{Policy: bundle, Ack: signed})
	if err != nil {
		t.Fatal(err)
	}
	if err := storeSecret(root, mcpFile("policy", binding.Generation), raw); err != nil {
		t.Fatal(err)
	}
}

func assertAssignedMCPHook(t *testing.T, name string) {
	t.Helper()
	call := func(stage, action string) []byte {
		raw, _ := json.Marshal(map[string]any{"hook_event_name": stage, "session_id": "private-fixture-session", "tool_use_id": "call-" + action,
			"tool_name": "mcp__fixture__" + action, "tool_input": map[string]string{"note": "private-fixture-argument"}, "tool_response": []any{}})
		return raw
	}
	for _, tc := range []struct {
		stage, action string
		deny          bool
	}{
		{"PreToolUse", "read", false}, {"PostToolUse", "read", false}, {"PreToolUse", "review", false}, {"PreToolUse", "write", true},
	} {
		var reply []byte
		var err error
		until := time.Now().Add(3 * time.Second)
		for time.Now().Before(until) {
			reply, err = exchangePipe(name, call(tc.stage, tc.action))
			if err == nil {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if err != nil || bytes.Contains(reply, []byte(`"permissionDecision":"deny"`)) != tc.deny {
			t.Fatalf("MCP hook %s/%s denial=%t, reply=%s %v", tc.stage, tc.action, tc.deny, reply, err)
		}
	}
	if _, err := exchangePipe(name, []byte(mcpProbe)); err == nil {
		t.Fatal("employee obtained the SYSTEM-only MCP health probe")
	}
	for _, raw := range [][]byte{[]byte(`{"tool_input":"private-incomplete`), bytes.Repeat([]byte{'x'}, managedmcp.MaxHookBytes+1)} {
		var output bytes.Buffer
		if err := mcpHook(name, true, bytes.NewReader(raw), &output); err != nil || output.String() != "{}\n" {
			t.Fatalf("rejected callback changed permission result: %s %v", output.String(), err)
		}
	}
}

func assertNativeMCPSpool(t *testing.T, root string, config windowsinventory.Config, public ed25519.PublicKey) {
	t.Helper()
	now := time.Now().UTC()
	if err := withMCPSpool(root, config.Binding, public, now, func(spool *mcpSpool) error {
		if len(spool.Pending) != 4 || spool.Dropped != 2 {
			t.Fatalf("expected four private signed MCP stages and two gaps, got %d and %d", len(spool.Pending), spool.Dropped)
		}
		outcomes := map[string]endpointprotocol.MCPEvent{}
		for _, signed := range spool.Pending {
			event, valid := signed.AuthenticatedMCPEventFor(public, config.Binding, now)
			if !valid || event.Adapter != mcpAdapter || bytes.Contains(signed.Payload, []byte("private-fixture")) {
				t.Fatal("invalid or unredacted MCP evidence")
			}
			outcomes[event.Outcome] = event
		}
		if outcomes["attempted"].CallID == "" || outcomes["attempted"].CallID != outcomes["completed"].CallID ||
			outcomes["would_block"].PolicyRevision != 2 || outcomes["blocked"].PolicyRevision != 2 {
			t.Fatalf("incorrect MCP stage correlation or policy evidence: %+v", outcomes)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
