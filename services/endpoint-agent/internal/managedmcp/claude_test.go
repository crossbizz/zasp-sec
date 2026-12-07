package managedmcp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestClaudeCallCorrelationStripsPrivateInput(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	binding := endpointprotocol.Binding{Organization: "org", Workspace: "space", Environment: "test", Device: "device", Generation: 1}
	const contents = `"session_id":"private-session","tool_use_id":"private-call","tool_name":"mcp__Billing__read_Invoice","cwd":"/private/path","tool_input":{"url":"https://secret.example/path?token=private-token"},"tool_response":[{"type":"text","text":"private-result"}],"error":"private-error"`
	var id string
	for _, tt := range []struct{ event, phase, outcome, extra string }{
		{"PreToolUse", "pre", "attempted", ""},
		{"PostToolUse", "post", "completed", ""},
		{"PostToolUseFailure", "post", "client_error", ""},
		{"PostToolUseFailure", "post", "outcome_unknown", `,"is_interrupt":true`},
	} {
		raw := []byte(`{"hook_event_name":"` + tt.event + `",` + contents + tt.extra + `}`)
		call, ok := Normalize(raw, key, endpointprotocol.MCPAdapterMacOS)
		if !ok || call.Tool != "mcp__Billing__read_Invoice" || call.Phase != tt.phase || call.Outcome != tt.outcome || !endpointprotocol.Digest.MatchString(call.ID) {
			t.Fatalf("invalid normalized call for %s: %+v", tt.event, call)
		}
		if id != "" && id != call.ID {
			t.Fatal("call ID changed across phases")
		}
		id = call.ID
		other, _ := Normalize(raw, ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize)), endpointprotocol.MCPAdapterMacOS)
		if other.ID == id {
			t.Fatal("call is linkable across device keys")
		}
		signed, err := call.Sign(key, binding, endpointprotocol.MCPAdapterMacOS, time.Now().UTC(), call.Outcome, 0)
		var record endpointprotocol.MCPEvent
		if err != nil || json.Unmarshal(signed.Payload, &record) != nil || record.CallID != id || record.Audience != endpointprotocol.MCPEventAudience || !ed25519.Verify(key.Public().(ed25519.PublicKey), signed.Payload, signed.Signature) {
			t.Fatalf("invalid event: %s %v", signed.Payload, err)
		}
		if strings.Contains(string(signed.Payload), "private") || strings.Contains(string(signed.Payload), "secret.example") {
			t.Fatal("event included private data")
		}
	}
}

func TestClaudeNormalizationRejectsAmbiguousAndNonToolEvents(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	for _, raw := range []string{
		`{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"c","tool_name":"Bash"}`,
		`{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"c","tool_name":"mcp__billing__*"}`,
		`{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"c","tool_name":"mcp__billing__read","tool_name":"mcp__billing__write"}`,
		`{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"mcp__billing__read"}`,
		`{"hook_event_name":"PermissionDenied","session_id":"s","tool_use_id":"c","tool_name":"mcp__billing__read"}`,
		`{"hook_event_name":"PostToolUseFailure","session_id":"s","tool_use_id":"c","tool_name":"mcp__billing__read","is_interrupt":"false"}`,
	} {
		if call, ok := Normalize([]byte(raw), key, endpointprotocol.MCPAdapterMacOS); ok {
			t.Fatalf("accepted %s as %+v", raw, call)
		}
	}
}

func TestClaudePostEvidenceAndStructuredAlias(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	for _, tc := range []struct{ response, source, alias, outcome string }{
		{`[{}]`, `{"source":"dynamic","name":"fixture"}`, "fixture", "completed"},
		{`"Error: private failure body"`, `{"source":"project","name":"fixture"}`, "fixture", "client_error"},
		{`{"isError":true,"content":[{}]}`, `{"source":"user","name":"other"}`, "", "client_error"},
		{`null`, `{"source":"unknown-future","name":"fixture"}`, "", "outcome_unknown"},
		{`{}`, `{"source":"user","name":"fixture"}`, "fixture", "outcome_unknown"},
		{`[]`, `{"source":"user","name":"fixture","Name":"other"}`, "", "completed"},
		{`"unclear"`, `{"source":"project","name":"https://private.example/"}`, "", "outcome_unknown"},
		{`{"isError":"false"}`, `null`, "", "outcome_unknown"},
	} {
		raw := []byte(`{"hook_event_name":"PostToolUse","session_id":"s","tool_use_id":"c","tool_name":"mcp__fixture__update","tool_response":` + tc.response + `,"mcp_server":` + tc.source + `}`)
		call, ok := Normalize(raw, key, endpointprotocol.MCPAdapterMacOS)
		if !ok || call.ServerAlias != tc.alias || call.Outcome != tc.outcome {
			t.Fatalf("unexpected source or outcome: %+v", call)
		}
	}
}
