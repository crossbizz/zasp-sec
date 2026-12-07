package apiserver

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestMCPPolicyIntentSelectsAnExactClientTool(t *testing.T) {
	const exact = `"client":"claude_code","adapter":"macos_claude_mcp","tool":"mcp__corp__List","coverage_digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"`
	for _, c := range []struct {
		name, raw, key string
		accepted       bool
	}{
		{"publish", `{"expected_revision":0,"action":"block","mode":"enforce",` + exact + `}`, "test-intent-idem-0001", true},
		{"monitor", `{"expected_revision":0,"action":"block","mode":"monitor",` + exact + `}`, "test-intent-idem-0001", true},
		{"remove", `{"expected_revision":1,"action":"remove_block",` + exact + `}`, "test-intent-idem-0002", true},
		{"remove with null mode", `{"expected_revision":1,"action":"remove_block","mode":null,` + exact + `}`, "test-intent-idem-0002", false},
		{"wildcard", `{"expected_revision":0,"action":"block","mode":"enforce",` + strings.Replace(exact, "__List", "__*", 1) + `}`, "test-intent-idem-0001", false},
		{"unqualified client", `{"expected_revision":0,"action":"block","mode":"enforce",` + strings.Replace(exact, "claude_code", "codex", 1) + `}`, "test-intent-idem-0001", false},
		{"missing revision", `{"action":"block","mode":"enforce",` + exact + `}`, "test-intent-idem-0001", false},
		{"missing mode", `{"expected_revision":0,"action":"block",` + exact + `}`, "test-intent-idem-0001", false},
		{"unbounded input", `{"expected_revision":0,"action":"block","mode":"enforce",` + exact + `,"url":"https://example.test"}`, "test-intent-idem-0001", false},
		{"duplicate selector", `{"expected_revision":0,"action":"block","mode":"enforce",` + exact + `,"tool":"mcp__other__List"}`, "test-intent-idem-0001", false},
		{"case alias", `{"expected_revision":0,"action":"block","mode":"enforce",` + strings.Replace(exact, `"tool"`, `"Tool"`, 1) + `}`, "test-intent-idem-0001", false},
		{"missing idempotency", `{"expected_revision":0,"action":"block","mode":"enforce",` + exact + `}`, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPut, "/api/v1/device-cohorts/pilot/mcp-policy", strings.NewReader(c.raw))
			r.Header.Set("Content-Type", "application/json")
			if c.key != "" {
				r.Header.Set("Idempotency-Key", c.key)
			}
			intent, _, ok := decodeMCPPolicyIntent(r)
			if ok != c.accepted || ok && intent.Tool != "mcp__corp__List" {
				t.Fatalf("accepted = %v, intent = %#v", ok, intent)
			}
		})
	}
}

func TestMCPPolicyAckMustBindSignedDeviceAndAudience(t *testing.T) {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	binding := endpointprotocol.Binding{Organization: "org", Workspace: "ws", Environment: "env", Device: "device", Generation: 3}
	ack := endpointprotocol.MCPAck{Audience: endpointprotocol.MCPAckAudience, Binding: binding, Revision: 2, Digest: endpointprotocol.MCPPayloadDigest([]byte("signed policy payload")), ObservedAt: now}
	for _, c := range []struct {
		name   string
		mutate func(*endpointprotocol.MCPAck)
		accept bool
	}{
		{"bound", func(*endpointprotocol.MCPAck) {}, true},
		{"foreign generation", func(v *endpointprotocol.MCPAck) { v.Binding.Generation++ }, false},
		{"foreign workspace", func(v *endpointprotocol.MCPAck) { v.Binding.Workspace = "other" }, false},
		{"other audience", func(v *endpointprotocol.MCPAck) { v.Audience = endpointprotocol.ReceiptAudience }, false},
		{"no revision", func(v *endpointprotocol.MCPAck) { v.Revision = 0 }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := ack
			c.mutate(&v)
			p, _ := json.Marshal(v)
			body, _ := json.Marshal(map[string]endpointprotocol.Signed{"ack": {Payload: p, Signature: ed25519.Sign(private, p)}})
			parsed, ok := parseMCPPolicyMachineInput("recordEndpointMCPPolicyAck", body, public, binding, now)
			if ok != c.accept || ok && parsed.(verifiedMCPAck).Ack != v {
				t.Fatalf("accepted = %v, parsed = %#v", ok, parsed)
			}
		})
	}
}
