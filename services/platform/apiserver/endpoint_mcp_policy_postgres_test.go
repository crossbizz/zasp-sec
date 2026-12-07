package apiserver

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestMCPPolicyOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	admin := b.member("security_admin", "manage_api_tokens", "manage_workflows", "view")
	otherAdmin := b.member("security_admin", "manage_workflows", "view")
	viewer := b.member("read_only_viewer", "view")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repo, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	createToken, _ := installedWorkloadTokenIssuer(t, b, repo, admin)
	token := createToken("Policy fixture device", `["sync_endpoint"]`)
	devicePublic, deviceKey, _ := ed25519.GenerateKey(nil)
	legacyPublic, _, _ := ed25519.GenerateKey(nil)
	public, private, _ := ed25519.GenerateKey(nil)
	encodedPublic := base64.StdEncoding.EncodeToString(public)
	fleet := &endpointFleetHandler{database: b.product, newID: newWorkflowProductID, clock: time.Now}
	discovery := &discoveryWorkflowSurface{fleet: fleet}
	// The application middleware issues a distinct correlation ID for each request.
	surface := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		discovery.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), correlationContextKey{}, b.id())))
	})

	request := func(actor installedPrincipal, op, method, path string, parameters map[string]string, value any, headers map[string]string, status int) *httptest.ResponseRecorder {
		t.Helper()
		var raw []byte
		if value != nil {
			raw, _ = json.Marshal(value)
		}
		r := b.serve(surface, actor, op, method, path, parameters, string(raw), headers)
		if r.Code != status {
			t.Fatalf("%s status %d, want %d: %s", op, r.Code, status, r.Body.String())
		}
		return r
	}
	object := func(r *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var value map[string]any
		if err := json.Unmarshal(r.Body.Bytes(), &value); err != nil {
			t.Fatal(err)
		}
		return value
	}
	cohort := "mcp-pilot"
	registered := object(request(admin, "registerEndpointDevice", "POST", "/api/v1/device-enrollments", nil,
		endpointRegister{Credential: token.binding.ID, DeviceKey: devicePublic, PolicyKey: legacyPublic, Cohort: cohort},
		map[string]string{"Idempotency-Key": "register-policy-" + b.id()}, http.StatusOK))
	device := registered["id"].(string)
	binding := endpointprotocol.Binding{Organization: b.o, Workspace: b.w, Environment: b.e, Device: device, Generation: 1}
	devicePath := "/api/v1/devices/" + device
	machine := func(op, method, path string, params map[string]string, value any, key ed25519.PrivateKey, status int) *httptest.ResponseRecorder {
		t.Helper()
		h := http.Header{}
		var raw []byte
		if value != nil {
			raw, _ = json.Marshal(value)
		}
		if err := endpointprotocol.Sign(h, binding, op, raw, key, time.Now()); err != nil {
			t.Fatal(err)
		}
		headers := make(map[string]string, len(h))
		for name := range h {
			headers[name] = h.Get(name)
		}
		return request(token, op, method, path, params, value, headers, status)
	}
	machine("exchangeEndpointEnrollment", "POST", "/api/v1/device-enrollments/exchange", nil, struct{}{}, deviceKey, http.StatusOK)
	group, identity := b.id(), strings.Repeat("a", 64)
	// Seed the result of a managed enrollment. The bootstrap flow has its own
	// installed and transport tests. The policy audience trusts the new key.
	b.seed(func() {
		b.exec(`INSERT INTO zasp_managed_endpoint_groups
			(id,organization_id,workspace_id,environment_id,cohort,provider,provider_tenant,provider_group,sponsor_id,
			 certificate_authority,revocation_list,policy_key,mcp_policy_key,roster_version,roster_refreshed_at)
			VALUES($1,$2,$3,$4,$5,'jamf','fixture-tenant','fixture-group',$6,'\x01','\x02',$7,$8,1,now())`,
			group, b.o, b.w, b.e, cohort, admin.identity.PrincipalID.String(), base64.StdEncoding.EncodeToString(legacyPublic), encodedPublic)
		b.exec(`INSERT INTO zasp_managed_endpoint_roster VALUES($1,$2)`, group, identity)
		b.exec(`INSERT INTO zasp_managed_endpoint_identities(organization_id,workspace_id,environment_id,group_id,device_id,identity_digest,certificate_serial_digest)
			VALUES($1,$2,$3,$4,$5,$6,repeat('b',64))`, b.o, b.w, b.e, group, device, identity)
	})
	params := map[string]string{"id": device}
	policyParams := map[string]string{"cohort": cohort}
	policyPath := "/api/v1/endpoint-mcp/cohorts/" + cohort + "/tool-policy"
	get := func() map[string]any {
		t.Helper()
		return object(request(viewer, "getEndpointMCPPolicyIntent", "GET", policyPath, policyParams, nil, nil, http.StatusOK))
	}
	currentDevice := func(preview map[string]any) map[string]any {
		t.Helper()
		return preview["devices"].([]any)[0].(map[string]any)
	}
	before := get()
	if before["device_count"] != float64(0) || currentDevice(before)["state"] != "client_pending" {
		t.Fatal("client pending was counted as eligible", before)
	}
	health := endpointprotocol.MCPHealth{Client: endpointprotocol.MCPClientClaudeCode, Adapter: endpointprotocol.MCPAdapterMacOS, Status: "active"}
	machine("recordEndpointMCPHealth", "POST", devicePath+"/mcp-health", params, health, deviceKey, http.StatusOK)
	preview := get()
	if preview["device_count"] != float64(1) || preview["coverage_digest"] == before["coverage_digest"] {
		t.Fatal("client readiness missing from review coverage", preview)
	}
	const tool = "mcp__jira__Delete"
	write := func(actor installedPrincipal, review map[string]any, expected int, action, mode, label, idem string, status int) *httptest.ResponseRecorder {
		t.Helper()
		body := map[string]any{"expected_revision": expected, "action": action, "client": endpointprotocol.MCPClientClaudeCode,
			"adapter": endpointprotocol.MCPAdapterMacOS, "tool": label, "coverage_digest": review["coverage_digest"]}
		if mode != "" {
			body["mode"] = mode
		}
		return request(actor, "updateEndpointMCPPolicyIntent", "PUT", policyPath, policyParams, body, map[string]string{"Idempotency-Key": idem}, status)
	}
	write(admin, before, 0, "block", "monitor", tool, "before-qualified-client", http.StatusConflict)
	b.refused[viewer.identity.PrincipalID.String()+" manage_workflows"] = true
	if _, err := b.checked(viewer, RoutedOperation{OperationID: "updateEndpointMCPPolicyIntent", PathParameters: policyParams}); err == nil {
		t.Fatal("viewer could publish")
	}
	staleAdmin := admin
	staleAdmin.identity.FreshAuthenticated = false
	staleAdmin.identity.FreshAuthExpiresAt = time.Time{}
	write(staleAdmin, preview, 0, "block", "monitor", tool, "stale-auth-policy-intent", http.StatusForbidden)
	resp := write(admin, preview, 0, "block", "monitor", tool, "mcp-policy-monitor-replay", http.StatusOK)
	initial := object(resp)
	audit := resp.Header().Get("X-Audit-ID")
	if !validProductID(audit) || initial["audit_id"] != audit || initial["revision"] != float64(1) || currentDevice(initial)["state"] != "pending_delivery" {
		t.Fatal("unaudited or applied intent", initial)
	}
	replay := write(admin, preview, 0, "block", "monitor", tool, "mcp-policy-monitor-replay", http.StatusOK)
	if replay.Header().Get("X-Audit-ID") != audit {
		t.Fatal("request replay created a new audit record")
	}
	write(admin, preview, 0, "block", "enforce", tool, "mcp-policy-monitor-replay", http.StatusConflict)
	write(otherAdmin, preview, 0, "block", "enforce", tool, "another-admin-stale-write", http.StatusConflict)

	issuer := b.login("zasp_svc_endpoint_mcp_issuer")
	normal := b.login("zasp_svc_api")
	const claim = `SELECT zasp_authorization80.mcp_policy_claim($1,$2,$3,$4,$5,$6)`
	if _, err := normal.Exec(b.ctx, claim, b.o, b.w, b.e, cohort, encodedPublic, strings.Repeat("a", 32)); err == nil {
		t.Fatal("normal API service role can reserve signing work")
	}
	if _, err := issuer.Exec(b.ctx, `SELECT rules FROM zasp_endpoint_mcp_policy_intents`); err == nil {
		t.Fatal("issuer can read intent table directly")
	}
	type job struct {
		Binding        endpointprotocol.Binding       `json:"binding"`
		Cohort         string                         `json:"cohort"`
		Revision       uint64                         `json:"revision"`
		IntentRevision uint64                         `json:"intent_revision"`
		IssuedAt       time.Time                      `json:"issued_at"`
		Rules          []endpointprotocol.MCPSelector `json:"rules"`
	}
	reserve := func(lease, key string) job {
		t.Helper()
		var raw []byte
		if err := issuer.QueryRow(b.ctx, claim, b.o, b.w, b.e, cohort, key, lease).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var j job
		if err := json.Unmarshal(raw, &j); err != nil {
			t.Fatal(err)
		}
		return j
	}
	snapshot := func(j job) endpointprotocol.Signed {
		t.Helper()
		p := endpointprotocol.MCPPolicy{Audience: endpointprotocol.MCPPolicyAudience, Binding: j.Binding, Revision: j.Revision,
			IntentRevision: j.IntentRevision, IssuedAt: j.IssuedAt.UTC(), ExpiresAt: j.IssuedAt.Add(24 * time.Hour).UTC(), Rules: j.Rules}
		raw, _ := json.Marshal(p)
		return endpointprotocol.Signed{Payload: raw, Signature: ed25519.Sign(private, raw)}
	}
	complete := func(j job, lease, result string, signed any, want string) {
		t.Helper()
		var got string
		raw, _ := json.Marshal(signed)
		err := issuer.QueryRow(b.ctx, `SELECT zasp_authorization80.mcp_policy_complete($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb)`,
			b.o, b.w, b.e, cohort, device, int64(j.Binding.Generation), int64(j.Revision), encodedPublic, lease, result, string(raw)).Scan(&got)
		if err != nil || got != want {
			t.Fatalf("complete %s: %q, %v", want, got, err)
		}
	}
	l1, l2, l3, l4 := strings.Repeat("1", 32), strings.Repeat("2", 32), strings.Repeat("3", 32), strings.Repeat("4", 32)
	if reserve(l1, base64.StdEncoding.EncodeToString(legacyPublic)).Revision != 0 {
		t.Fatal("legacy signer could reserve new overlay")
	}
	old := reserve(l1, encodedPublic)
	if old.Revision != 1 || len(old.Rules) != 1 || old.Rules[0].Mode != "monitor" {
		t.Fatalf("missing monitor intent: %+v", old)
	}
	write(admin, initial, 1, "block", "enforce", tool, "mcp-policy-enforce-next", http.StatusOK)
	complete(old, l1, "signed", snapshot(old), "superseded")
	next := reserve(l2, encodedPublic)
	if next.Revision <= old.Revision || next.IntentRevision != 2 || len(next.Rules) != 1 || next.Rules[0].Mode != "enforce" {
		t.Fatalf("wrong enforce snapshot: %+v", next)
	}
	bundlePath := devicePath + "/mcp-policy-bundle"
	if got := object(machine("fetchEndpointMCPPolicy", "GET", bundlePath, params, nil, deviceKey, http.StatusOK)); got["bundle"] != nil {
		t.Fatal("delivered stale signed work", got)
	}
	complete(next, l2, "signer_unavailable", nil, "retry")
	pending := currentDevice(get())
	if pending["state"] != "pending_delivery" || pending["next_retry_at"] == nil || pending["last_error_code"] != "signer_unavailable" {
		t.Fatal("signer outage advanced state", pending)
	}
	if reserve(l3, encodedPublic).Revision != 0 {
		t.Fatal("retried ahead of durable backoff")
	}
	b.seed(func() {
		b.exec(`UPDATE zasp_endpoint_mcp_policy_jobs SET next_retry_at=now() WHERE (organization_id,workspace_id,environment_id,device_id,revision)=($1,$2,$3,$4,$5)`, b.o, b.w, b.e, device, int64(next.Revision))
	})
	retry := reserve(l3, encodedPublic)
	if retry.Revision != next.Revision || !retry.IssuedAt.Equal(next.IssuedAt) {
		t.Fatal("retry did not reserve the same immutable snapshot", retry)
	}
	expectedBundle := snapshot(retry)
	complete(retry, l3, "signed", expectedBundle, "issued")
	complete(retry, l3, "signed", expectedBundle, "issued")
	if currentDevice(get())["acknowledged_revision"] != float64(0) {
		t.Fatal("issuer forged acknowledgment")
	}
	machine("fetchEndpointMCPPolicy", "GET", bundlePath, params, nil, private, http.StatusForbidden)
	fetch := func() endpointprotocol.MCPPolicy {
		t.Helper()
		resp := machine("fetchEndpointMCPPolicy", "GET", bundlePath, params, nil, deviceKey, http.StatusOK)
		var wire struct{ Bundle endpointprotocol.Signed }
		if err := json.Unmarshal(resp.Body.Bytes(), &wire); err != nil {
			t.Fatal(err)
		}
		p, ok := wire.Bundle.MCPPolicyFor(public, binding, time.Now())
		if !ok {
			t.Fatal("invalid bundle from installed baseline")
		}
		return p
	}
	chosen := fetch()
	if chosen.Revision != retry.Revision || !chosen.Blocks(endpointprotocol.MCPClientClaudeCode, endpointprotocol.MCPAdapterMacOS, tool) ||
		chosen.Blocks(endpointprotocol.MCPClientClaudeCode, endpointprotocol.MCPAdapterMacOS, strings.ToLower(tool)) {
		t.Fatal("signed policy changed the exact selector", chosen)
	}
	afterFetch := currentDevice(get())
	if afterFetch["delivered_revision"] != float64(chosen.Revision) || afterFetch["state"] != "pending_delivery" {
		t.Fatal("delivery conflated with applied", afterFetch)
	}
	recordAck := func(j job, digest string, status int) {
		t.Helper()
		v := endpointprotocol.MCPAck{Audience: endpointprotocol.MCPAckAudience, Binding: j.Binding, Revision: j.Revision, Digest: digest, ObservedAt: time.Now().UTC()}
		p, _ := json.Marshal(v)
		ack := endpointprotocol.Signed{Payload: p, Signature: ed25519.Sign(deviceKey, p)}
		machine("recordEndpointMCPPolicyAck", "POST", devicePath+"/mcp-policy-ack", params, map[string]endpointprotocol.Signed{"ack": ack}, deviceKey, status)
	}
	recordAck(retry, strings.Repeat("f", 64), http.StatusConflict)
	recordAck(retry, endpointprotocol.MCPPayloadDigest(expectedBundle.Payload), http.StatusOK)
	if updated := currentDevice(get()); updated["state"] != "applied" || updated["acknowledged_intent_revision"] != float64(2) {
		t.Fatal("missing independent device acknowledgment", updated)
	}
	write(admin, get(), 2, "remove_block", "", strings.ToLower(tool), "remove-wrong-case-alias", http.StatusConflict)
	write(admin, get(), 2, "remove_block", "", tool, "mcp-policy-remove-exact", http.StatusOK)
	rollback := reserve(l4, encodedPublic)
	rollbackBundle := snapshot(rollback)
	complete(rollback, l4, "signed", rollbackBundle, "issued")
	if p := fetch(); p.Revision <= chosen.Revision || p.IntentRevision != 3 || len(p.Rules) != 0 {
		t.Fatal("wrong rollback", p)
	}
	recordAck(rollback, endpointprotocol.MCPPayloadDigest(rollbackBundle.Payload), http.StatusOK)
	recordAck(retry, endpointprotocol.MCPPayloadDigest(expectedBundle.Payload), http.StatusConflict)
	b.seed(func() {
		b.exec(`UPDATE zasp_endpoint_mcp_policy_jobs SET issued_at=issued_at-interval '6 hours'
			WHERE (organization_id,workspace_id,environment_id,device_id,revision)=($1,$2,$3,$4,$5)`, b.o, b.w, b.e, device, int64(rollback.Revision))
	})
	renewalLease := strings.Repeat("6", 32)
	renewal := reserve(renewalLease, encodedPublic)
	if renewal.Revision <= rollback.Revision || renewal.IntentRevision != rollback.IntentRevision || len(renewal.Rules) != 0 {
		t.Fatal("refresh changed the desired intent or reused a bundle revision", renewal)
	}
	complete(renewal, renewalLease, "signed", snapshot(renewal), "issued")
	if currentDevice(get())["state"] != "applied" {
		t.Fatal("refresh displaced the signed acknowledgment for the same intent")
	}

	// Preload the earlier reviewable intent revisions to exercise the 32-rule
	// boundary with the longest admissible tool names on the installed catalog.
	rules := make([]endpointprotocol.MCPSelector, 31)
	for n := range rules {
		rules[n] = endpointprotocol.MCPSelector{Client: endpointprotocol.MCPClientClaudeCode, Adapter: endpointprotocol.MCPAdapterMacOS,
			Mode: "monitor", Tool: "mcp__" + strings.Repeat("a", 64) + "__" + strings.Repeat("b", 78) + fmt.Sprintf("%02d", n)}
	}
	rulesJSON, _ := json.Marshal(rules)
	b.seed(func() {
		b.exec(`INSERT INTO zasp_endpoint_mcp_policy_intents(organization_id,workspace_id,environment_id,cohort,revision,rules,actor,request_key,request_body,audit_id)
			VALUES($1,$2,$3,$4,4,$5::jsonb,$6,'policy-size-fixture','{}',$7)`, b.o, b.w, b.e, cohort, string(rulesJSON), admin.identity.PrincipalID.String(), b.id())
	})
	limitTool := "mcp__" + strings.Repeat("a", 64) + "__" + strings.Repeat("b", 78) + "31"
	write(admin, get(), 4, "block", "enforce", limitTool, "mcp-policy-rule-32", http.StatusOK)
	overTool := "mcp__" + strings.Repeat("a", 64) + "__" + strings.Repeat("b", 78) + "32"
	write(admin, get(), 5, "block", "enforce", overTool, "mcp-policy-rule-33", http.StatusRequestEntityTooLarge)
	lease := strings.Repeat("5", 32)
	maximum := reserve(lease, encodedPublic)
	complete(maximum, lease, "signed", snapshot(maximum), "issued")
	if p := fetch(); len(p.Rules) != 32 || !p.Blocks(endpointprotocol.MCPClientClaudeCode, endpointprotocol.MCPAdapterMacOS, limitTool) {
		t.Fatal("maximum signed revision was truncated", p.Revision, len(p.Rules))
	}
	write(admin, get(), 5, "remove_block", "", limitTool, "mcp-policy-retire-next", http.StatusOK)
	retireLease := strings.Repeat("7", 32)
	inFlight := reserve(retireLease, encodedPublic)

	request(admin, "retireEndpointDevice", "POST", devicePath+"/retire", params, nil,
		map[string]string{"Idempotency-Key": "managed-policy-retire", "If-Match": `"1"`}, http.StatusOK)
	complete(inFlight, retireLease, "signed", snapshot(inFlight), "superseded")
	machine("fetchEndpointMCPPolicy", "GET", bundlePath, params, nil, deviceKey, http.StatusForbidden)
	if retired := currentDevice(get()); retired["state"] != "retired" {
		t.Fatal("retired device was still applicable", retired)
	}
}
