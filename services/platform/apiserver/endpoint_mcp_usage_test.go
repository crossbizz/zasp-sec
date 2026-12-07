package apiserver

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/endpointprotocol"
)

func TestEndpointMCPUsageRouteComposition(t *testing.T) {
	operations := []string{"recordEndpointMCPEvents", "recordEndpointMCPHealth", "listEndpointMCPUsage", "getEndpointMCPDeviceUsage"}
	for _, operation := range operations {
		if !coreReleaseOperation(operation) {
			t.Errorf("%s is unavailable in the core release", operation)
		}
		target, err := authorizationTargetPolicy(operation)
		if err != nil || target.Mode != "scope" || target.Kind != "environment" {
			t.Errorf("%s is not fenced to an Environment: %+v %v", operation, target, err)
		}
	}
}

func TestEndpointMCPUsageIngressLimitIsRouteSpecific(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	middleware := newTestMiddleware(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}), func(context.Context, Credential) (RequestIdentity, error) { return identity, nil })
	const base = "https://app.zasp.test/api/v1/devices/pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	for _, f := range []struct {
		path string
		size int
		want int
	}{
		{"/mcp-observations", endpointprotocol.MCPRequestMaxBytes, http.StatusNoContent},
		{"/mcp-observations", endpointprotocol.MCPRequestMaxBytes + 1, http.StatusRequestEntityTooLarge},
		{"/heartbeat", 65, http.StatusRequestEntityTooLarge},
	} {
		r := httptest.NewRequest(http.MethodPost, base+f.path, strings.NewReader(strings.Repeat(" ", f.size-2)+"{}"))
		r.Header.Set("Authorization", "Bearer product-token")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		middleware.ServeHTTP(w, r)
		if w.Code != f.want {
			t.Errorf("%s, %d bytes: got %d, want %d", f.path, f.size, w.Code, f.want)
		}
	}
}

func TestEndpointMCPUsageOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	admin := b.member("security_admin", "manage_api_tokens", "manage_workflows", "view")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repo, err := NewPostgresRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	issue, _ := installedWorkloadTokenIssuer(t, b, repo, admin)
	device := issue("MCP usage device", `["sync_endpoint"]`)
	other := issue("Other MCP usage device", `["sync_endpoint"]`)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	issuer, _, _ := ed25519.GenerateKey(rand.Reader)
	fleet := &endpointFleetHandler{database: b.product, newID: newWorkflowProductID, clock: time.Now}
	surface := &discoveryWorkflowSurface{fleet: fleet}
	request := func(actor installedPrincipal, op, verb, path, id string, input any, headers map[string]string, want int) map[string]any {
		t.Helper()
		params := map[string]string{}
		if id != "" {
			params["id"] = id
		}
		var raw []byte
		if input != nil {
			raw, _ = json.Marshal(input)
		}
		result := b.serve(surface, actor, op, verb, path, params, string(raw), headers)
		if result.Code != want {
			t.Fatalf("%s got %d, want %d: %s", op, result.Code, want, result.Body.String())
		}
		var output map[string]any
		if err := json.Unmarshal(result.Body.Bytes(), &output); err != nil {
			t.Fatal(err)
		}
		return output
	}
	registered := request(admin, "registerEndpointDevice", "POST", "/api/v1/device-enrollments", "", endpointRegister{Credential: device.binding.ID, DeviceKey: pub, PolicyKey: issuer, Cohort: "mcp-pilot"}, map[string]string{"Idempotency-Key": "endpoint-mcp-usage-" + b.id()}, 200)
	id := registered["id"].(string)
	binding := endpointprotocol.Binding{Organization: b.o, Workspace: b.w, Environment: b.e, Device: id, Generation: 1}
	base := "/api/v1/devices/" + id
	proofHeaders := func(operation string, value any) map[string]string {
		t.Helper()
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		headers := make(http.Header)
		if err := endpointprotocol.Sign(headers, binding, operation, body, key, time.Now()); err != nil {
			t.Fatal(err)
		}
		return map[string]string{"X-Zasp-Device-Proof": headers.Get("X-Zasp-Device-Proof"), "X-Zasp-Device-Signature": headers.Get("X-Zasp-Device-Signature")}
	}
	const ingest = "recordEndpointMCPEvents"
	batch := func(events ...endpointprotocol.Signed) map[string]any {
		return map[string]any{"events": events}
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	const tool = "mcp__alias__Read"
	event := func(call, phase, outcome string, rev uint64, observed time.Time, mutate func(*endpointprotocol.MCPEvent)) endpointprotocol.Signed {
		t.Helper()
		callID := strings.Repeat(call, 64)
		value := endpointprotocol.MCPEvent{Audience: endpointprotocol.MCPEventAudience, Binding: binding, Client: endpointprotocol.MCPClientClaudeCode, Adapter: endpointprotocol.MCPAdapterSimulation,
			EventID: endpointprotocol.MCPStageID(callID, phase), CallID: callID, Tool: tool, Phase: phase, ObservedAt: observed,
			SourceClass: "unknown", Transport: "unknown", Outcome: outcome, PolicyRevision: rev}
		if mutate != nil {
			mutate(&value)
		}
		raw, _ := json.Marshal(value)
		return endpointprotocol.Signed{Payload: raw, Signature: ed25519.Sign(key, raw)}
	}
	post := event("a", "post", "completed", 0, now, nil)
	pre := event("a", "pre", "would_block", 1, now.Add(-time.Second), nil)
	unknown := event("b", "pre", "attempted", 0, now, nil)
	denied := event("c", "pre", "blocked", 2, now, nil)
	deniedPost := event("c", "post", "client_error", 0, now.Add(time.Second), nil)
	submit := func(actor installedPrincipal, payload any, want int) map[string]any {
		t.Helper()
		return request(actor, ingest, "POST", base+"/mcp-observations", id, payload, proofHeaders(ingest, payload), want)
	}
	submit(device, batch(post), 403)
	request(device, "exchangeEndpointEnrollment", "POST", "/api/v1/device-enrollments/exchange", "", struct{}{}, proofHeaders("exchangeEndpointEnrollment", struct{}{}), 200)
	submit(other, batch(post), 403)
	request(device, ingest, "POST", base+"/mcp-observations", id, batch(post), nil, 403)
	postHeaders := proofHeaders(ingest, batch(post))
	request(device, ingest, "POST", base+"/mcp-observations", id, batch(pre), postHeaders, 403)
	for range 2 {
		request(device, ingest, "POST", base+"/mcp-observations", id, batch(post), postHeaders, 200)
	}
	if _, err := b.checked(device, RoutedOperation{OperationID: "listEndpointMCPUsage"}); err == nil {
		t.Fatal("device transport credential can read the browser usage route")
	}
	health := endpointprotocol.MCPHealth{Client: endpointprotocol.MCPClientClaudeCode, Adapter: endpointprotocol.MCPAdapterSimulation, Status: "active", PolicyRevision: 2, Queued: 3, Gaps: 4}
	const healthOp = "recordEndpointMCPHealth"
	request(device, healthOp, "POST", base+"/mcp-health", id, health, proofHeaders(healthOp, health), 200)
	const list = "listEndpointMCPUsage"
	const usagePath = "/api/v1/endpoint-mcp/usage"
	listUsage := func() map[string]any {
		t.Helper()
		page := request(admin, list, "GET", usagePath, "", nil, nil, 200)
		rows := page["items"].([]any)
		if len(rows) != 1 {
			t.Fatalf("unexpected usage groups: %v", rows)
		}
		return rows[0].(map[string]any)
	}
	if row := listUsage(); row["attempts"] != float64(0) || row["used"] != float64(0) || row["unknown"] != float64(1) {
		t.Fatalf("orphan post claimed usage: %v", row)
	}
	for range 2 {
		submit(device, batch(pre, unknown, denied), 200)
	}
	submit(device, batch(deniedPost), 409)
	conflict := event("a", "post", "client_error", 0, now, nil)
	additional := event("d", "pre", "attempted", 0, now, nil)
	submit(device, batch(additional, conflict), 409)
	forbiddenPayload := event("e", "pre", "attempted", 0, now, nil)
	forbiddenPayload.Payload = append(forbiddenPayload.Payload[:len(forbiddenPayload.Payload)-1], []byte(`,"tool_input":"should-never-be-accepted"}`)...)
	forbiddenPayload.Signature = ed25519.Sign(key, forbiddenPayload.Payload)
	submit(device, batch(forbiddenPayload), 400)
	submit(device, batch(event("e", "pre", "attempted", 0, now, func(m *endpointprotocol.MCPEvent) { m.Binding.Generation++ })), 400)
	submit(device, batch(event("e", "pre", "attempted", 0, now.Add(-8*24*time.Hour), nil)), 400)
	if row := listUsage(); row["tool"] != tool || row["origin_scope"] != "all_matching_aliases" || row["attempts"] != float64(3) || row["used"] != float64(1) || row["succeeded"] != float64(1) || row["failed"] != float64(0) || row["unknown"] != float64(1) || row["denied"] != float64(1) || row["would_block"] != float64(1) {
		t.Fatalf("incorrect usage evidence: %v", row)
	}
	if count := b.text("SELECT count(*)::text FROM public.zasp_endpoint_mcp_rejections WHERE device_id=$1", id); count != "2" {
		t.Fatalf("expected 2 quarantined request references, got %s", count)
	}
	if grants := b.text(`SELECT (has_table_privilege('zasp_svc_api','public.zasp_endpoint_mcp_calls','SELECT,INSERT,UPDATE,DELETE')
 OR has_function_privilege('zasp_svc_api','public.zasp_endpoint_mcp_retention(integer)','EXECUTE'))::text`); grants != "false" {
		t.Fatal("API service received direct access to MCP evidence or its retention operation")
	}
	configuration := event("f", "configured", "", 0, now, func(m *endpointprotocol.MCPEvent) {
		m.CallID = ""
		m.Tool, m.Transport, m.SourceClass, m.ServerAlias = "mcp__configured__Read", "stdio", "configured", "configured"
	})
	submit(device, batch(configuration), 200)
	if result := request(admin, list, "GET", usagePath+"?cohort=mcp-pilot&adapter=linux_claude_mcp_simulation", "", nil, nil, 200); len(result["items"].([]any)) != 2 || result["coverage"].(map[string]any)["dropped_receipts"] != float64(4) {
		t.Fatalf("missing configured or health coverage: %v", result)
	}
	request(admin, list, "GET", usagePath+"?days=91", "", nil, nil, 400)
	detail := request(admin, "getEndpointMCPDeviceUsage", "GET", base+"/mcp-usage?limit=2", id, nil, nil, 200)
	if len(detail["items"].([]any)) != 2 || detail["next_after"] == nil || detail["health"].(map[string]any)["client_status"] != "active" {
		t.Fatalf("device pagination: %v", detail)
	}
	next := request(admin, "getEndpointMCPDeviceUsage", "GET", base+"/mcp-usage?limit=2&after="+detail["next_after"].(string), id, nil, nil, 200)
	if len(next["items"].([]any)) != 1 || next["next_after"] != nil {
		t.Fatalf("device next page: %v", next)
	}
	request(admin, "getEndpointMCPDeviceUsage", "GET", base+"/mcp-usage?days=7&limit=2&after="+detail["next_after"].(string), id, nil, nil, 400)
	for _, page := range []map[string]any{detail, next} {
		for _, item := range page["items"].([]any) {
			row := item.(map[string]any)
			if row["destination_effect"] != "unknown" || (row["verdict"] == "deny" && (row["policy_revision"] != float64(2) || row["outcome"] != "unknown" || row["completed_at"] != nil)) {
				t.Fatalf("conflated device evidence: %v", row)
			}
		}
	}
	tenant := startInstalledV2Baseline(t)
	viewer := tenant.member("read_only_viewer", "view")
	isolated := &discoveryWorkflowSurface{fleet: &endpointFleetHandler{database: tenant.product, clock: time.Now}}
	if cross := tenant.serve(isolated, viewer, "getEndpointMCPDeviceUsage", "GET", base+"/mcp-usage", map[string]string{"id": id}, "", nil); cross.Code != 404 {
		t.Fatalf("cross-tenant device read got %d: %s", cross.Code, cross.Body.String())
	}
	cross := tenant.serve(isolated, viewer, list, "GET", usagePath, nil, "", nil)
	var empty struct {
		Items    []json.RawMessage `json:"items"`
		Coverage struct {
			Expected int `json:"expected"`
		} `json:"coverage"`
	}
	if cross.Code != 200 || json.Unmarshal(cross.Body.Bytes(), &empty) != nil || empty.Items == nil || len(empty.Items) != 0 || empty.Coverage.Expected != 0 {
		t.Fatalf("cross-tenant list leaked usage: %d %s", cross.Code, cross.Body.String())
	}
}

func TestEndpointMCPUsageWindowCapacityOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	viewer := b.member("read_only_viewer", "view")
	// Synthetic fleet projection only. Signed ingest and trust are exercised by
	// TestEndpointMCPUsageOnInstalledBaselinePostgres on the same service role.
	b.seed(func() {
		b.exec(`INSERT INTO public.zasp_endpoint_devices
 (organization_id,workspace_id,environment_id,id,credential_id,device_key,policy_key,cohort,state,last_seen)
 SELECT $1,$2,$3,id,id,'synthetic-device-key','synthetic-policy-key',CASE WHEN n<=500 THEN 'jamf-volume' ELSE 'intune-volume' END,'active',
   CASE WHEN n%2=0 THEN statement_timestamp()-interval '1 minute' ELSE statement_timestamp()-interval '45 minutes' END
 FROM generate_series(1,1000) n CROSS JOIN LATERAL
   (SELECT 'pid_'||lpad(to_hex(n),8,'0')||'-1122-4000-8000-000000000000' AS id) ids`, b.o, b.w, b.e)
		b.exec(`INSERT INTO public.zasp_endpoint_mcp_calls
 (organization_id,workspace_id,environment_id,device_id,credential_generation,call_id,client,adapter,tool,source_class,transport,
  pre_at,pre_outcome,pre_revision,post_at,post_outcome)
 SELECT d.organization_id,d.workspace_id,d.environment_id,d.id,d.generation,lpad(to_hex(n),64,'0'),'claude_code',
   CASE WHEN d.cohort='jamf-volume' THEN 'macos_claude_mcp' ELSE 'windows_claude_mcp' END,
   CASE WHEN n%2=0 THEN 'mcp__volume__Read' ELSE 'mcp__volume__Update' END,'unknown','unknown',
   observed-interval '1 second','attempted',0,observed,'completed'
 FROM public.zasp_endpoint_devices d CROSS JOIN generate_series(1,10) n CROSS JOIN LATERAL
   (SELECT statement_timestamp()-CASE WHEN n<=6 THEN interval '1 hour' ELSE interval '8 days' END AS observed) stamp
 WHERE (d.organization_id,d.workspace_id,d.environment_id)=($1,$2,$3)`, b.o, b.w, b.e)
	})
	surface := &discoveryWorkflowSurface{fleet: &endpointFleetHandler{database: b.product, clock: time.Now}}
	const route = "/api/v1/endpoint-mcp/usage"
	const op = "listEndpointMCPUsage"
	read := func(query string, want int) map[string]any {
		t.Helper()
		reply := b.serve(surface, viewer, op, "GET", route+query, nil, "", nil)
		if reply.Code != want {
			t.Fatalf("query %q got %d want %d: %s", query, reply.Code, want, reply.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(reply.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	query := "?days=1&cohort=jamf-volume&adapter=macos_claude_mcp&limit=1"
	first := read(query, 200)
	if first["next_after"] == nil {
		t.Fatalf("missing keyset cursor: %v", first)
	}
	second := read(query+"&after="+first["next_after"].(string), 200)
	if second["next_after"] != nil || len(second["items"].([]any)) != 1 || len(first["items"].([]any)) != 1 {
		t.Fatalf("unexpected page shape: %v %v", first, second)
	}
	for _, page := range []map[string]any{first, second} {
		item := page["items"].([]any)[0].(map[string]any)
		coverage := page["coverage"].(map[string]any)
		if item["used"] != float64(1500) || item["device_count"] != float64(500) || len(item["device_ids"].([]any)) != 12 || coverage["expected"] != float64(500) || coverage["stale"] != float64(250) {
			t.Fatalf("volume window or stale count: %v %v", item, coverage)
		}
	}
	if first["items"].([]any)[0].(map[string]any)["tool"] == second["items"].([]any)[0].(map[string]any)["tool"] {
		t.Fatal("selector repeated across pages")
	}
	read("?days=7&cohort=jamf-volume&adapter=macos_claude_mcp&after="+first["next_after"].(string), 400)
	wider := read("?days=30", 200)
	if len(wider["items"].([]any)) != 4 {
		t.Fatalf("expected all four cohort/adapter/selector rows: %v", wider)
	}
	for _, raw := range wider["items"].([]any) {
		item := raw.(map[string]any)
		if item["used"] != float64(2500) || item["device_count"] != float64(500) {
			t.Fatalf("30-day window: %v", item)
		}
	}
}

func TestEndpointMCPUsageRetentionOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	b.exec("BEGIN")
	t.Cleanup(func() { b.exec("ROLLBACK") })
	id := b.id()
	b.exec(`INSERT INTO public.zasp_endpoint_devices
 (organization_id,workspace_id,environment_id,id,credential_id,device_key,policy_key,cohort,state)
 VALUES ($1,$2,$3,$4,$4,'retention-device-key','retention-policy-key','retention-pilot','active')`, b.o, b.w, b.e, id)
	b.exec(`INSERT INTO public.zasp_endpoint_mcp_event_digests
 SELECT $1,$2,$3,$4,1,lpad(to_hex(n),64,'0'),lpad(to_hex(n),64,'0'),statement_timestamp()-make_interval(days=>n)
 FROM (VALUES(7),(29),(31)) ages(n)`, b.o, b.w, b.e, id)
	b.exec(`INSERT INTO public.zasp_endpoint_mcp_calls
 (organization_id,workspace_id,environment_id,device_id,credential_generation,call_id,client,adapter,tool,source_class,transport,
  pre_at,pre_outcome,pre_revision,post_at,post_outcome)
 SELECT $1,$2,$3,$4,1,lpad(to_hex(n),64,'0'),'claude_code','macos_claude_mcp','mcp__retention__Read','unknown','unknown',
   statement_timestamp()-make_interval(days=>n)-interval '1 second','attempted',0,statement_timestamp()-make_interval(days=>n),'completed'
 FROM (VALUES(89),(91)) ages(n)`, b.o, b.w, b.e, id)
	b.exec("SET LOCAL ROLE zasp_svc_scheduler")
	if got := b.text(`SELECT public.zasp_endpoint_mcp_retention(1)::text`); got != "1" {
		t.Fatalf("bounded retention pass deleted %v rows", got)
	}
	if got := b.text(`SELECT public.zasp_endpoint_mcp_retention(1000)::text`); got != "1" {
		t.Fatalf("second retention pass deleted %v rows", got)
	}
	b.exec("RESET ROLE")
	if kept := b.text(`SELECT string_agg((date_part('day',statement_timestamp()-observed_at))::int::text,',' ORDER BY observed_at)
 FROM public.zasp_endpoint_mcp_event_digests WHERE device_id=$1`, id); kept != "29,7" {
		t.Fatalf("dedup covered the delivery window: kept %q", kept)
	}
	if kept := b.text(`SELECT string_agg((date_part('day',statement_timestamp()-observed_at))::int::text,',' ORDER BY observed_at)
 FROM public.zasp_endpoint_mcp_calls WHERE device_id=$1`, id); kept != "89" {
		t.Fatalf("aggregate retention cutoff kept %q", kept)
	}
}
