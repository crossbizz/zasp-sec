package apiserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/hostedgateway"
	"github.com/zasp-ai/zasp-sec/services/platform/hostedgateway/gatewaytest"
)

// TestHostedGatewayOnInstalledBaselinePostgres needs
// ZASP_BASELINE_RELEASE_TEST_DSN (see
// security_agent_remediation_installed_postgres_test.go). It proves the
// hosted gateway on an installed baseline, with nothing replaced but the
// decision of the authorization model and the two upstreams (an MCP server
// and a model provider, both local HTTPS servers):
//
//   - an administrator creates an API token with use_gateway through
//     zasp_authorization80_identity.create_pat, registers an MCP server and
//     saves the gateway policy, each in a checked request;
//   - an agent's requests arrive with that token, are authorized by
//     OpenFGAAuthorizer, and are served by the gateway's handler: each of its
//     two statements runs as the API login inside zasp_authorization80.fence;
//   - the decisions, the tools the server listed and the agent's activity
//     are read back from PostgreSQL, and through the activity route;
//   - a token without use_gateway is refused by the API server and by the
//     database's own fence, and the gateway's token reads nothing.
func TestHostedGatewayOnInstalledBaselinePostgres(t *testing.T) {
	baseline := startInstalledV2Baseline(t)
	ctx := baseline.ctx
	administrator := baseline.member("security_admin", "investigate_sessions", "manage_api_tokens", "manage_data_controls", "manage_findings", "manage_identity", "manage_workflows", "revoke_sessions", "run_tests", "view", "view_audit", "view_compliance")
	if err := baseline.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repository, err := NewPostgresRepository(baseline.product)
	if err != nil {
		t.Fatalf("product repository on the installed baseline: %v", err)
	}
	token, rawTokens := installedWorkloadTokenIssuer(t, baseline, repository, administrator)
	agentToken := token("Support agent gateway", `["use_gateway"]`)
	reader := token("Inventory reader", `["view"]`)
	decider := token("Decision gateway", `["decide_guardrails"]`)
	if strings.Join(agentToken.binding.PATCeiling, ",") != "use_gateway" {
		t.Fatalf("token permissions: %v", agentToken.binding.PATCeiling)
	}

	// The two upstreams. Their certificate is for example.com; the gateway's
	// client is the production one except that it connects to them whatever
	// the name resolves to.
	var mu sync.Mutex
	var upstreamCalls []map[string]any
	var upstreamAuthorization []string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		raw, _ := io.ReadAll(request.Body)
		var message map[string]any
		_ = json.Unmarshal(raw, &message)
		mu.Lock()
		upstreamCalls = append(upstreamCalls, message)
		upstreamAuthorization = append(upstreamAuthorization, request.Header.Get("Authorization")+"|"+request.Header.Get("x-api-key"))
		mu.Unlock()
		writer.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(request.URL.Path, "/chat/completions"):
			fmt.Fprint(writer, `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-test","choices":[{"index":0,"message":{"role":"assistant","content":"Write to owner@example.com."},"finish_reason":"stop"}]}`)
		case message["method"] == "tools/list":
			_ = json.NewEncoder(writer).Encode(map[string]any{"jsonrpc": "2.0", "id": message["id"], "result": map[string]any{"tools": []any{
				map[string]any{"name": "lookup_customer", "description": "Look a customer up.", "inputSchema": map[string]any{"type": "object"}},
				map[string]any{"name": "run_shell", "description": "Run a command.", "inputSchema": map[string]any{"type": "object"}}}}})
		default:
			_ = json.NewEncoder(writer).Encode(map[string]any{"jsonrpc": "2.0", "id": message["id"], "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "The customer is jane.customer@example.com."}}, "isError": false}})
		}
	}))
	defer upstream.Close()
	gateway, err := NewHostedGateway(HostedGatewayConfig{Timeout: 30 * time.Second, Providers: map[string]hostedgateway.Provider{
		"openai": {Name: "openai", BaseURL: "https://example.com/v1", KeyHeader: "Authorization", Paths: map[string]string{hostedgateway.APIChatCompletions: "/chat/completions"}}}})
	if err != nil {
		t.Fatal(err)
	}
	gateway.Client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: upstream.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upstream.Listener.Addr().String())
		}}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	handler := &hostedGatewayHandler{database: baseline.product, newProductID: func() (string, error) { return baseline.id(), nil }, gateway: gateway}
	surface := http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		routed, _ := RoutedOperationFromRequest(request)
		// Each request has its own correlation, as the middleware gives it.
		handler.ServeHTTP(writer, request.WithContext(context.WithValue(request.Context(), correlationContextKey{}, baseline.id())), routed)
	})
	serverID := baseline.id()
	serverPath, trafficPath := "/api/v1/gateway/mcp-servers/"+serverID, "/api/v1/gateway/mcp/"+serverID
	mutation := func(version int64, key string) map[string]string {
		return map[string]string{"If-Match": installedVersion(version), "Idempotency-Key": key + "-" + baseline.e[4:12]}
	}

	// The administrator registers the server. The address is stored; no
	// credential of the upstream is.
	registered := baseline.serve(surface, administrator, "putMCPGatewayServer", http.MethodPut, serverPath, map[string]string{"id": serverID},
		`{"name":"Tickets","upstream_url":"https://example.com/mcp","enabled":true,"allowed_tools":[],"denied_tools":[]}`, mutation(0, "gateway-server"))
	var server MCPGatewayServer
	if registered.Code != http.StatusCreated || json.Unmarshal(registered.Body.Bytes(), &server) != nil || server.ID != serverID || server.GatewayPath != trafficPath || server.Approval != "unapproved" || server.Version != 1 || registered.Header().Get("X-Audit-ID") == "" {
		t.Fatalf("register: %d %s", registered.Code, registered.Body.String())
	}
	if audit := baseline.text(`SELECT operation||' '||principal_id FROM zasp_workflow_audit WHERE audit_id=$1`, registered.Header().Get("X-Audit-ID")); audit != "putMCPGatewayServer "+administrator.identity.PrincipalID.String() {
		t.Fatalf("audit=%q", audit)
	}

	// The agent the requests name is one of the Environment's inventory.
	agentID := baseline.id()
	baseline.seed(func() {
		baseline.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,stable_fields,first_seen_at,last_seen_at,product_kind)
VALUES($1,$2,$3,$4,'agent','support-agent',jsonb_build_object('name','support-agent'),now(),now(),'agent')`, baseline.o, baseline.w, baseline.e, agentID)
	})
	call := func(principal installedPrincipal, body string) (*httptest.ResponseRecorder, error) {
		t.Helper()
		checked, err := baseline.checked(principal, RoutedOperation{OperationID: "callMCPGateway", PathParameters: map[string]string{"id": serverID}})
		if err != nil {
			return nil, err
		}
		request := httptest.NewRequest(http.MethodPost, trafficPath, strings.NewReader(body)).WithContext(checked)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set(hostedgateway.HeaderUpstreamAuthorization, "Bearer upstream-credential-of-the-test")
		request.Header.Set(hostedgateway.HeaderAgentID, agentID)
		recorder := httptest.NewRecorder()
		surface.ServeHTTP(recorder, request)
		return recorder, nil
	}
	const toolCall = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"lookup_customer","arguments":{"query":"the account of private.person@example.com, card 4111 1111 1111 1111"}}}`

	// The agent's tool call: the argument is redacted before the upstream
	// sees it, the result before the agent does, and both decisions are in
	// the database with a digest and no text.
	response, err := call(agentToken, toolCall)
	if err != nil || response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "The customer is [REDACTED:pii.email].") {
		t.Fatalf("tool call with the gateway token: %v %+v", err, response)
	}
	mu.Lock()
	sent, credential := upstreamCalls[len(upstreamCalls)-1], upstreamAuthorization[len(upstreamAuthorization)-1]
	mu.Unlock()
	if sent["params"].(map[string]any)["arguments"].(map[string]any)["query"] != "the account of [REDACTED:pii.email], card [REDACTED:pii.credit_card]" || credential != "Bearer upstream-credential-of-the-test|" {
		t.Fatalf("upstream saw %v with %q", sent, credential)
	}
	digest := sha256.Sum256([]byte(toolCall))
	if rows := baseline.text(`SELECT string_agg(direction||' '||decision||' '||reason||' '||tool_name||' '||agent_id||' '||principal_id||' '||(rules->0->>'id')||' '||CASE direction WHEN 'request' THEN bytes::text||' '||encode(content_digest,'hex') ELSE '' END,'; ' ORDER BY created_at)
FROM zasp_gateway_decisions WHERE(organization_id,workspace_id,environment_id,server_id)=($1,$2,$3,$4)`, baseline.o, baseline.w, baseline.e, serverID); rows != "request redact guardrail lookup_customer "+agentID+" "+administrator.identity.PrincipalID.String()+" pii.email "+strconv.Itoa(len(toolCall))+" "+hex.EncodeToString(digest[:])+
		"; response redact guardrail lookup_customer "+agentID+" "+administrator.identity.PrincipalID.String()+" pii.email " {
		t.Fatalf("decision records=%q", rows)
	}
	if leaked := baseline.text(`SELECT count(*)::text FROM zasp_gateway_decisions d WHERE d.server_id=$1 AND(to_jsonb(d)::text LIKE '%4111%' OR to_jsonb(d)::text ILIKE '%private.person%' OR to_jsonb(d)::text ILIKE '%jane.customer%' OR to_jsonb(d)::text ILIKE '%upstream-credential%')`, serverID); leaked != "0" {
		t.Fatal("a decision record holds text of the call or the upstream's credential")
	}
	if stored := baseline.text(`SELECT count(*)::text FROM zasp_mcp_gateway_servers s WHERE s.id=$1 AND to_jsonb(s)::text ILIKE '%upstream-credential%'`, serverID); stored != "0" {
		t.Fatal("the upstream's credential was stored")
	}
	// The agent's traffic is its activity.
	if activity := baseline.text(`SELECT zasp_inventory_agent_activity($1,$2,$3,$4,'agent','{}'::jsonb,NULL)->>'activity_state'`, baseline.o, baseline.w, baseline.e, agentID); activity != "active" {
		t.Fatalf("agent activity=%s", activity)
	}

	// The tool list: the tools are noted for the inventory.
	if response, err = call(agentToken, `{"jsonrpc":"2.0","id":8,"method":"tools/list"}`); err != nil || response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "run_shell") {
		t.Fatalf("tools/list: %v %+v", err, response)
	}
	if tools := baseline.text(`SELECT string_agg(name||':'||risk,',' ORDER BY name) FROM zasp_mcp_gateway_tools WHERE(organization_id,workspace_id,environment_id,server_id)=($1,$2,$3,$4)`, baseline.o, baseline.w, baseline.e, serverID); tools != "lookup_customer:read,run_shell:execute" {
		t.Fatalf("tools=%s", tools)
	}

	// The upstream tool listing, gateway admission and upstream result remain
	// three independent records for this route. An unbound caller's agent
	// header cannot connect these calls to that inventory object.
	toolNode := baseline.text(`SELECT node_id FROM zasp_graph.mcp_tools WHERE
	 (organization_id,workspace_id,environment_id,server_id,name)=($1,$2,$3,$4,'lookup_customer')`, baseline.o, baseline.w, baseline.e, serverID)
	if facts := baseline.text(`SELECT string_agg(kind,',' ORDER BY kind) FROM zasp_graph.all_relationships($1,$2,$3,$4,'incoming')`,
		baseline.o, baseline.w, baseline.e, toolNode); facts != "destination_succeeded,lists_tool,permitted_at_gateway" {
		t.Fatalf("MCP independent evidence: %q", facts)
	}
	if linked := baseline.text(`SELECT count(*)::text FROM zasp_graph.all_relationships($1,$2,$3,$4,'outgoing') WHERE provider='mcp'`,
		baseline.o, baseline.w, baseline.e, agentID); linked != "0" {
		t.Fatalf("unbound header attributed to agent: %s", linked)
	}

	// The administrator's policy: tools that run commands are denied and an
	// unapproved server is refused. It applies to the next request.
	saved := baseline.serve(surface, administrator, "putGatewayPolicy", http.MethodPut, "/api/v1/gateway/policy", nil, `{"unapproved_servers":"refuse","denied_tool_risks":["execute"],"requests_per_minute":600}`, mutation(0, "gateway-policy"))
	if saved.Code != http.StatusOK || !strings.Contains(saved.Body.String(), `"version":1`) || !strings.Contains(saved.Body.String(), `"gateway_enabled":true`) {
		t.Fatalf("policy: %d %s", saved.Code, saved.Body.String())
	}
	mu.Lock()
	before := len(upstreamCalls)
	mu.Unlock()
	if response, err = call(agentToken, toolCall); err != nil || response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "not approved") {
		t.Fatalf("an unapproved server under a refusing policy: %v %+v", err, response)
	}
	mu.Lock()
	after := len(upstreamCalls)
	mu.Unlock()
	if after != before {
		t.Fatal("a refused request was forwarded")
	}
	if refusal := baseline.text(`SELECT decision||' '||reason||' '||policy_version::text FROM zasp_gateway_decisions WHERE server_id=$1 ORDER BY created_at DESC LIMIT 1`, serverID); refusal != "block server_unapproved 1" {
		t.Fatalf("refusal record=%q", refusal)
	}
	// Approved in the MCP registry, the server is served again, without the
	// tool the policy denies.
	baseline.exec(`INSERT INTO zasp_mcp_registry(organization_id,workspace_id,environment_id,identity,status,updated_by) VALUES($1,$2,$3,'host:example.com','approved',$4)`, baseline.o, baseline.w, baseline.e, administrator.identity.PrincipalID.String())
	if response, err = call(agentToken, `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`); err != nil || response.Code != http.StatusOK || strings.Contains(response.Body.String(), "run_shell") || !strings.Contains(response.Body.String(), "lookup_customer") {
		t.Fatalf("tools/list under the policy: %v %+v", err, response)
	}
	if response, err = call(agentToken, `{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"run_shell","arguments":{"command":"id"}}}`); err != nil || response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"isError":true`) {
		t.Fatalf("a denied tool: %v %+v", err, response)
	}
	baseline.exec(`UPDATE zasp_mcp_registry SET status='blocked' WHERE(organization_id,workspace_id,environment_id,identity)=($1,$2,$3,'host:example.com')`, baseline.o, baseline.w, baseline.e)
	if response, err = call(agentToken, toolCall); err != nil || response.Code != http.StatusForbidden || !strings.Contains(response.Body.String(), "blocked in the MCP registry") {
		t.Fatalf("a blocked server: %v %+v", err, response)
	}

	// A model request through the proxy, with the provider's key in its
	// header.
	chatRoute := RoutedOperation{OperationID: "createGatewayChatCompletion", PathParameters: map[string]string{}}
	checked, err := baseline.checked(agentToken, chatRoute)
	if err != nil {
		t.Fatal(err)
	}
	const prompt = `{"model":"gpt-test","messages":[{"role":"user","content":"Who owns the account? My SSN is 078-05-1120."}]}`
	request := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/llm/v1/chat/completions", strings.NewReader(prompt)).WithContext(checked)
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set(hostedgateway.HeaderUpstreamAuthorization, "Bearer provider-key-of-the-test")
	request.Header.Set(hostedgateway.HeaderAgentID, agentID)
	recorder := httptest.NewRecorder()
	surface.ServeHTTP(recorder, request)
	mu.Lock()
	sent, credential = upstreamCalls[len(upstreamCalls)-1], upstreamAuthorization[len(upstreamAuthorization)-1]
	mu.Unlock()
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "Write to [REDACTED:pii.email].") || credential != "Bearer provider-key-of-the-test|" ||
		sent["messages"].([]any)[0].(map[string]any)["content"] != "Who owns the account? My SSN is [REDACTED:pii.us_ssn]." {
		t.Fatalf("chat completion: %d %s; provider saw %v with %q", recorder.Code, recorder.Body.String(), sent, credential)
	}
	if rows := baseline.text(`SELECT string_agg(direction||' '||decision||' '||operation||' '||provider||' '||model||' '||(rules->0->>'id'),'; ' ORDER BY created_at) FROM zasp_gateway_decisions WHERE(organization_id,workspace_id,environment_id,surface)=($1,$2,$3,'llm')`, baseline.o, baseline.w, baseline.e); rows != "request redact chat.completions openai gpt-test pii.us_ssn; response redact chat.completions openai gpt-test pii.email" {
		t.Fatalf("model records=%q", rows)
	}
	if leaked := baseline.text(`SELECT count(*)::text FROM zasp_gateway_decisions d WHERE(d.organization_id,d.workspace_id,d.environment_id)=($1,$2,$3) AND(to_jsonb(d)::text LIKE '%078-05%' OR to_jsonb(d)::text ILIKE '%owns the account%' OR to_jsonb(d)::text ILIKE '%provider-key%')`, baseline.o, baseline.w, baseline.e); leaked != "0" {
		t.Fatal("a decision record holds text of the prompt or the provider's key")
	}

	// The activity route, read by the administrator.
	activity := baseline.serve(surface, administrator, "listGatewayActivity", http.MethodGet, "/api/v1/gateway/activity?surface=mcp&decision=block&limit=2", nil, "", nil)
	var page struct {
		Items      []GatewayDecision `json:"items"`
		NextCursor *string           `json:"next_cursor"`
	}
	if activity.Code != http.StatusOK || json.Unmarshal(activity.Body.Bytes(), &page) != nil || len(page.Items) != 2 || page.NextCursor == nil || page.Items[0].Reason != "server_blocked" || page.Items[1].Reason != "tool_risk_denied" || *page.Items[0].ServerName != "Tickets" || *page.Items[0].AgentID != agentID {
		t.Fatalf("activity: %d %s", activity.Code, activity.Body.String())
	}
	listed := baseline.serve(surface, administrator, "listMCPGatewayServers", http.MethodGet, "/api/v1/gateway/mcp-servers", nil, "", nil)
	if listed.Code != http.StatusOK || !strings.Contains(listed.Body.String(), `"approval":"blocked"`) || !strings.Contains(listed.Body.String(), `"tool_count":2`) || !strings.Contains(listed.Body.String(), `"gateway_enabled":true`) || strings.Contains(listed.Body.String(), `"last_activity_at":null`) {
		t.Fatalf("servers: %d %s", listed.Code, listed.Body.String())
	}

	// A token without use_gateway is refused by the API server, and a proof
	// for it does not pass the database's own fence.
	for name, principal := range map[string]installedPrincipal{"a reading token": reader, "a decision token": decider, "the administrator's session": administrator} {
		if _, err := call(principal, toolCall); !errors.Is(err, ErrAuthorizationDenied) {
			t.Fatalf("%s was authorized for the gateway: %v", name, err)
		}
	}
	forged := func(principal installedPrincipal, operation string, parameters map[string]string) error {
		t.Helper()
		granted, err := baseline.checked(agentToken, RoutedOperation{OperationID: "callMCPGateway", PathParameters: map[string]string{"id": serverID}})
		if err != nil {
			t.Fatal(err)
		}
		grant, _ := requestAuthorizationFromContext(granted)
		grant.OperationID, grant.Credential, grant.Identity, grant.PathParameters = operation, principal.binding, principal.identity, parameters
		if grant, err = attestAuthorization(grant, baseline.authorizer.AttestationKey, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		proof, err := authorizationProofJSON(grant)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := baseline.login("zasp_svc_api").Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		_, err = tx.Exec(ctx, `SELECT zasp_authorization80.fence($1::text)`, string(proof))
		return err
	}
	if err := forged(agentToken, "callMCPGateway", map[string]string{"id": serverID}); err != nil {
		t.Fatalf("the gateway token's own proof was refused: %v", err)
	}
	if err := forged(reader, "callMCPGateway", map[string]string{"id": serverID}); err == nil {
		t.Fatal("the database accepted a gateway proof for a token with view alone")
	}
	// The gateway's token reads nothing and changes nothing.
	for _, route := range []RoutedOperation{
		{OperationID: "getGatewayPolicy", PathParameters: map[string]string{}}, {OperationID: "putGatewayPolicy", PathParameters: map[string]string{}}, {OperationID: "listGatewayActivity", PathParameters: map[string]string{}},
		{OperationID: "listMCPGatewayServers", PathParameters: map[string]string{}}, {OperationID: "putMCPGatewayServer", PathParameters: map[string]string{"id": serverID}}, {OperationID: "listAgents", PathParameters: map[string]string{}},
		{OperationID: "createGuardrailDecision", PathParameters: map[string]string{}},
	} {
		if _, err := baseline.checked(agentToken, route); !errors.Is(err, ErrAuthorizationDenied) {
			t.Fatalf("the gateway token was authorized for %s: %v", route.OperationID, err)
		}
		if err := forged(agentToken, route.OperationID, route.PathParameters); err == nil {
			t.Fatalf("the database accepted a %s proof for the gateway token", route.OperationID)
		}
	}
	// With the gateway token's proof for one server, the database serves the
	// session of that server and nothing else of the gateway.
	trafficRoute := RoutedOperation{OperationID: "callMCPGateway", PathParameters: map[string]string{"id": serverID}}
	principalID := agentToken.identity.PrincipalID.String()
	if raw, err := baseline.fenced("zasp_svc_api", agentToken, trafficRoute, currentGatewayOpenSQL, baseline.o, baseline.w, baseline.e, principalID, "callMCPGateway", serverID); err != nil || !strings.Contains(string(raw), `"approval": "blocked"`) {
		t.Fatalf("the gateway token's session: %s %v", raw, err)
	}
	otherServer := baseline.id()
	for name, statement := range map[string]struct {
		sql       string
		arguments []any
	}{
		"another server":        {currentGatewayOpenSQL, []any{baseline.o, baseline.w, baseline.e, principalID, "callMCPGateway", otherServer}},
		"another operation":     {currentGatewayOpenSQL, []any{baseline.o, baseline.w, baseline.e, principalID, "createGatewayMessage", ""}},
		"the policy":            {currentGatewayPolicySQL, []any{baseline.o, baseline.w, baseline.e}},
		"the activity":          {currentGatewayActivitySQL, []any{baseline.o, baseline.w, baseline.e, "", "", "", "", "", 10}},
		"the server list":       {currentGatewayServerPageSQL, []any{baseline.o, baseline.w, baseline.e}},
		"the guardrail policy":  {currentGuardrailPolicySQL, []any{baseline.o, baseline.w, baseline.e}},
		"a guardrail decision":  {currentGuardrailDecideSQL, []any{baseline.o, baseline.w, baseline.e, principalID, `{"id":"` + baseline.id() + `","direction":"input","input_bytes":1,"content_digest":"sha256:` + strings.Repeat("ab", 32) + `","agent_id":null,"tool_name":null,"matched":[]}`}},
		"a record as another":   {currentGatewayRecordSQL, []any{baseline.o, baseline.w, baseline.e, reader.identity.PrincipalID.String() + "x", "callMCPGateway", serverID, `{"records":[],"tools":[]}`}},
		"a record of a removed": {currentGatewayRecordSQL, []any{baseline.o, baseline.w, baseline.e, principalID, "callMCPGateway", otherServer, `{"records":[],"tools":[]}`}},
	} {
		if raw, err := baseline.fenced("zasp_svc_api", agentToken, trafficRoute, statement.sql, statement.arguments...); err == nil {
			t.Fatalf("with the gateway token's proof the database served %s: %s", name, raw)
		}
	}
	// A reading token's proof opens no gateway session either.
	if raw, err := baseline.fenced("zasp_svc_api", reader, RoutedOperation{OperationID: "getGatewayPolicy", PathParameters: map[string]string{}}, currentGatewayOpenSQL, baseline.o, baseline.w, baseline.e, reader.identity.PrincipalID.String(), "callMCPGateway", serverID); err == nil {
		t.Fatalf("a reading token opened a gateway session: %s", raw)
	}
	// A member whose view of the Environment is taken away sends nothing
	// through the gateway with a token they created.
	baseline.refused[administrator.identity.PrincipalID.String()+" view"] = true
	if _, err := call(agentToken, toolCall); !errors.Is(err, ErrAuthorizationDenied) {
		t.Fatalf("a token whose owner cannot view the Environment was authorized: %v", err)
	}
	delete(baseline.refused, administrator.identity.PrincipalID.String()+" view")

	// A record written after the request's proof has aged (the end of a
	// long stream) is written under a fresh decision of the authorizer, and
	// the database takes it.
	late, err := baseline.checked(agentToken, chatRoute)
	if err != nil {
		t.Fatal(err)
	}
	store := &gatewayRequestStore{handler: handler, identity: agentToken.identity, route: chatRoute, issued: time.Now().Add(-gatewayProofAge - time.Second)}
	records := []hostedgateway.Record{{Surface: "llm", Operation: "messages", Direction: "response", Decision: "allow", Reason: "none", Bytes: 9, Digest: "sha256:" + strings.Repeat("cd", 32), Provider: "anthropic", Model: "claude-test"}}
	if err := store.Record(context.WithoutCancel(late), "", records, nil); err != nil {
		t.Fatalf("a late record under a fresh decision: %v", err)
	}
	if written := baseline.text(`SELECT count(*)::text FROM zasp_gateway_decisions WHERE(organization_id,workspace_id,environment_id,provider)=($1,$2,$3,'anthropic')`, baseline.o, baseline.w, baseline.e); written != "1" {
		t.Fatalf("late records=%s", written)
	}

	// The rate of a token is one limit for every replica. Two replicas, each
	// with its own gateway and so its own in-process limiter, serve one
	// token under a policy of three requests a minute: the fourth request
	// is refused whichever replica it reaches, because the database counts.
	rateToken := token("Rate limited agent", `["use_gateway"]`)
	baseline.exec(`UPDATE zasp_gateway_policies SET requests_per_minute=3 WHERE(organization_id,workspace_id,environment_id)=($1,$2,$3)`, baseline.o, baseline.w, baseline.e)
	second, err := NewHostedGateway(HostedGatewayConfig{Timeout: 30 * time.Second, Providers: gateway.Providers})
	if err != nil {
		t.Fatal(err)
	}
	second.Client = gateway.Client
	replicas := []*hostedGatewayHandler{handler, {database: baseline.database("zasp_svc_api"), newProductID: func() (string, error) { return baseline.id(), nil }, gateway: second}}
	chat := func(principal installedPrincipal, replica *hostedGatewayHandler) *httptest.ResponseRecorder {
		t.Helper()
		checked, err := baseline.checked(principal, chatRoute)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/api/v1/gateway/llm/v1/chat/completions", strings.NewReader(`{"model":"gpt-test","messages":[{"role":"user","content":"Hello."}]}`)).WithContext(context.WithValue(checked, correlationContextKey{}, baseline.id()))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set(hostedgateway.HeaderUpstreamAuthorization, "Bearer provider-key-of-the-test")
		recorder := httptest.NewRecorder()
		replica.ServeHTTP(recorder, request, chatRoute)
		return recorder
	}
	mu.Lock()
	before = len(upstreamCalls)
	mu.Unlock()
	var statuses []string
	for index := 0; index < 5; index++ {
		statuses = append(statuses, strconv.Itoa(chat(rateToken, replicas[index%2]).Code))
	}
	mu.Lock()
	after = len(upstreamCalls)
	mu.Unlock()
	if strings.Join(statuses, ",") != "200,200,200,429,429" || after-before != 3 {
		t.Fatalf("five requests of one token over two replicas at three a minute: %v, %d forwarded", statuses, after-before)
	}
	// Another token of the same Environment has its own rate, and the
	// refused requests cost the first token nothing.
	if other := chat(agentToken, replicas[1]); other.Code != http.StatusOK {
		t.Fatalf("another token under the same policy: %d %s", other.Code, other.Body.String())
	}
	if buckets := baseline.text(`SELECT count(*)::text||' '||(SELECT round(b.tokens::numeric)::text FROM zasp_gateway_rate_buckets b WHERE(b.organization_id,b.workspace_id,b.environment_id,b.token_id)=($1,$2,$3,$4)) FROM zasp_gateway_rate_buckets WHERE(organization_id,workspace_id,environment_id)=($1,$2,$3)`,
		baseline.o, baseline.w, baseline.e, rateToken.binding.ID); buckets != "2 0" {
		t.Fatalf("rate buckets=%q", buckets)
	}
	// The gateway token cannot take from a bucket or run the scheduler's
	// pass with its proof.
	for name, statement := range map[string]string{"a take": `SELECT to_jsonb(zasp_authorization80.gateway_rate_take($1,$2,$3,$4,3))`, "the scheduler's pass": `SELECT zasp_gateway_maintain(90,10)`} {
		arguments := []any{baseline.o, baseline.w, baseline.e, rateToken.binding.ID}
		if name != "a take" {
			arguments = nil
		}
		if raw, err := baseline.fenced("zasp_svc_api", agentToken, chatRoute, statement, arguments...); err == nil {
			t.Fatalf("with the gateway token's proof the database served %s: %s", name, raw)
		}
	}
	baseline.exec(`UPDATE zasp_gateway_policies SET requests_per_minute=600 WHERE(organization_id,workspace_id,environment_id)=($1,$2,$3)`, baseline.o, baseline.w, baseline.e)

	// The scheduler's pass, on the scheduler's login: the decisions made
	// for the agent become one runtime session of the agent, which a member
	// who investigates sessions reads through the product's own statements.
	scheduler := baseline.login("zasp_svc_scheduler")
	var maintained struct{ Examined, Projected, Deleted, Buckets int }
	var maintenance []byte
	if err := scheduler.QueryRow(ctx, `SELECT zasp_gateway_maintain(90,100)`).Scan(&maintenance); err != nil || json.Unmarshal(maintenance, &maintained) != nil {
		t.Fatalf("the scheduler's pass: %s %v", maintenance, err)
	}
	decided := baseline.text(`SELECT count(*)::text FROM zasp_gateway_decisions WHERE(organization_id,workspace_id,environment_id,agent_id)=($1,$2,$3,$4)`, baseline.o, baseline.w, baseline.e, agentID)
	sessionEvents := baseline.text(`SELECT count(*)::text||' '||count(DISTINCT session_id)::text||' '||count(*) FILTER(WHERE event_class='tool' AND action='invoke')::text||' '||count(*) FILTER(WHERE action='block')::text||' '||bool_and(source='gateway' AND confidence='strong')::text
FROM zasp_runtime_session_events WHERE(organization_id,workspace_id,environment_id,agent_id)=($1,$2,$3,$4)`, baseline.o, baseline.w, baseline.e, agentID)
	if maintained.Projected < 6 || maintained.Projected > maintained.Examined || !strings.HasPrefix(sessionEvents, decided+" 1 ") || !strings.HasSuffix(sessionEvents, " true") {
		t.Fatalf("pass=%+v decisions of the agent=%s session events=%q", maintained, decided, sessionEvents)
	}
	sessionID := baseline.text(`SELECT DISTINCT session_id FROM zasp_runtime_session_events WHERE(organization_id,workspace_id,environment_id,agent_id)=($1,$2,$3,$4)`, baseline.o, baseline.w, baseline.e, agentID)
	member := administrator.identity.PrincipalID.String()
	// The list of runtime sessions is authorized with its query, as the
	// router does it.
	sessionsRoute := RoutedOperation{OperationID: "listSessions", PathParameters: map[string]string{}}
	sessionsGrant, err := baseline.authorizer.Authorize(context.WithValue(ctx, authorizationQueryContextKey{}, url.Values{"kind": {"runtime"}}), administrator.identity, administrator.binding, sessionsRoute)
	if err != nil {
		t.Fatalf("authorize listSessions: %v", err)
	}
	sessionsCtx := context.WithValue(context.WithValue(context.WithValue(ctx, identityContextKey{}, administrator.identity), routedOperationContextKey{}, sessionsRoute), requestAuthorizationContextKey{}, sessionsGrant)
	sessions, err := baseline.product.QueryJSON(sessionsCtx, `SELECT zasp_authorization80.runtime_session_page($1,$2,$3,$4,$5,$6,$7,$8,$9)`, baseline.o, baseline.w, baseline.e, member, "", 50, agentID, nil, nil)
	if err != nil || !strings.Contains(string(sessions), `"id": "`+sessionID+`"`) || !strings.Contains(string(sessions), agentID) {
		t.Fatalf("the agent's sessions: %s %v", sessions, err)
	}
	eventsCtx, err := baseline.checked(administrator, RoutedOperation{OperationID: "listSessionEvents", PathParameters: map[string]string{"id": sessionID}})
	if err != nil {
		t.Fatalf("authorize listSessionEvents: %v", err)
	}
	timeline, err := baseline.product.QueryJSON(eventsCtx, `SELECT zasp_authorization80.runtime_session_event_page($1,$2,$3,$4,$5,$6,$7,$8)`, baseline.o, baseline.w, baseline.e, member, sessionID, nil, "", 100)
	var timelinePage struct {
		Items []struct {
			ID, Class, Action, Label, Source, Confidence string
			AgentID                                      string `json:"agent_id"`
			EvidenceID                                   string `json:"evidence_id"`
		} `json:"items"`
	}
	if err != nil || json.Unmarshal(timeline, &timelinePage) != nil || strconv.Itoa(len(timelinePage.Items)) != decided {
		t.Fatalf("the session's events: %s %v", timeline, err)
	}
	labels := map[string]bool{}
	for _, event := range timelinePage.Items {
		labels[event.Class+"/"+event.Action+" "+event.Label] = true
		if event.Source != "gateway" || event.Confidence != "strong" || event.AgentID != agentID ||
			baseline.text(`SELECT count(*)::text FROM zasp_gateway_decisions WHERE(organization_id,workspace_id,environment_id,id,agent_id)=($1,$2,$3,$4,$5)`, baseline.o, baseline.w, baseline.e, event.EvidenceID, agentID) != "1" {
			t.Fatalf("session event: %+v", event)
		}
	}
	for _, want := range []string{
		"tool/invoke Gateway: MCP tool call lookup_customer (arguments redacted)",
		"policy/allow Gateway redacted MCP tools/call lookup_customer (response): guardrail",
		"policy/block Gateway blocked MCP tools/call run_shell (request): tool_risk_denied",
		"policy/block Gateway blocked MCP tools/call lookup_customer (request): server_blocked",
		"policy/allow Gateway redacted openai chat.completions gpt-test (request): guardrail",
	} {
		if !labels[want] {
			t.Fatalf("the session has no event %q: %v", want, labels)
		}
	}
	// Nothing of a prompt, an argument or a result is in a session event.
	if leaked := baseline.text(`SELECT count(*)::text FROM zasp_runtime_session_events v WHERE(v.organization_id,v.workspace_id,v.environment_id,v.agent_id)=($1,$2,$3,$4) AND(to_jsonb(v)::text ILIKE '%private.person%' OR to_jsonb(v)::text LIKE '%4111%' OR to_jsonb(v)::text LIKE '%078-05%' OR to_jsonb(v)::text ILIKE '%jane.customer%')`, baseline.o, baseline.w, baseline.e, agentID); leaked != "0" {
		t.Fatal("a session event holds text of a request")
	}
	// A second pass has nothing to write.
	if err := scheduler.QueryRow(ctx, `SELECT zasp_gateway_maintain(90,100)`).Scan(&maintenance); err != nil || json.Unmarshal(maintenance, &maintained) != nil || maintained.Projected != 0 {
		t.Fatalf("a second pass: %s %v", maintenance, err)
	}

	// A real MCP client through the whole path: the client of the official
	// MCP Python SDK presents the token over HTTP; the token is authenticated
	// against PostgreSQL, the request authorized and each statement fenced,
	// and the gateway forwards to the SDK's own server. Skipped where
	// python3 with the mcp package, or the scripts, are not at hand.
	realMCPClientThroughTheInstalledGateway(t, baseline, repository, surface, gateway, administrator, rawTokens["Support agent gateway"])

	// The providers' own SDKs through the whole path, the same way.
	realModelSDKsThroughTheInstalledGateway(t, baseline, repository, surface, gateway, rawTokens["Support agent gateway"])

	// The administrator removes the server; its records stay.
	removed := baseline.serve(surface, administrator, "deleteMCPGatewayServer", http.MethodDelete, serverPath, map[string]string{"id": serverID}, "", mutation(1, "gateway-server-remove"))
	if removed.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", removed.Code, removed.Body.String())
	}
	if response, err = call(agentToken, toolCall); err != nil || response.Code != http.StatusNotFound {
		t.Fatalf("a removed server: %v %+v", err, response)
	}
	if kept := baseline.text(`SELECT (count(*)>=6)::text FROM zasp_gateway_decisions WHERE server_id=$1`, serverID); kept != "true" {
		t.Fatal("the records of a removed server were removed")
	}
}

// realMCPClientThroughTheInstalledGateway registers a second gateway server
// whose upstream is the MCP Python SDK's server in a process of its own, and
// runs the SDK's client against the gateway with the raw API token.
func realMCPClientThroughTheInstalledGateway(t *testing.T, baseline *installedBaseline, repository *PostgresRepository, surface http.Handler, gateway *hostedgateway.Gateway, administrator installedPrincipal, rawToken string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	upstreamScript, _ := filepath.Abs(filepath.Join("..", "hostedgateway", "testdata", "mcp_upstream.py"))
	clientScript, _ := filepath.Abs(filepath.Join("..", "hostedgateway", "testdata", "mcp_client.py"))
	if err != nil {
		t.Log("real MCP client: skipped, python3 is not installed")
		return
	}
	if _, statErr := os.Stat(clientScript); statErr != nil {
		t.Logf("real MCP client: skipped, %s is not at hand", clientScript)
		return
	}
	if out, importErr := exec.Command(python, "-I", "-c", "import mcp, uvicorn, starlette").CombinedOutput(); importErr != nil {
		t.Logf("real MCP client: skipped, the MCP Python SDK is not installed: %s", strings.TrimSpace(string(out)))
		return
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	ctx, cancel := context.WithTimeout(baseline.ctx, 90*time.Second)
	defer cancel()
	const upstreamCredential = "Bearer upstream-credential-of-the-real-client"
	upstream := exec.CommandContext(ctx, python, "-I", upstreamScript, strconv.Itoa(port), upstreamCredential)
	upstream.Dir, upstream.Env = t.TempDir(), gatewayLocalProcessEnvironment()
	var upstreamLog strings.Builder
	upstream.Stdout, upstream.Stderr = &upstreamLog, &upstreamLog
	if err := upstream.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = upstream.Process.Kill(); _ = upstream.Wait() }()
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if connection, dialErr := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), time.Second); dialErr == nil {
			connection.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the upstream MCP server did not start: %s", upstreamLog.String())
		}
	}
	// The server is registered by its public https address, as a customer
	// would; the test's transport takes requests for that host to the local
	// process instead.
	previous := gateway.Client
	defer func() { gateway.Client = previous }()
	gateway.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "mcp.real-client.example.org" {
			return previous.Transport.RoundTrip(request)
		}
		local := request.Clone(request.Context())
		local.URL.Scheme, local.URL.Host, local.Host = "http", "127.0.0.1:"+strconv.Itoa(port), "127.0.0.1:"+strconv.Itoa(port)
		return http.DefaultTransport.RoundTrip(local)
	}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	serverID := baseline.id()
	registered := baseline.serve(surface, administrator, "putMCPGatewayServer", http.MethodPut, "/api/v1/gateway/mcp-servers/"+serverID, map[string]string{"id": serverID},
		`{"name":"Real MCP server","upstream_url":"https://mcp.real-client.example.org/mcp","enabled":true,"allowed_tools":[],"denied_tools":[]}`, map[string]string{"If-Match": installedVersion(0), "Idempotency-Key": "gateway-real-server-" + baseline.e[4:12]})
	if registered.Code != http.StatusCreated {
		t.Fatalf("register the real server: %d %s", registered.Code, registered.Body.String())
	}
	// The policy of the test refuses unapproved servers and denies tools
	// that run commands; the server is approved in the registry.
	baseline.exec(`INSERT INTO zasp_mcp_registry(organization_id,workspace_id,environment_id,identity,status,updated_by) VALUES($1,$2,$3,'host:mcp.real-client.example.org','approved',$4)`, baseline.o, baseline.w, baseline.e, administrator.identity.PrincipalID.String())

	// The front does what the API's middleware and router do: authenticate
	// the bearer token, authorize the operation, hand over a checked
	// request. The test's database logins are single connections, so
	// requests are served one at a time.
	var serial sync.Mutex
	front := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		authorization := request.Header.Get("Authorization")
		if !strings.HasPrefix(authorization, "Bearer ") {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		operation := map[string]string{http.MethodPost: "callMCPGateway", http.MethodDelete: "closeMCPGatewaySession"}[request.Method]
		if operation == "" || request.URL.Path != "/api/v1/gateway/mcp/"+serverID {
			writer.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		serial.Lock()
		defer serial.Unlock()
		identity, err := repository.Authenticate(baseline.ctx, Credential{Kind: CredentialBearerToken, Value: strings.TrimPrefix(authorization, "Bearer ")})
		if err != nil {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		identity.CredentialKind = CredentialBearerToken
		checked, err := baseline.checked(installedPrincipal{identity: identity, binding: identity.credentialBinding}, RoutedOperation{OperationID: operation, PathParameters: map[string]string{"id": serverID}})
		if err != nil {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(request.Body)
		forwarded := httptest.NewRequest(request.Method, request.URL.Path, bytes.NewReader(body)).WithContext(checked)
		forwarded.Header = request.Header.Clone()
		surface.ServeHTTP(writer, forwarded)
	}))
	defer front.Close()

	for _, mode := range []string{"legacy", "auto"} {
		client := exec.CommandContext(ctx, python, "-I", clientScript, front.URL+"/api/v1/gateway/mcp/"+serverID, rawToken, upstreamCredential, mode)
		client.Dir, client.Env = t.TempDir(), gatewayLocalProcessEnvironment()
		var clientErrors strings.Builder
		client.Stderr = &clientErrors
		out, err := client.Output()
		if err != nil {
			t.Fatalf("the MCP client (%s) failed: %v\nclient: %s\nupstream: %s", mode, err, clientErrors.String(), upstreamLog.String())
		}
		var seen struct {
			Tools []string `json:"tools"`
			Calls map[string]struct {
				IsError bool   `json:"is_error"`
				Raised  string `json:"raised"`
				Text    string `json:"text"`
			} `json:"calls"`
		}
		if err := json.Unmarshal(out, &seen); err != nil {
			t.Fatalf("client output %q: %v", out, err)
		}
		if strings.Join(seen.Tools, ",") != "lookup_customer,read_page" {
			t.Fatalf("%s: tools the client saw: %v", mode, seen.Tools)
		}
		if call := seen.Calls["lookup_customer"]; call.IsError || call.Raised != "" || call.Text != "Customer Jane, [REDACTED:pii.email], asked about: the account of [REDACTED:pii.email]" {
			t.Fatalf("%s: lookup_customer: %+v", mode, call)
		}
		for _, name := range []string{"read_page", "run_shell"} {
			if call := seen.Calls[name]; !(call.IsError || call.Raised != "") || !strings.Contains(call.Text, "Blocked by the gateway") {
				t.Fatalf("%s: %s: %+v", mode, name, call)
			}
		}
	}
	// A wrong token gets nothing.
	refused := exec.CommandContext(ctx, python, "-I", clientScript, front.URL+"/api/v1/gateway/mcp/"+serverID, "zasp_pat_"+strings.Repeat("0", 43), upstreamCredential, "legacy")
	refused.Dir, refused.Env = t.TempDir(), gatewayLocalProcessEnvironment()
	if out, err := refused.Output(); err == nil {
		t.Fatalf("a client with a wrong token was served: %s", out)
	}
	// Both runs are in the database: six decisions each, for this agent, and
	// the three tools the server listed.
	if rows := baseline.text(`SELECT count(*)::text||' '||count(*) FILTER(WHERE decision='block')::text||' '||count(DISTINCT agent_id)::text||' '||min(agent_id) FROM zasp_gateway_decisions WHERE(organization_id,workspace_id,environment_id,server_id)=($1,$2,$3,$4)`, baseline.o, baseline.w, baseline.e, serverID); rows != "12 4 1 real-mcp-client" {
		t.Fatalf("decisions of the real client=%q", rows)
	}
	if tools := baseline.text(`SELECT string_agg(name||':'||risk,',' ORDER BY name) FROM zasp_mcp_gateway_tools WHERE(organization_id,workspace_id,environment_id,server_id)=($1,$2,$3,$4)`, baseline.o, baseline.w, baseline.e, serverID); tools != "lookup_customer:read,read_page:read,run_shell:execute" {
		t.Fatalf("tools of the real server=%s", tools)
	}
	t.Log("real MCP client: the MCP Python SDK's client and server ran through the installed gateway in both modes")
}

// realModelSDKsThroughTheInstalledGateway runs the openai and anthropic
// Python SDKs against the gateway with the raw API token: the token is
// authenticated against PostgreSQL, each request is authorized, and the
// handler's two statements run fenced as the API login. The provider is the
// local stand-in of the gatewaytest package, so this says nothing about a
// real provider. Skipped where no Python with both SDKs is at hand
// (ZASP_GATEWAY_SDK_PYTHON names one).
func realModelSDKsThroughTheInstalledGateway(t *testing.T, baseline *installedBaseline, repository *PostgresRepository, surface http.Handler, gateway *hostedgateway.Gateway, rawToken string) {
	t.Helper()
	python := os.Getenv("ZASP_GATEWAY_SDK_PYTHON")
	if python == "" {
		python = "python3"
	}
	script, _ := filepath.Abs(filepath.Join("..", "hostedgateway", "testdata", "llm_sdk_client.py"))
	if _, statErr := os.Stat(script); statErr != nil {
		t.Logf("real model SDKs: skipped, %s is not at hand", script)
		return
	}
	if out, importErr := exec.Command(python, "-I", "-c", "import openai, anthropic").CombinedOutput(); importErr != nil {
		t.Logf("real model SDKs: skipped, no Python with the openai and anthropic packages: %s", strings.TrimSpace(string(out)))
		return
	}
	const providerKey = "provider-key-of-the-sdk-run"
	provider := gatewaytest.NewProvider(providerKey)
	defer provider.Server.Close()
	// The providers are named by their public https addresses, as in a
	// deployment; the test's transport takes requests for them to the
	// stand-in.
	previousClient, previousProviders := gateway.Client, gateway.Providers
	defer func() { gateway.Client, gateway.Providers = previousClient, previousProviders }()
	standIn := provider.Server.Client().Transport
	gateway.Client = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host != "api.openai.com" && request.URL.Host != "api.anthropic.com" {
			return nil, fmt.Errorf("the gateway called %s", request.URL.Host)
		}
		local := request.Clone(request.Context())
		local.URL.Host, local.Host = provider.Server.Listener.Addr().String(), provider.Server.Listener.Addr().String()
		return standIn.RoundTrip(local)
	}), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	gateway.Providers = hostedgateway.DefaultProviders()

	operations := map[string]string{"/api/v1/gateway/llm/v1/chat/completions": "createGatewayChatCompletion", "/api/v1/gateway/llm/v1/responses": "createGatewayResponse", "/api/v1/gateway/llm/v1/messages": "createGatewayMessage"}
	var serial sync.Mutex
	front := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		authorization := request.Header.Get("Authorization")
		operation := operations[request.URL.Path]
		if !strings.HasPrefix(authorization, "Bearer ") || operation == "" || request.Method != http.MethodPost {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		serial.Lock()
		defer serial.Unlock()
		identity, err := repository.Authenticate(baseline.ctx, Credential{Kind: CredentialBearerToken, Value: strings.TrimPrefix(authorization, "Bearer ")})
		if err != nil {
			writer.WriteHeader(http.StatusUnauthorized)
			return
		}
		identity.CredentialKind = CredentialBearerToken
		checked, err := baseline.checked(installedPrincipal{identity: identity, binding: identity.credentialBinding}, RoutedOperation{OperationID: operation, PathParameters: map[string]string{}})
		if err != nil {
			writer.WriteHeader(http.StatusForbidden)
			return
		}
		body, _ := io.ReadAll(request.Body)
		// The request keeps the client's context: a stream ends when the
		// SDK goes away.
		forwarded := request.Clone(gatewayCheckedContext(request.Context(), checked))
		forwarded.Body = io.NopCloser(bytes.NewReader(body))
		surface.ServeHTTP(writer, forwarded)
	}))
	defer front.Close()

	ctx, cancel := context.WithTimeout(baseline.ctx, 2*time.Minute)
	defer cancel()
	client := exec.CommandContext(ctx, python, "-I", script, front.URL, rawToken, providerKey)
	client.Dir, client.Env = t.TempDir(), gatewayLocalProcessEnvironment()
	var clientErrors strings.Builder
	client.Stderr = &clientErrors
	out, err := client.Output()
	if err != nil {
		t.Fatalf("the SDK client failed: %v\n%s", err, clientErrors.String())
	}
	versions, problems := provider.CheckSDKRun(out, rawToken)
	for _, problem := range problems {
		t.Error(problem)
	}
	// A wrong token gets nothing from the gateway, and the provider is not
	// called for it.
	calls := provider.Requests()
	refused := exec.CommandContext(ctx, python, "-I", script, front.URL, "zasp_pat_"+strings.Repeat("0", 43), providerKey)
	refused.Dir, refused.Env = t.TempDir(), gatewayLocalProcessEnvironment()
	if out, err := refused.Output(); err != nil || !strings.Contains(string(out), "AuthenticationError") || strings.Contains(string(out), "REDACTED") || provider.Requests() != calls {
		t.Fatalf("an SDK with a wrong token: %s %v, %d provider requests", out, err, provider.Requests()-calls)
	}
	// What the run left in the database: decisions of the three APIs for
	// the agent the SDKs named, the blocked ones among them, and no text.
	rows := baseline.text(`SELECT string_agg(operation||':'||n::text||':'||blocked::text,',' ORDER BY operation) FROM(SELECT operation,count(*) n,count(*) FILTER(WHERE decision='block') blocked FROM zasp_gateway_decisions
WHERE(organization_id,workspace_id,environment_id,agent_id)=($1,$2,$3,'real-sdk') AND surface='llm' GROUP BY operation) x`, baseline.o, baseline.w, baseline.e)
	if rows != "chat.completions:7:2,messages:6:1,responses:4:0" {
		t.Errorf("decisions of the SDK run=%q", rows)
	}
	if leaked := baseline.text(`SELECT count(*)::text FROM zasp_gateway_decisions d WHERE(d.organization_id,d.workspace_id,d.environment_id,d.agent_id)=($1,$2,$3,'real-sdk') AND(to_jsonb(d)::text ILIKE '%jane.doe%' OR to_jsonb(d)::text ILIKE '%owner@example%' OR to_jsonb(d)::text ILIKE '%'||$4||'%' OR to_jsonb(d)::text ILIKE '%system prompt%')`,
		baseline.o, baseline.w, baseline.e, providerKey); leaked != "0" {
		t.Error("a decision record of the SDK run holds text of a prompt, an answer or the provider's key")
	}
	t.Logf("real model SDKs: %s ran through the installed gateway", versions)
}

// gatewayCheckedContext is the checked request's context with the lifetime
// of the client's connection instead of the test's.
func gatewayCheckedContext(connection, checked context.Context) context.Context {
	ctx := connection
	for _, key := range []any{identityContextKey{}, routedOperationContextKey{}, requestAuthorizationContextKey{}, requestAuthorizerContextKey{}} {
		ctx = context.WithValue(ctx, key, checked.Value(key))
	}
	return ctx
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

// gatewayLocalProcessEnvironment is the environment of a helper process that talks
// only to this machine: the caller's, without proxy settings and without a
// certificate bundle the process may not be able to read.
func gatewayLocalProcessEnvironment() []string {
	var environment []string
	for _, entry := range os.Environ() {
		name := strings.ToUpper(strings.SplitN(entry, "=", 2)[0])
		if strings.HasSuffix(name, "_PROXY") || name == "SSL_CERT_FILE" || name == "SSL_CERT_DIR" || name == "REQUESTS_CA_BUNDLE" || name == "CURL_CA_BUNDLE" {
			continue
		}
		environment = append(environment, entry)
	}
	return append(environment, "NO_PROXY=127.0.0.1,localhost")
}

// installedWorkloadTokenIssuer creates scoped workload PATs through the signed-in
// administration path and authenticates them like production middleware.
func installedWorkloadTokenIssuer(t *testing.T, baseline *installedBaseline, repository *PostgresRepository, administrator installedPrincipal) (func(string, string) installedPrincipal, map[string]string) {
	t.Helper()
	ctx := baseline.ctx
	// Token administration needs the deployment's two identity verifiers; a
	// bare installation gets a pair here, registered by the operator login.
	if registered := baseline.text(`SELECT count(*)::text FROM zasp_authorization80_identity.verifiers`); registered == "0" {
		seed := bytes.Repeat([]byte{0x63}, 32)
		session, sessionErr := authorization.NewIdentitySessionKey(seed)
		webhook, webhookErr := authorization.NewIdentityWebhookKey(seed)
		if sessionErr != nil || webhookErr != nil {
			t.Fatal(sessionErr, webhookErr)
		}
		operator := baseline.login("zasp_operator")
		audience := sha256.Sum256([]byte("https://zasp.test.invalid"))
		for statement, key := range map[string][2]any{
			`SELECT zasp_authorization80_identity.register_session($1,$2,$3,$4,$5,$6)`: {session.Version(), session.Verifier()},
			`SELECT zasp_authorization80_identity.register_webhook($1,$2,$3,$4,$5,$6)`: {webhook.Version(), webhook.Verifier()},
		} {
			if _, err := operator.Exec(ctx, statement, key[0], key[1], hex.EncodeToString(audience[:]), "project-test-installed", "zasp_svc_api", ""); err != nil {
				t.Fatalf("register identity verifier: %v", err)
			}
		}
	}
	rawTokens := map[string]string{}
	token := func(name string, permissions string) installedPrincipal {
		t.Helper()
		raw := "zasp_pat_" + strings.ReplaceAll(baseline.id()[4:], "-", "") + strings.Repeat("A", 11)
		mutation := administrationMutation{Operation: "createAPIToken", ID: baseline.id(), Name: name, WorkspaceID: baseline.w, EnvironmentID: baseline.e, Permissions: json.RawMessage(permissions), ExpiresAt: time.Now().UTC().Add(time.Hour),
			IdempotencyKey: "create-token-" + strings.ReplaceAll(name, " ", "-") + "-" + baseline.e[4:12], GrantID: baseline.id(), AuditID: baseline.id(), revealKey: bytes.Repeat([]byte{0x52}, 32)}
		if err := prepareAPITokenReveal(administrator.identity, &mutation, mutation.Operation, raw, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		checked, err := baseline.checked(administrator, RoutedOperation{OperationID: "createAPIToken", PathParameters: map[string]string{"id": mutation.ID}})
		if err != nil {
			t.Fatalf("authorize createAPIToken: %v", err)
		}
		created, err := repository.MutateAdministration(checked, administrator.identity, mutation)
		if err != nil || !bytes.Contains(created, []byte(mutation.ID)) || bytes.Contains(created, []byte(raw)) {
			t.Fatalf("create token %s with %s: %s %v", name, permissions, created, err)
		}
		identity, err := repository.Authenticate(ctx, Credential{Kind: CredentialBearerToken, Value: raw})
		if err != nil || identity.CredentialKind != CredentialBearerToken || identity.PrincipalID != administrator.identity.PrincipalID || identity.Scope != baseline.scope {
			t.Fatalf("authenticate token %s: %+v %v", name, identity, err)
		}
		rawTokens[name] = raw
		return installedPrincipal{identity: identity, binding: identity.credentialBinding}
	}
	return token, rawTokens
}
