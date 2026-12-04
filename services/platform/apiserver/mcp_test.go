package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/mcpserver"
)

func TestProductMCPRechecksToolRouteAndTenantScope(t *testing.T) {
	seen := []string{}
	product := &evidencePackProduct{}
	dependency := func() http.Handler { return &evidencePackDependencyStub{product: product, operations: &seen} }
	composition, err := NewComposition(Dependencies{Session: handlerResponse("session"), Identity: handlerResponse("identity"), Inventory: dependency(), Risk: dependency(), Workflow: dependency(), Connector: handlerResponse("connector")})
	if err != nil {
		t.Fatal(err)
	}
	identity := fixtureRequestIdentity(t)
	server, err := NewProductMiddleware(ProductSecurity{PublicOrigin: "https://app.zasp.test", MaximumBodyBytes: 16384, GenerateCorrelationID: func() string { return testCorrelationID }, Authenticate: func(_ context.Context, c Credential) (RequestIdentity, error) {
		if c.Value != "fixture" {
			return RequestIdentity{}, ErrAuthenticationRequired
		}
		return identity, nil
	}}, composition)
	if err != nil {
		t.Fatal(err)
	}
	call := func(bearer, origin, method, params string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", "https://app.zasp.test/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	if w := call("", "", "tools/list", "{}"); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous %d", w.Code)
	}
	if w := call("fixture", "https://elsewhere.example", "tools/list", "{}"); w.Code != http.StatusForbidden {
		t.Fatalf("foreign origin %d", w.Code)
	}
	w := call("fixture", "", "tools/list", "{}")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "list_agents") || !strings.Contains(w.Body.String(), "get_finding") || strings.Contains(w.Body.String(), "inspect_session") || strings.Contains(w.Body.String(), "propose_policy") || strings.Contains(w.Body.String(), "request_containment") || strings.Contains(w.Body.String(), "trigger_verification") {
		t.Fatalf("tool list %d %s", w.Code, w.Body)
	}
	w = call("fixture", "", "tools/call", `{"name":"get_attack_path","arguments":{"id":"`+packAgent+`"}}`)
	if w.Code != 200 || !json.Valid(w.Body.Bytes()) || len(seen) != 1 || seen[0] != "getAttackPath" {
		t.Fatalf("tool route %d %s %v", w.Code, w.Body, seen)
	}
	w = call("fixture", "", "tools/call", `{"name":"get_posture_summary","arguments":{"id":"`+packAgent+`"}}`)
	if len(seen) != 1 {
		t.Fatalf("browser-only call reached handler: %s", w.Body)
	}
	for _, action := range []string{"propose_policy", "request_containment", "trigger_verification"} {
		w := call("fixture", "", "tools/call", `{"name":"`+action+`","arguments":{"id":"`+packAgent+`"}}`)
		if !strings.Contains(w.Body.String(), "error") || len(seen) != 1 {
			t.Fatalf("read-only token reached action %s: %s", action, w.Body)
		}
	}
}

// T-G14-a and T-G14-b cover get_finding. Each invocation reaches the same
// composed product operation and sees its current authorization result.
func TestTG14FindingMCPUsesCurrentProductRead(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	id := packAgent
	readAllowed := true
	calls := 0
	finding := `{"id":"` + id + `","title":"Review scoped dependency","status":"open"}`
	risk := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		i, ok := IdentityFromRequest(r)
		op, routed := RoutedOperationFromRequest(r)
		if !ok || !routed || op.OperationID != "getFinding" || op.PathParameters["id"] != id ||
			i.Scope != identity.Scope || i.PrincipalID != identity.PrincipalID {
			t.Fatal("finding request lost the normal product operation or scope")
		}
		if !readAllowed {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(finding))
	})
	composition, err := NewComposition(Dependencies{
		Session: handlerResponse("session"), Identity: handlerResponse("identity"),
		Inventory: handlerResponse("inventory"), Risk: risk,
		Workflow: handlerResponse("workflow"), Connector: handlerResponse("connector"),
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewProductMiddleware(ProductSecurity{PublicOrigin: "https://app.zasp.test", MaximumBodyBytes: 16384,
		GenerateCorrelationID: func() string { return testCorrelationID },
		Authenticate: func(_ context.Context, c Credential) (RequestIdentity, error) {
			if c.Value != "fixture" {
				return RequestIdentity{}, ErrAuthenticationRequired
			}
			return identity, nil
		},
	}, composition)
	if err != nil {
		t.Fatal(err)
	}
	send := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(method, "https://app.zasp.test"+path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer fixture")
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Accept", "application/json, text/event-stream")
		response := httptest.NewRecorder()
		server.ServeHTTP(response, request)
		return response
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_finding","arguments":{"id":"` + id + `"}}}`
	direct := send("GET", "/api/v1/findings/"+id, "")
	response := send("POST", "/mcp", body)
	var reply struct {
		Result struct {
			Content []struct{ Text string }
			IsError bool
		}
	}
	if direct.Code != http.StatusOK || response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &reply) != nil ||
		reply.Result.IsError || len(reply.Result.Content) != 1 || reply.Result.Content[0].Text != direct.Body.String() {
		t.Fatalf("product and MCP differed: API %d %s, MCP %d %s", direct.Code, direct.Body, response.Code, response.Body)
	}
	readAllowed = false
	response = send("POST", "/mcp", body)
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &reply) != nil ||
		!reply.Result.IsError || strings.Contains(response.Body.String(), "Review scoped dependency") || calls != 3 {
		t.Fatalf("denied read returned previous evidence: %d %s (%d reads)", response.Code, response.Body, calls)
	}
}

func TestMCPReviewReadsExactPendingApprovalAndCase(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	ref := packAgent
	payload := ""
	wantPath := ""
	reads := 0
	router := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads++
		if r.Method != http.MethodGet || r.URL.Path != wantPath || r.URL.RawQuery != "" {
			t.Fatalf("review attempted unexpected operation %s %s", r.Method, r.URL)
		}
		_, _ = w.Write([]byte(payload))
	})
	r := httptest.NewRequest("POST", "/mcp", nil)
	r = r.WithContext(context.WithValue(r.Context(), productRouterContextKey{}, http.Handler(router)))
	routes := map[string]string{"getSecurityAgentApproval": "/api/v1/security-agent-approvals/{id}", "getSecurityCaseVerification": "/api/v1/security-agents/cases/{id}/verify"}
	check := func(name string, allowed bool, surface string) {
		t.Helper()
		status, raw := mcpReview(r, identity, routes, name, mcpserver.Proposal{Reference: ref})
		if !allowed {
			if status != http.StatusNotFound || len(raw) != 0 {
				t.Fatalf("unavailable handoff: %d %s", status, raw)
			}
			return
		}
		var review struct {
			URL    string `json:"review_url"`
			Record string `json:"record_id"`
		}
		if status != 200 || json.Unmarshal(raw, &review) != nil || review.Record != ref {
			t.Fatal("missing handoff", status, string(raw))
		}
		u, err := url.ParseRequestURI(review.URL)
		if err != nil || u.Path != surface || u.Query().Get("entity_id") != ref || u.Query().Get("environment_id") != identity.Scope.EnvironmentID().String() {
			t.Fatalf("wrong scope or target: %s", review.URL)
		}
	}
	wantPath = "/api/v1/security-agent-approvals/" + ref
	approval := SecurityAgentApproval{ID: ref, State: "pending", ExpiresAt: time.Now().Add(time.Minute), Context: &SecurityAgentApprovalContext{Action: "isolate_session"}}
	raw, _ := json.Marshal(approval)
	payload = string(raw)
	check("request_containment", true, "/protect/approvals")
	approval.State = "approved"
	raw, _ = json.Marshal(approval)
	payload = string(raw)
	check("request_containment", false, "")
	approval.State = "pending"
	approval.Context.Action = "other"
	raw, _ = json.Marshal(approval)
	payload = string(raw)
	check("request_containment", false, "")
	wantPath = "/api/v1/security-agents/cases/" + ref + "/verify"
	payload = `{"case_id":"` + ref + `","state":"open","reason":"owner_fixture_required"}`
	check("trigger_verification", true, "/protect/security-agents")
	payload = `{"case_id":"` + ref + `","state":"open","reason":"remediation_pending"}`
	check("trigger_verification", false, "")
	if reads != 5 {
		t.Fatal("unexpected request count", reads)
	}
}
