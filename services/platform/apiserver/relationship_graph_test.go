package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

// A graph cursor cannot change the relationship root, direction, filter,
// tenant scope, or page size. Unknown query parameters are rejected before
// accessing the repository.
func TestRelationshipGraphQuery(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	next := riskFindingID
	stub := &riskRepositoryStub{graph: relationshipGraphPage{Items: []relationshipGraphEdge{}, Coverage: []relationshipGraphCoverage{}, Total: 2, NextID: &next}}
	h := newRiskTestHandler(t, stub)
	path := "https://app.zasp.test/api/v1/relationship-graph?root_id=" + riskNodeOne + "&direction=outgoing&state=present&limit=1"
	get := func(target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, riskRequest(t, identity, "getRelationshipGraph", http.MethodGet, target, ""))
		return w
	}
	w := get(path)
	var page struct {
		PageInfo struct {
			Cursor string `json:"next_cursor"`
		} `json:"page_info"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || page.PageInfo.Cursor == "" {
		t.Fatalf("first page: %d %s", w.Code, w.Body.String())
	}
	target := path + "&cursor=" + url.QueryEscape(page.PageInfo.Cursor)
	if w = get(target); w.Code != 200 || stub.after != next {
		t.Fatalf("second page: %d after=%q", w.Code, stub.after)
	}
	calls := stub.pageCalls
	for _, bad := range []string{strings.Replace(target, riskNodeOne, riskNodeTwo, 1), strings.Replace(target, "outgoing", "incoming", 1), strings.Replace(target, "present", "removed", 1), strings.Replace(target, "limit=1", "limit=2", 1), path + "&root_id=" + riskNodeTwo, path + "&environment_id=" + riskNodeTwo, path + "&state=present"} {
		if w = get(bad); w.Code < 400 || stub.pageCalls != calls {
			t.Fatalf("invalid query reached repository: %d", w.Code)
		}
	}
	args := []any{identity.Scope.OrganizationID().String(), identity.Scope.WorkspaceID().String(), identity.Scope.EnvironmentID().String(), riskNodeOne, "outgoing", "present", "", 1}
	g := RequestAuthorization{Identity: identity, OperationID: "getRelationshipGraph", Collection: true}
	if !authorizationStatementAllowed(g, relationshipGraphSQL, args) {
		t.Fatal("expected graph statement")
	}
	args[2] = riskNodeTwo
	if authorizationStatementAllowed(g, relationshipGraphSQL, args) {
		t.Fatal("admitted a different environment")
	}
}

func TestInstalledRelationshipGraphRead(t *testing.T) {
	b := startInstalledV2Baseline(t)
	reviewer := b.member("read_only_viewer", "view")
	from, to, edge, hidden, hiddenEdge, snapshot, syncID, integration := b.id(), b.id(), b.id(), b.id(), b.id(), b.id(), b.id(), b.id()
	digest := b.text("SELECT value FROM public.zasp_schema_metadata WHERE key='typed_inventory_rule_catalog_digest'")
	b.seed(func() {
		seedTypedInventoryAgent(b.exec, b.o, b.w, b.e, reviewer.identity.PrincipalID.String(), from, integration, syncID, snapshot, b.id(), digest)
		for id, native := range map[string]string{to: "visible-role", hidden: "hidden-role"} {
			b.exec(`INSERT INTO zasp_inventory_entities SELECT (jsonb_populate_record(NULL::zasp_inventory_entities,to_jsonb(src)||jsonb_build_object('id',$2::text,'product_kind','identity','display_name',$3::text,'winning_source_native_id',$3::text))).* FROM zasp_inventory_entities src WHERE src.id=$1 AND src.organization_id=$4`, from, id, native, b.o)
			b.exec(`INSERT INTO zasp_inventory_source_observations SELECT (jsonb_populate_record(NULL::zasp_inventory_source_observations,to_jsonb(src)||jsonb_build_object('entity_id',$2::text,'product_kind','identity','source_native_id',$3::text,'display_name',$3::text,'source_kind','kubernetes_service_account'))).* FROM zasp_inventory_source_observations src WHERE src.entity_id=$1 AND src.organization_id=$4`, from, id, native, b.o)
		}
		for id, target := range map[string]string{edge: to, hiddenEdge: hidden} {
			b.exec(`INSERT INTO zasp_inventory_relationships(organization_id,workspace_id,environment_id,id,integration_id,source,snapshot_id,from_entity_id,to_entity_id,kind,source_native_id,state,first_seen_at,last_seen_at) VALUES ($1,$2,$3,$4,$5,'kubernetes',$6,$7,$8,'uses_identity',$4,'present',now(),now())`, b.o, b.w, b.e, id, integration, snapshot, from, target)
			b.exec(`INSERT INTO zasp_discovery_snapshot_projection_items(organization_id,workspace_id,environment_id,snapshot_id,integration_id,source,section,item_id,payload)
   VALUES($1,$2,$3,$4,$5,'kubernetes','relationships',$6,jsonb_build_object('id',$6::text,'kind','uses_identity','from_entity_id',$7::text,'to_entity_id',$8::text,'source_native_id',$6::text,'attributes',jsonb_build_object('authority_scope','namespace/default','evidence_kind','configured','record_id',$6::text)))`, b.o, b.w, b.e, snapshot, integration, id, from, target)
		}
		b.exec(`INSERT INTO zasp_discovery_snapshot_projection_items(organization_id,workspace_id,environment_id,snapshot_id,integration_id,source,section,item_id,payload)
   VALUES($1,$2,$3,$4,$5,'kubernetes','entities',$6,jsonb_build_object('id',$6::text,'attributes',jsonb_build_object('coverage','complete','authority_scope','namespace/default','coverage_record','/api/v1/namespaces/default/serviceaccounts')))`, b.o, b.w, b.e, snapshot, integration, from)
	})
	b.authorizer.Checker = authorizationDecisionFunc(func(_ context.Context, q authorization.CheckRequest) (authorization.Decision, error) {
		return authorization.Decision{Allowed: q.Permission == "view" && q.ResourceID != hidden && q.ResourceID != syncID, ModelID: installedModel}, nil
	})
	repo := &PostgresRepository{database: b.product}
	handler, err := newRiskHTTPHandler(repo, []byte("0123456789abcdef0123456789abcdef"), nil, &findingTicketCreatorStub{})
	if err != nil {
		t.Fatal(err)
	}
	type response struct {
		Items    []relationshipGraphEdge     `json:"items"`
		Total    int                         `json:"total_count"`
		Coverage []relationshipGraphCoverage `json:"coverage"`
	}
	get := func(server *installedBaseline, p installedPrincipal, root, direction string, status int) response {
		t.Helper()
		r := server.serve(handler, p, "getRelationshipGraph", http.MethodGet, "/api/v1/relationship-graph?root_id="+root+"&direction="+direction, nil, "", nil)
		if r.Code != status {
			t.Fatalf("%s %s = %d %s", root, direction, r.Code, r.Body.String())
		}
		var body response
		if status == http.StatusOK && json.Unmarshal(r.Body.Bytes(), &body) != nil {
			t.Fatalf("invalid JSON %s", r.Body.String())
		}
		if strings.Contains(r.Body.String(), hidden) || strings.Contains(r.Body.String(), hiddenEdge) || strings.Contains(r.Body.String(), syncID) {
			t.Fatal("response disclosed a denied reference")
		}
		return body
	}
	outgoing := get(b, reviewer, from, "outgoing", 200)
	if outgoing.Total != 1 || len(outgoing.Items) != 1 || outgoing.Items[0].ID != edge || outgoing.Items[0].State != "present" || len(outgoing.Items[0].History) != 1 ||
		outgoing.Items[0].History[0].RecordID != edge || len(outgoing.Coverage) != 1 || outgoing.Coverage[0].Coverage != "complete" {
		t.Fatalf("outgoing %#v", outgoing)
	}
	incoming := get(b, reviewer, to, "incoming", 200)
	if incoming.Total != 1 || incoming.Items[0].ID != edge {
		t.Fatalf("reverse %#v", incoming)
	}
	get(b, reviewer, hidden, "both", 404)
	foreign := startInstalledV2Baseline(t)
	get(foreign, foreign.member("read_only_viewer", "view"), from, "both", 404)
}
