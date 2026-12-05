package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

// T-G04-a/b and T-G05-a/b exercise the installed outbox lease and the signed
// product graph across lag, rebuild, shared endpoints, and bounded paging.
func TestTG04TG05CodeCloudGraphOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	owner := b.member("read_only_viewer", "view")
	other := b.member("read_only_viewer", "view")
	shared, restricted := b.id(), b.id()
	installedIntegration, installedSnapshot := b.id(), b.id()
	b.seed(func() {
		b.exec(`INSERT INTO public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_integration_id,winning_provider,winning_source)
VALUES($1,$2,$3,$4,'repository','Shared repository','active',now(),now(),'asset',$6,'github','github'),($1,$2,$3,$5,'repository','Restricted repository','active',now(),now(),'asset',$6,'github','github')`,
			b.o, b.w, b.e, shared, restricted, installedIntegration)
		b.exec(`INSERT INTO public.zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,source,entity_id,source_native_id,snapshot_id,source_state,first_seen_at,last_seen_at,source_kind)
VALUES($1,$2,$3,$4,'github',$5,'shared',$7,'present',now(),now(),'repository'),($1,$2,$3,$4,'github',$6,'restricted',$7,'present',now(),now(),'repository')`,
			b.o, b.w, b.e, installedIntegration, shared, restricted, installedSnapshot)
	})
	check := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.PrincipalID == other.identity.PrincipalID.String() && request.ResourceID == restricted {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return check.Check(ctx, request)
	})
	type observation struct {
		FindingID    string `json:"finding_id"`
		OccurrenceID string `json:"occurrence_id"`
	}
	at := time.Now().UTC().Add(-time.Minute)
	makeOccurrence := func(key, source, evidence string, observed time.Time) map[string]any {
		return map[string]any{"group_key": "code-cloud-graph", "observation_key": key, "finding_type": "code", "title": "Scoped graph fixture", "severity": "high",
			"surface": "repository", "location": "src/fixture.ts", "observed_at": observed, "evidence_id": evidence,
			"subject_kind": "asset", "subject_id": source, "anchor_kind": "asset", "anchor_id": shared}
	}
	apply := func(items ...map[string]any) []observation {
		t.Helper()
		payload, err := json.Marshal(items)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		var result []observation
		if err := b.admin.QueryRow(b.ctx, `SELECT zasp_code_cloud.apply_observations($1,$2,$3,$4::jsonb)`, b.o, b.w, b.e, payload).Scan(&raw); err != nil || json.Unmarshal(raw, &result) != nil || len(result) != len(items) {
			t.Fatalf("commit observations: %s %v", raw, err)
		}
		return result
	}
	privateEvidence := b.id()
	items := []map[string]any{makeOccurrence("shared", shared, b.id(), at)}
	for i := 0; i < 12; i++ {
		items = append(items, makeOccurrence(b.id(), restricted, privateEvidence, at))
	}
	rows := apply(items...)
	if replay := apply(items...); !reflect.DeepEqual(rows, replay) {
		t.Fatalf("committed replay allocated new identities: %v", replay)
	}
	finding := rows[0].FindingID
	handler, err := newRiskHTTPHandler(&PostgresRepository{database: b.product}, []byte(strings.Repeat("g", 32)), time.Now,
		FindingTicketCreatorFunc(func(context.Context, FindingTicketCommand) (FindingTicket, error) {
			return FindingTicket{}, ErrRepositoryUnavailable
		}))
	if err != nil {
		t.Fatal(err)
	}
	type page struct {
		Total int                     `json:"total_count"`
		Items []relationshipGraphEdge `json:"items"`
		Info  struct {
			Cursor string `json:"next_cursor"`
			More   bool   `json:"has_more"`
		} `json:"page_info"`
	}
	read := func(actor installedPrincipal, root, cursor string) (page, string) {
		t.Helper()
		query := url.Values{"root_id": {root}, "limit": {"2"}}
		if cursor != "" {
			query.Set("cursor", cursor)
		}
		response := b.serve(handler, actor, "getRelationshipGraph", http.MethodGet, "/api/v1/relationship-graph?"+query.Encode(), nil, "", nil)
		var value page
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &value) != nil {
			raw, err := b.fenced("zasp_svc_api", actor, RoutedOperation{OperationID: "getRelationshipGraph"}, relationshipGraphSQL, b.o, b.w, b.e, root, "both", "", "", 2)
			t.Fatalf("read signed graph: %d %s, native %s %v", response.Code, response.Body, raw, err)
		}
		return value, response.Body.String()
	}
	anonymous := b.serve(handler, other, "getRelationshipGraph", http.MethodGet, "/api/v1/relationship-graph?root_id="+restricted+"&limit=2", nil, "", nil)
	if anonymous.Code != http.StatusNotFound || strings.Contains(anonymous.Body.String(), "Restricted repository") {
		t.Fatalf("restricted root leaked: %d %s", anonymous.Code, anonymous.Body)
	}
	publicPage, original := read(other, finding, "")
	if publicPage.Total != 1 || len(publicPage.Items) != 1 || publicPage.Info.More || publicPage.Items[0].Coverage != "projection_pending" ||
		publicPage.Items[0].ToID != shared || strings.Contains(original, privateEvidence) || strings.Contains(original, restricted) {
		t.Fatalf("pending graph leaked unauthorized fan-out or evidence: %s", original)
	}
	findings := b.serve(handler, other, "getFinding", http.MethodGet, "/api/v1/findings/"+finding, map[string]string{"id": finding}, "", nil)
	if findings.Code != http.StatusOK || strings.Contains(findings.Body.String(), privateEvidence) {
		t.Fatalf("finding unavailable during projection lag: %d %s", findings.Code, findings.Body)
	}
	seen := map[string]bool{}
	for cursor := ""; ; {
		p, _ := read(owner, finding, cursor)
		if p.Total != 13 || len(p.Items) > 2 {
			t.Fatalf("unbounded traversal or unreconciled count: %+v", p)
		}
		for _, edge := range p.Items {
			if seen[edge.ID] || edge.FromID != finding || !stringIn(edge.ToID, shared, restricted) || edge.Coverage != "projection_pending" {
				t.Fatalf("invalid outgoing edge: %+v", edge)
			}
			seen[edge.ID] = true
		}
		if !p.Info.More {
			break
		}
		cursor = p.Info.Cursor
	}
	if len(seen) != 13 {
		t.Fatalf("pagination lost edges: %v", seen)
	}
	graph, search, operator := b.login("zasp_svc_projection_graph"), b.login("zasp_svc_projection_search"), b.login("zasp_operator")
	type claimed struct {
		Organization string `json:"organization_id"`
		Occurrence   string `json:"occurrence_id"`
		Edge         string `json:"edge_id"`
		Snapshot     string `json:"snapshot_id"`
		Generation   int64  `json:"generation"`
	}
	claim := func(target, token string) []claimed {
		t.Helper()
		conn := graph
		if target == "search" {
			conn = search
		}
		var raw []byte
		var values []claimed
		if err := conn.QueryRow(b.ctx, `SELECT zasp_authorization80_worker.code_cloud_projection_claim($1,$2,50,30)`, target, token).Scan(&raw); err != nil || json.Unmarshal(raw, &values) != nil {
			t.Fatalf("claim %s: %s %v", target, raw, err)
		}
		var scoped []claimed
		for _, value := range values {
			if value.Organization == b.o {
				scoped = append(scoped, value)
			}
		}
		if len(scoped) != 13 {
			t.Fatalf("claim %s selected %d scoped rows", target, len(scoped))
		}
		return scoped
	}
	firstToken, retryToken := strings.Repeat("1", 32), strings.Repeat("2", 32)
	if _, err := graph.Exec(b.ctx, `SELECT zasp_authorization80_worker.code_cloud_projection_claim('search',$1,2,30)`, firstToken); err == nil {
		t.Fatal("graph worker gained search authority")
	}
	first := claim("graph", firstToken)
	searchRows := claim("search", firstToken)
	if !reflect.DeepEqual(first, searchRows) {
		t.Fatalf("projection targets selected different identities: %v vs %v", first, searchRows)
	}
	for n := 0; n < 2; n++ {
		// Pausing or rebuilding a projection invalidates the old lease without
		// rewriting source IDs or acknowledgement identities.
		var count int64
		if err := operator.QueryRow(b.ctx, `SELECT zasp_authorization80_worker.code_cloud_projection_rebuild($1,$2,$3,'graph')`, b.o, b.w, b.e).Scan(&count); err != nil || count != 13 {
			t.Fatalf("rebuild: %d %v", count, err)
		}
		if replay := claim("graph", retryToken); !reflect.DeepEqual(first, replay) {
			t.Fatalf("reclaim changed immutable work: %v", replay)
		}
	}
	ack := func(row claimed, token string, want bool) {
		t.Helper()
		var accepted bool
		if err := graph.QueryRow(b.ctx, `SELECT zasp_authorization80_worker.code_cloud_projection_ack($1,$2,$3,$4,'graph',$5,$6,$7)`,
			b.o, b.w, b.e, row.Occurrence, row.Generation, token, strings.Repeat("a", 64)).Scan(&accepted); err != nil || accepted != want {
			t.Fatalf("graph ack: accepted=%v want=%v %v", accepted, want, err)
		}
	}
	ack(first[0], firstToken, false)
	for _, row := range first {
		ack(row, retryToken, true)
		if !seen[row.Edge] {
			t.Fatalf("SQL reader and backend writer disagree about edge %s", row.Edge)
		}
	}
	after, _ := read(other, finding, "")
	if after.Total != 1 || len(after.Items) != 1 || after.Items[0].ID != publicPage.Items[0].ID || after.Items[0].Coverage != "observed" {
		t.Fatalf("projection acknowledgement changed graph identity or stale status: %+v", after)
	}
}
