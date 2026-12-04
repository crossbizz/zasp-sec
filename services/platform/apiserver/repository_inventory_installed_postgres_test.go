package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
	"github.com/zasp-ai/zasp-sec/services/platform/inventoryprojection"
)

func TestTG01RepositoryIdentityOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	viewer := b.member("read_only_viewer", "view")
	repositoryID, toolID, integration, sync, snapshot, evidence, toolEvidence := b.id(), b.id(), b.id(), b.id(), b.id(), b.id(), b.id()
	b.seed(func() {
		seedTypedInventoryAgent(b.exec, b.o, b.w, b.e, viewer.identity.PrincipalID.String(), repositoryID, integration, sync, snapshot, evidence, fmt.Sprintf("%x", inventoryprojection.RuleCatalogDigest()))
		b.exec(`UPDATE zasp_integrations SET kind='github' WHERE (organization_id,workspace_id,environment_id,id)=($1,$2,$3,$4)`, b.o, b.w, b.e, integration)
		b.exec(`UPDATE zasp_discovery_snapshots SET source='github' WHERE id=$1`, snapshot)
		b.exec(`UPDATE zasp_inventory_evidence SET source='github' WHERE id=$1`, evidence)
		b.exec(`UPDATE zasp_inventory_entities SET kind='github_repository',product_kind='tool',display_name='acme/original',winning_provider='github',winning_source='github',winning_source_native_id='github:repository:41' WHERE id=$1`, repositoryID)
		b.exec(`UPDATE zasp_inventory_source_observations SET source='github',provider='github',source_kind='github_repository',product_kind='tool',display_name='acme/original',source_native_id='github:repository:41',identity_namespace='github_repository' WHERE entity_id=$1`, repositoryID)
		b.exec(`INSERT INTO zasp_inventory_entities SELECT (jsonb_populate_record(ent,jsonb_build_object('id',$2::text,
 'kind','github_mcp_tool','display_name','Declared MCP Tool','winning_source_native_id','github:repository:41:mcp:tool','winning_evidence_id',$3::text))).*
FROM zasp_inventory_entities ent WHERE id=$1`, repositoryID, toolID, toolEvidence)
		b.exec(`INSERT INTO zasp_inventory_evidence SELECT (jsonb_populate_record(ev,jsonb_build_object('id',$2::text,
 'entity_id',$3::text,'artifact_reference',$2::text,'artifact_key','native-purpose/tool.json','object_reference','s3://zasp-evidence/native-purpose/tool.json'))).*
FROM zasp_inventory_evidence ev WHERE id=$1`, evidence, toolEvidence, toolID)
		b.exec(`INSERT INTO zasp_inventory_source_observations SELECT (jsonb_populate_record(obs,jsonb_build_object('entity_id',$2::text,
 'identity_namespace','github_mcp_tool','source_kind','github_mcp_tool','source_native_id','github:repository:41:mcp:tool','display_name','Declared MCP Tool','evidence_id',$3::text))).*
FROM zasp_inventory_source_observations obs WHERE entity_id=$1`, repositoryID, toolID, toolEvidence)
	})
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	handler, err := newInventoryHTTPHandler(&PostgresInventoryRepository{database: b.product}, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	readList := func(path string, count int) []InventorySummary {
		t.Helper()
		response := b.serve(handler, viewer, "listTools", http.MethodGet, path, nil, "", nil)
		var page struct {
			Items []InventorySummary `json:"items"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || len(page.Items) != count {
			t.Fatalf("repository/tool list = %d %s", response.Code, response.Body)
		}
		return page.Items
	}
	readDetail := func(id, kind, retainedEvidence string) InventoryDetail {
		t.Helper()
		response := b.serve(handler, viewer, "getTool", http.MethodGet, "/api/v1/tools/"+id, map[string]string{"id": id}, "", nil)
		var detail InventoryDetail
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &detail) != nil ||
			detail.Summary.ID != id || detail.Summary.SourceKind != kind || detail.Summary.EvidenceID != retainedEvidence {
			t.Fatalf("legacy tool detail = %d %s", response.Code, response.Body)
		}
		return detail
	}
	const repositories = "/api/v1/tools?class=repository"
	legacyRepository := readDetail(repositoryID, "github_repository", evidence)
	readDetail(toolID, "github_mcp_tool", toolEvidence)
	if visible := readList(repositories, 1)[0]; visible.ID != legacyRepository.Summary.ID || visible.EvidenceID != evidence {
		t.Fatalf("T-G01 identity changed on the repository route: %#v", visible)
	}
	readList("/api/v1/tools", 2)
	for range 2 {
		b.seed(func() {
			b.exec(`UPDATE zasp_inventory_entities SET display_name='acme/renamed' WHERE id=$1 AND winning_source_native_id='github:repository:41'`, repositoryID)
			b.exec(`UPDATE zasp_inventory_source_observations SET display_name='acme/renamed' WHERE entity_id=$1 AND source_native_id='github:repository:41'`, repositoryID)
		})
		if visible := readList(repositories, 1)[0]; visible.ID != repositoryID || visible.Name != "acme/renamed" || visible.EvidenceID != evidence {
			t.Fatalf("T-G01 provider rename/replay changed identity: %#v", visible)
		}
	}
	checker := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == repositoryID {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return checker.Check(ctx, request)
	})
	readList(repositories, 0)
	readDetail(toolID, "github_mcp_tool", toolEvidence)
	if _, err := b.checked(viewer, RoutedOperation{OperationID: "getTool", PathParameters: map[string]string{"id": repositoryID}}); !errors.Is(err, ErrAuthorizationDenied) {
		t.Fatalf("revoked repository deep link = %v", err)
	}
}
