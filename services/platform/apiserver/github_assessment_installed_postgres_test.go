package apiserver

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestE01GitHubCoverageOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	viewer := b.member("read_only_viewer", "view")
	integration, connection, credential := b.id(), b.id(), b.id()
	completeRevision, interruptedRevision := strings.Repeat("a", 40), strings.Repeat("b", 40)
	interrupted := b.id()
	var repoIDs [6]string
	b.seed(func() {
		b.exec(`INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,state)
VALUES($1,$2,$3,$4,'github','collector-v1','GitHub','{"authorization_mode":"github_app"}','active')`, b.o, b.w, b.e, integration)
		b.exec(`INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at)
VALUES($1,$2,$3,$4,$5,'github','ref:github/installation/123456','verified',now())`, b.o, b.w, b.e, integration, connection)
		b.exec(`INSERT INTO zasp_connector_credentials(organization_id,workspace_id,environment_id,integration_id,id,provider,credential_class,credential_reference,version,metadata)
VALUES($1,$2,$3,$4,$5,'github','github_installation_reference','ref:github/installation/123456',1,'{"source":"nango","installation_id":"123456","account_id":"101"}')`, b.o, b.w, b.e, integration, credential)
		for n := range repoIDs {
			repoIDs[n] = b.id()
			name := fmt.Sprintf("repo-%d", n)
			b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'github_repository','acme/'||$5,'active',now(),now(),'tool','github')`, b.o, b.w, b.e, repoIDs[n], name)
			b.exec(`INSERT INTO zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,entity_id,source,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,stable_fields)
VALUES($1,$2,$3,$4,$5,'github','github:repository:'||$6::bigint::text,$7,'present','{"default_branch":"main"}',now(),now(),'github','github_repository',jsonb_build_object('installation_id','123456','owner','acme','repository',$8::text))`,
				b.o, b.w, b.e, integration, repoIDs[n], n+1, b.id(), name)
			if n >= 3 {
				continue
			}
			b.exec(`INSERT INTO zasp_code_cloud.github_selections(organization_id,workspace_id,environment_id,integration_id,repository_id,enabled,selected_by)
VALUES($1,$2,$3,$4,$5,true,$6)`, b.o, b.w, b.e, integration, repoIDs[n], viewer.identity.PrincipalID.String())
			b.exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,requested_at,finished_at,receipt)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,'package-lock.json',$9,123456,101,$10,'complete',now()-interval '1 day',now()-interval '23 hours','{}')`,
				b.o, b.w, b.e, integration, repoIDs[n], b.id(), viewer.identity.PrincipalID.String(), completeRevision, credential, n+1)
		}
		b.exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,lease,lease_expires_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,'package-lock.json',$9,123456,101,3,'running',gen_random_uuid(),now()-interval '5 minutes')`,
			b.o, b.w, b.e, integration, repoIDs[2], interrupted, viewer.identity.PrincipalID.String(), interruptedRevision, credential)
	})
	checker := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == repoIDs[5] {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return checker.Check(ctx, request)
	})
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	handler, err := NewDiscoveryPublicHTTPHandler(&DiscoveryRepository{database: b.product, schema: DiscoveryExecutionSchemaVersion}, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	response := b.serve(handler, viewer, "listGitHubRepositories", http.MethodGet, "/api/v1/integrations/"+integration+"/repositories", map[string]string{"id": integration}, "", nil)
	var body struct {
		Items []struct {
			ID, Coverage, Reason string
			Enabled              bool   `json:"scan_enabled"`
			Assessment           string `json:"assessment_id"`
			LastRevision         string `json:"last_complete_revision"`
			LastCompleted        string `json:"last_completed_at"`
		} `json:"items"`
	}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil || len(body.Items) != 5 {
		t.Fatalf("repository assessment coverage = %d %s", response.Code, response.Body)
	}
	complete, enabled, unknown, unassessed := 0, 0, 0, 0
	for _, item := range body.Items {
		if item.Enabled {
			enabled++
		}
		switch item.Coverage {
		case "complete":
			complete++
		case "unassessed":
			unassessed++
		case "unknown":
			unknown++
			if item.ID != repoIDs[2] || item.Assessment != interrupted || item.Reason != "assessment_interrupted" || item.LastRevision != completeRevision || item.LastCompleted == "" {
				t.Fatalf("interrupted run erased successful evidence: %+v", item)
			}
		}
	}
	if complete != 2 || enabled != 3 || unknown != 1 || unassessed != 2 || strings.Contains(response.Body.String(), repoIDs[5]) {
		t.Fatalf("coverage counts crossed authorization or conflated history: %s", response.Body)
	}
	if status := b.text(`SELECT status FROM zasp_code_cloud.github_assessments WHERE id=$1`, interrupted); status != "running" {
		t.Fatalf("coverage read changed interrupted job's durable status to %q", status)
	}
}
