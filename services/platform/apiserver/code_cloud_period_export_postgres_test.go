package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestTE03CodeCloudPeriodEvidenceSnapshot(t *testing.T) {
	b := startInstalledV2Baseline(t)
	caller := b.member("security_admin", "view", "view_compliance")
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	hidden := b.id()
	baseChecker := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == hidden {
			return authorization.Decision{Allowed: false, ModelID: installedModel}, nil
		}
		return baseChecker.Check(ctx, request)
	})

	start := time.Now().UTC().Add(-48 * time.Hour).Truncate(time.Second)
	end := start.Add(24 * time.Hour)
	integration := b.id()
	repositories := []string{b.id(), b.id(), b.id(), b.id(), b.id()}
	b.seed(func() {
		b.exec(`INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,state) VALUES($1,$2,$3,$4,'github','v1','GitHub fixture','active')`, b.o, b.w, b.e, integration)
		for n, repository := range append(repositories, hidden) {
			b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'github_repository',$5,$6,$6,'tool','github')`, b.o, b.w, b.e, repository, fmt.Sprintf("Repository %d", n), start)
			if n >= 3 {
				continue
			}
			b.exec(`INSERT INTO zasp_code_cloud.github_selections(organization_id,workspace_id,environment_id,integration_id,repository_id,enabled,selected_by) VALUES($1,$2,$3,$4,$5,true,$6)`, b.o, b.w, b.e, integration, repository, caller.identity.PrincipalID.String())
			b.exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id,status,requested_at,finished_at,receipt)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,'package-lock.json',$9,11,12,$10,'complete',$11,$12,'{}')`, b.o, b.w, b.e, integration, repository,
				b.id(), caller.identity.PrincipalID.String(), strings.Repeat("a", 40), b.id(), n+30, start, start.Add(time.Hour))
		}
	})
	handler := &discoveryWorkflowSurface{evidenceDB: b.product}
	request := fmt.Sprintf(`{"period_start":%q,"period_end":%q}`, start.Format(time.RFC3339), end.Format(time.RFC3339))
	capture := func() *httptest.ResponseRecorder {
		return b.serve(handler, caller, "createCodeCloudPeriodExport", http.MethodPost, codeCloudPeriodExportsPath, nil, request, map[string]string{"Idempotency-Key": "period-evidence-fixture"})
	}
	first := capture()
	var pack struct {
		ID             string            `json:"id"`
		EligibleAssets int               `json:"eligible_assets"`
		AssessedAssets int               `json:"assessed_assets"`
		UnknownAssets  int               `json:"unknown_assets"`
		Assets         []json.RawMessage `json:"assets"`
	}
	if first.Code != http.StatusOK || json.Unmarshal(first.Body.Bytes(), &pack) != nil || !validProductID(pack.ID) ||
		pack.EligibleAssets != 5 || pack.AssessedAssets != 3 || pack.UnknownAssets != 2 || len(pack.Assets) != 5 || strings.Contains(first.Body.String(), hidden) {
		t.Fatalf("snapshot did not reconcile scope and coverage: %d %s", first.Code, first.Body)
	}
	load := func() *httptest.ResponseRecorder {
		return b.serve(handler, caller, "getCodeCloudPeriodExport", http.MethodGet, codeCloudPeriodExportsPath+"/"+pack.ID, map[string]string{"id": pack.ID}, "", nil)
	}
	b.seed(func() {
		b.exec(`UPDATE zasp_inventory_entities SET display_name='Renamed after capture' WHERE (organization_id,workspace_id,environment_id,id)=($1,$2,$3,$4)`, b.o, b.w, b.e, repositories[0])
	})
	for _, repeated := range []*httptest.ResponseRecorder{capture(), load()} {
		if repeated.Code != http.StatusOK || !bytes.Equal(repeated.Body.Bytes(), first.Body.Bytes()) {
			t.Fatalf("retained pack changed after update: %d %s", repeated.Code, repeated.Body)
		}
	}
	hidden = repositories[0]
	if denied := load(); denied.Code != http.StatusNotFound || strings.Contains(denied.Body.String(), hidden) {
		t.Fatalf("revoked resource leaked from retained export: %d %s", denied.Code, denied.Body)
	}
}
