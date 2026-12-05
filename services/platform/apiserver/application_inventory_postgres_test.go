package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestG03ApplicationInventoryOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	if b.text(`SELECT (to_regprocedure('zasp_code_cloud.application_inventory(text,text,text,text,text,integer)') IS NOT NULL)::text`) != "true" {
		t.Fatal("installed baseline is missing v8 application inventory")
	}
	viewer := b.member("read_only_viewer", "view")
	support, billing, restricted, standalone := b.id(), b.id(), b.id(), b.id()
	repository, hiddenRepository, image := b.id(), b.id(), b.id()
	finding, occurrence, evidence := b.id(), b.id(), b.id()
	b.seed(func() {
		b.exec(`INSERT INTO zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind,winning_provider)
VALUES($1,$2,$3,$4,'github_repository','acme/support-api','active',now(),now(),'tool','github'),
 ($1,$2,$3,$5,'github_repository','restricted/internal-api','active',now(),now(),'tool','github'),
 ($1,$2,$3,$6,'aws_ecr_image','Shared image','active',now(),now(),'asset','aws')`, b.o, b.w, b.e, repository, hiddenRepository, image)
		b.exec(`INSERT INTO zasp_code_cloud.applications(organization_id,workspace_id,environment_id,application_id,name,owner)
VALUES($1,$2,$3,$4,'Support Assistant','Support Platform'),($1,$2,$3,$5,'Billing Worker',NULL),
 ($1,$2,$3,$6,'Restricted Application','Other team'),($1,$2,$3,$7,'CI-only application',NULL)`, b.o, b.w, b.e, support, billing, restricted, standalone)
		b.exec(`INSERT INTO zasp_code_cloud.application_assets(organization_id,workspace_id,environment_id,application_id,subject_kind,subject_id,evidence_id,observed_at)
VALUES($1,$2,$3,$4,'tool',$7,$10,now()),($1,$2,$3,$4,'tool',$8,$10,now()),($1,$2,$3,$4,'asset',$9,$10,now()),
 ($1,$2,$3,$5,'asset',$9,$10,now()),($1,$2,$3,$6,'tool',$8,$10,now())`, b.o, b.w, b.e, support, billing, restricted, repository, hiddenRepository, image, evidence)
		b.exec(`INSERT INTO zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status)
VALUES($1,$2,$3,$4,'code_cloud','fixture-ci','CI-only dependency','medium','open')`, b.o, b.w, b.e, finding)
		b.exec(`INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,application_id,first_seen)
VALUES($1,$2,$3,$4,'fixture-app-ci','dependencies','environment',$3,$5,now())`, b.o, b.w, b.e, finding, standalone)
		b.exec(`INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,evidence_id,first_seen,last_seen,sla_due)
VALUES($1,$2,$3,$5,$4,'fixture-app-ci','environment',$3,'medium','warning','ci','support/package-lock.json',$6,now(),now(),now()+interval '1 day')`, b.o, b.w, b.e, finding, occurrence, evidence)
	})
	base := b.authorizer.Checker
	b.authorizer.Checker = authorizationDecisionFunc(func(ctx context.Context, request authorization.CheckRequest) (authorization.Decision, error) {
		if request.ResourceID == hiddenRepository {
			return authorization.Decision{Allowed: false, ModelID: b.authorizer.ModelID}, nil
		}
		return base.Check(ctx, request)
	})
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	handler, err := newInventoryHTTPHandler(&PostgresInventoryRepository{database: b.product}, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	list := b.serve(handler, viewer, "listApplications", http.MethodGet, "/api/v1/applications", nil, "", nil)
	var page struct {
		Items []applicationInventorySummary `json:"items"`
	}
	if list.Code != http.StatusOK || json.Unmarshal(list.Body.Bytes(), &page) != nil || len(page.Items) != 3 {
		t.Fatalf("scoped application list = %d %s", list.Code, list.Body)
	}
	counts := make(map[string]int)
	for _, row := range page.Items {
		counts[row.ID] = row.AssetCount
	}
	if counts[support] != 2 || counts[billing] != 1 || counts[standalone] != 0 || strings.Contains(list.Body.String(), "Restricted Application") {
		t.Fatalf("application counts crossed scope: %s", list.Body)
	}
	detail := b.serve(handler, viewer, "getApplication", http.MethodGet, "/api/v1/applications/"+support, map[string]string{"id": support}, "", nil)
	var decoded applicationInventoryDetail
	if detail.Code != http.StatusOK || json.Unmarshal(detail.Body.Bytes(), &decoded) != nil || !decoded.Complete ||
		decoded.Application.ID != support || decoded.Application.Owner != "Support Platform" || len(decoded.Members) != 2 ||
		strings.Contains(detail.Body.String(), hiddenRepository) {
		t.Fatalf("scoped application detail = %d %s", detail.Code, detail.Body)
	}
	if hidden := b.serve(handler, viewer, "getApplication", http.MethodGet, "/api/v1/applications/"+restricted, map[string]string{"id": restricted}, "", nil); hidden.Code != http.StatusNotFound {
		t.Fatalf("unavailable application status = %d %s", hidden.Code, hidden.Body)
	}
}
