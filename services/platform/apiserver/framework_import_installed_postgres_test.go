package apiserver

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/compliancemap"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

func TestFrameworkImportOnInstalledBaselinePostgres(t *testing.T) {
	tenant := startInstalledV2Baseline(t)
	other := startInstalledV2Baseline(t)
	if err := tenant.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	sessions, err := NewPostgresRepository(tenant.product)
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewComplianceRepository(tenant.product)
	if err != nil {
		t.Fatal(err)
	}
	exports, err := NewComplianceExportsRepository(tenant.product)
	if err != nil {
		t.Fatal(err)
	}
	deps := auditExportCompositionDependencies()
	deps.Authorizer = tenant.authorizer
	router, err := NewCompositionWithCompliance(deps, nil, &complianceHTTPHandler{
		source: source, exports: exports, signingKey: []byte("signed-cursor-key-owned-by-framework-proof"),
	})
	if err != nil {
		t.Fatal(err)
	}
	mounted, err := NewProductMiddleware(ProductSecurity{
		PublicOrigin: "https://console.example.test", MaximumBodyBytes: 16384,
		Authenticate: sessions.Authenticate, GenerateCorrelationID: func() string { return testCorrelationID },
	}, router)
	if err != nil {
		t.Fatal(err)
	}
	admin := tenant.member("organization_admin", "manage_identity", "view", "view_audit", "view_compliance")
	delegated := tenant.member("security_admin", "manage_identity", "view", "view_audit", "view_compliance")
	viewer := tenant.member("compliance_viewer", "view", "view_audit", "view_compliance")
	foreignAdmin := other.member("organization_admin", "manage_identity", "view", "view_audit", "view_compliance")

	invoke := func(p installedPrincipal, method, path, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		res := complianceHTTPRequest(t, mounted, p.identity, method, path, body, func(r *http.Request) {
			r.Header.Set("Cookie", browserSessionCookie+"=session-secret-"+p.identity.PrincipalID.String())
			if method == http.MethodPost {
				r.Header.Set("X-Zasp-Fresh-Auth", "confirmed")
			}
		})
		if res.Code != status {
			t.Fatalf("%s %s: status %d, want %d: %s", method, path, res.Code, status, res.Body)
		}
		return res
	}
	const editions = "/api/v1/compliance/editions"
	const key = "custom_assurance"
	const first = `{"id":"ORG-01","title":"Verify access reviews"}`
	const second = `{"id":"ORG-02","title":"Log policy changes"}`
	pack := func(edition, controls string) string {
		return `{"key":"` + key + `","edition":"` + edition + `","name":"Organization assurance","source_url":"https://standards.example.test/assurance","license":"Internal reference","controls":[` + controls + "]}"
	}
	payload := pack("v1", first+","+second)
	invoke(viewer, http.MethodPost, editions, payload, http.StatusForbidden)
	invoke(delegated, http.MethodPost, editions, payload, http.StatusForbidden)
	missingCSRF := complianceHTTPRequest(t, mounted, admin.identity, http.MethodPost, editions, payload, func(r *http.Request) {
		r.Header.Set("Cookie", browserSessionCookie+"=session-secret-"+admin.identity.PrincipalID.String())
		r.Header.Del("X-CSRF-Token")
	})
	if missingCSRF.Code != http.StatusForbidden {
		t.Fatalf("import without browser CSRF token: %d", missingCSRF.Code)
	}
	created := invoke(admin, http.MethodPost, editions, payload, http.StatusCreated)
	var summary compliancemap.ReportEdition
	if err := json.Unmarshal(created.Body.Bytes(), &summary); err != nil || summary.Framework != key || summary.Total != 2 || summary.Name != "Organization assurance" || !strings.HasPrefix(summary.Digest, "sha256:") {
		t.Fatalf("edition returned at import: %s", created.Body)
	}
	replayed := invoke(admin, http.MethodPost, editions, pack("v1", second+","+first), http.StatusOK)
	var replay compliancemap.ReportEdition
	if err := json.Unmarshal(replayed.Body.Bytes(), &replay); err != nil || replay != summary {
		t.Fatalf("same edition replay: %s", replayed.Body)
	}
	invoke(admin, http.MethodPost, editions, pack("v1", first), http.StatusConflict)
	if count := tenant.text("SELECT count(*)::text FROM public.zasp_admin_audit WHERE organization_id=$1 AND action='compliance.framework.import'", tenant.o); count != "1" {
		t.Fatalf("successful import audit records: %s", count)
	}

	const coverage = "/api/v1/compliance/coverage?framework=" + key + "&edition=v1"
	// A second environment has its own authenticated member and selection, but shares the organization's catalog.
	sibling := *tenant
	sibling.e = tenant.id()
	siblingEnv, err := domain.ParseProductID(sibling.e)
	if err != nil {
		t.Fatal(err)
	}
	sibling.scope, err = domain.NewScope(tenant.scope.OrganizationID(), tenant.scope.WorkspaceID(), siblingEnv)
	if err != nil {
		t.Fatal(err)
	}
	tenant.seed(func() {
		tenant.exec("INSERT INTO zasp_environments(organization_id,workspace_id,id,name,environment_class) VALUES($1,$2,$3,'Sandbox','staging')", tenant.o, tenant.w, sibling.e)
	})
	siblingViewer := sibling.member("compliance_viewer", "view", "view_audit", "view_compliance")
	if raw := invoke(siblingViewer, http.MethodGet, coverage, "", http.StatusOK).Body.String(); !strings.Contains(raw, "Log policy changes") {
		t.Fatal("organization framework missing in sibling environment")
	}
	if raw := invoke(viewer, http.MethodGet, editions, "", http.StatusOK).Body.String(); !strings.Contains(raw, key) {
		t.Fatal("imported edition missing for authorized organization member")
	}
	if raw := invoke(foreignAdmin, http.MethodGet, editions, "", http.StatusOK).Body.String(); strings.Contains(raw, key) {
		t.Fatal("private framework listed for another organization")
	}
	invoke(foreignAdmin, http.MethodGet, coverage, "", http.StatusNotFound)
	invoke(foreignAdmin, http.MethodGet, strings.Replace(coverage, key, "custom_never_imported", 1), "", http.StatusNotFound)
	res := invoke(viewer, http.MethodGet, coverage+"&upstream_id=ORG-02", "", http.StatusOK)
	var page compliancemap.ReportPage
	if err := json.Unmarshal(res.Body.Bytes(), &page); err != nil || page.Total != 2 || page.Matched != 1 || len(page.Items) != 1 || page.Items[0].Control.UpstreamID != "ORG-02" || page.Items[0].Control.Applicability != "unassessed" || page.Items[0].Verified != nil || len(page.Items[0].Counts) != 0 {
		t.Fatalf("filtered coverage: %s", res.Body)
	}

	const exportBody = `{"framework":"custom_assurance","edition":"v1","upstream_id":"ORG-02"}`
	invoke(foreignAdmin, http.MethodPost, "/api/v1/compliance/exports", exportBody, http.StatusNotFound)
	exported := invoke(admin, http.MethodPost, "/api/v1/compliance/exports", exportBody, http.StatusCreated)
	var job struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(exported.Body.Bytes(), &job); err != nil || !validProductID(job.ID) {
		t.Fatalf("export submission: %s", exported.Body)
	}
	invoke(admin, http.MethodPost, editions, pack("v2", first), http.StatusCreated)
	const different = `{"id":"ORG-01","title":"Separate organization policy"}`
	invoke(foreignAdmin, http.MethodPost, editions, pack("v1", different), http.StatusCreated)
	var frozen compliancemap.FrozenReport
	raw := tenant.text("SELECT snapshot::text FROM public.zasp_framework_export_snapshots WHERE organization_id=$1 AND export_id=$2", tenant.o, job.ID)
	if err := json.Unmarshal([]byte(raw), &frozen); err != nil || frozen.Organization != tenant.o || frozen.Coverage.Digest != summary.Digest || frozen.Coverage.Total != 2 || frozen.Coverage.Matched != 1 || len(frozen.Coverage.Items) != 1 || frozen.Coverage.Items[0].Control.Title != "Log policy changes" {
		t.Fatalf("filtered snapshot changed after subsequent imports: %s", raw)
	}
}
