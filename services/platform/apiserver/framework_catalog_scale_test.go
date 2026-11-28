package apiserver

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/compliancemap"
)

// A full Enterprise edition spans many HTTP pages. The export must freeze even
// entries outside the current page, including those with no local evidence.
func TestFrameworkEnterpriseEditionPagesAndExportOnInstalledBaselinePostgres(t *testing.T) {
	b := startInstalledV2Baseline(t)
	if err := b.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	source, err := NewComplianceRepository(b.product)
	if err != nil {
		t.Fatal(err)
	}
	handler := &complianceHTTPHandler{source: source, exports: &ComplianceExportsRepository{source: source}, signingKey: bytes.Repeat([]byte{0xa3}, 32)}
	member := b.member("security_admin", "view", "view_audit", "view_compliance")
	headers := map[string]string{"Cookie": browserSessionCookie + "=session-secret-" + member.identity.PrincipalID.String()}
	selector := compliancemap.ReportSelector{Framework: compliancemap.EnterpriseFramework, Edition: "20.1"}
	query := url.Values{"framework": {selector.Framework}, "edition": {selector.Edition}, "limit": {"100"}}
	var ids []string
	var summary coverageSummary
	var digest string
	for {
		resp := b.serve(handler, member, "listComplianceCoverage", http.MethodGet, "/api/v1/compliance/coverage?"+query.Encode(), nil, "", headers)
		if resp.Code != http.StatusOK {
			t.Fatalf("coverage HTTP %d: %s", resp.Code, resp.Body.String())
		}
		var page coveragePage
		if err := json.Unmarshal(resp.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		if page.Total != 750 || page.Matched != page.Total || len(page.Items) == 0 || len(page.Items) > 100 {
			t.Fatalf("unexpected Enterprise 20.1 page: total=%d matched=%d items=%d", page.Total, page.Matched, len(page.Items))
		}
		if digest == "" {
			summary, digest = page.Summary, page.Digest
		} else if digest != page.Digest || summary != page.Summary {
			t.Fatal("denominator or source digest changed while paging")
		}
		for _, row := range page.Items {
			if len(ids) > 0 && row.Control.UpstreamID <= ids[len(ids)-1] {
				t.Fatalf("overlapping or unordered page at %s", row.Control.UpstreamID)
			}
			if len(row.Counts) != 0 || row.Verified != nil {
				t.Fatalf("unobserved control %s received an evidence claim", row.Control.UpstreamID)
			}
			ids = append(ids, row.Control.UpstreamID)
		}
		if page.Next == nil {
			break
		}
		if *page.Next != ids[len(ids)-1] {
			t.Fatal("continuation did not identify last returned control")
		}
		query.Set("after", *page.Next)
	}
	if len(ids) != 750 || summary.Techniques+summary.Subtechniques+summary.Mitigations != len(ids) || !slices.Contains(ids, "T1059.001") {
		t.Fatalf("partial Enterprise catalog: %d rows, %+v", len(ids), summary)
	}

	body, err := json.Marshal(selector)
	if err != nil {
		t.Fatal(err)
	}
	headers["Idempotency-Key"] = b.id()
	headers["X-CSRF-Token"] = member.identity.CSRFToken
	resp := b.serve(handler, member, "createComplianceExport", http.MethodPost, "/api/v1/compliance/exports", nil, string(body), headers)
	var job struct {
		ID string `json:"id"`
	}
	if resp.Code != http.StatusCreated || json.Unmarshal(resp.Body.Bytes(), &job) != nil || !validProductID(job.ID) {
		t.Fatalf("export HTTP %d: %s", resp.Code, resp.Body.String())
	}
	raw := b.text("SELECT snapshot::text FROM public.zasp_framework_export_snapshots WHERE organization_id=$1 AND workspace_id=$2 AND environment_id=$3 AND export_id=$4", b.o, b.w, b.e, job.ID)
	var frozen compliancemap.FrozenReport
	if err := json.Unmarshal([]byte(raw), &frozen); err != nil {
		t.Fatal(err)
	}
	if frozen.Selector != selector || frozen.Coverage.Next != nil || frozen.Coverage.Digest != digest || frozen.Coverage.Summary != summary || len(frozen.Coverage.Items) != len(ids) {
		t.Fatal("frozen export disagrees with the complete paginated edition")
	}
	for i, row := range frozen.Coverage.Items {
		if row.Control.UpstreamID != ids[i] || row.VerificationStatus != "unknown" {
			t.Fatalf("unexpected frozen row at %d: %s (%s)", i, row.Control.UpstreamID, row.VerificationStatus)
		}
	}
}
