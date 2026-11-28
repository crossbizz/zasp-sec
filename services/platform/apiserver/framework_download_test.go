package apiserver

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/compliancemap"
)

func frozenDownloadReport(identity RequestIdentity) compliancemap.FrozenReport {
	filter := coverageFilter{framework: "owasp_agentic_top10", edition: "2026", upstream: "ASI04", kind: "static_scan"}
	catalog := builtInCoverageCatalogs[coverageEditionKey{filter.framework, filter.edition}]
	at := time.Date(2026, 1, 12, 10, 30, 0, 0, time.UTC)
	record := coverageEvidence{Source: "addon_version", ID: complianceHTTPJobID, Rule: "dependency.unpinned", Version: "zasp-static.v1",
		ManifestDigest: "sha256:" + strings.Repeat("a", 64), Kind: filter.kind, At: at, Framework: filter.framework, Edition: filter.edition, Upstream: filter.upstream}
	scope := identity.Scope
	return freezeFrameworkReport(catalog, []coverageEvidence{record}, filter, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), at)
}

func TestFrameworkDownloadRetainsPersistedSections(t *testing.T) {
	for _, edition := range []string{"published", "archived", "organization", "enterprise", "no matches"} {
		t.Run(edition, func(t *testing.T) {
			handler, db, _, identity := complianceHTTPFixture(t)
			report := frozenDownloadReport(*identity)
			switch edition {
			case "enterprise", "no matches":
				filter := coverageFilter{framework: compliancemap.EnterpriseFramework, edition: "20.1"}
				want := 750
				if edition == "no matches" {
					filter.kind = "static_scan"
					want = 0
				}
				catalog := builtInCoverageCatalogs[coverageEditionKey{filter.framework, filter.edition}]
				scope := identity.Scope
				report = freezeFrameworkReport(catalog, nil, filter, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), report.Coverage.Collected)
				if report.Coverage.Total != 750 || report.Coverage.Matched != want || len(report.Coverage.Items) != want || len(report.Evidence) != 0 {
					t.Fatalf("unexpected report total %d, matches %d, rows %d, evidence %d", report.Coverage.Total, report.Coverage.Matched, len(report.Coverage.Items), len(report.Evidence))
				}
			case "archived":
				// This edition and its verification status predate the current catalog.
				const old = "2025-archived"
				report.Selector.Edition = old
				report.Coverage.Edition = old
				report.Coverage.Items[0].Control.Edition = old
				report.Coverage.Items[0].VerificationStatus = ""
				report.Evidence[0].Edition = old
			case "organization":
				catalog := customCatalog(customFrameworkPack{Key: "custom_procurement", Edition: "2026.1", Name: "Procurement checks",
					SourceURL: "https://example.org/controls", License: "Internal", Controls: []customFrameworkControl{{ID: "P-1", Title: "Supplier review"}}}, "sha256:"+strings.Repeat("b", 64))
				scope := identity.Scope
				filter := coverageFilter{framework: catalog.edition.Framework, edition: catalog.edition.Edition}
				report = freezeFrameworkReport(catalog, nil, filter, scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), report.Coverage.Collected)
			}

			doc, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			const csv = "control,title\r\n001,Retained title\r\n"
			const human = "Original renderer wording.\n"
			body, err := json.Marshal(map[string]any{"version": 1, "id": complianceHTTPJobID, "json": report, "csv": csv, "human": human})
			if err != nil {
				t.Fatal(err)
			}
			db.artifact.Body = body
			db.artifact.Size = int64(len(body))
			db.artifact.SHA256 = sha256.Sum256(body)
			for format, want := range map[string][]byte{"json": doc, "csv": []byte(csv), "human": []byte(human)} {
				response := complianceHTTPRequest(t, handler, *identity, http.MethodPost, "/api/v1/compliance/exports/"+complianceHTTPJobID+"/download",
					`{"format":"`+format+`","token":"`+complianceHTTPToken+`"}`, nil)
				if response.Code != http.StatusOK || !bytes.Equal(response.Body.Bytes(), want) {
					t.Errorf("%s download returned status %d, persisted bytes match = %v", format, response.Code, bytes.Equal(response.Body.Bytes(), want))
				}
			}
		})
	}
}

func TestFrameworkDownloadRejectsInconsistentReport(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	for name, change := range map[string]func(*compliancemap.FrozenReport){
		"unknown schema":       func(r *compliancemap.FrozenReport) { r.Schema = "framework-coverage.v2" },
		"foreign organization": func(r *compliancemap.FrozenReport) { r.Organization = complianceHTTPJobID },
		"foreign workspace":    func(r *compliancemap.FrozenReport) { r.Workspace = complianceHTTPJobID },
		"foreign environment":  func(r *compliancemap.FrozenReport) { r.Environment = complianceHTTPJobID },
		"wrong selection":      func(r *compliancemap.FrozenReport) { r.Selector.Upstream = "ASI05" },
		"wrong edition":        func(r *compliancemap.FrozenReport) { r.Coverage.Items[0].Control.Edition = "future" },
		"wrong digest": func(r *compliancemap.FrozenReport) {
			r.Coverage.Items[0].Control.SourceDigest = "sha256:" + strings.Repeat("0", 64)
		},
		"partial coverage":      func(r *compliancemap.FrozenReport) { r.Coverage.Items = nil },
		"negative count":        func(r *compliancemap.FrozenReport) { r.Coverage.Items[0].Counts["static_scan"] = -1 },
		"unmatched evidence":    func(r *compliancemap.FrozenReport) { r.Evidence[0].Upstream = "ASI06" },
		"foreign evidence kind": func(r *compliancemap.FrozenReport) { r.Evidence[0].Kind = "posture_finding" },
		"malformed source":      func(r *compliancemap.FrozenReport) { r.Evidence[0].ID = "not-a-product-id" },
	} {
		t.Run(name, func(t *testing.T) {
			report := frozenDownloadReport(identity)
			change(&report)
			body, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if validCompliancePersistedEvidence(body, identity) {
				t.Fatal("accepted inconsistent frozen report")
			}
		})
	}
	body, err := json.Marshal(frozenDownloadReport(identity))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, before, after string }{
		{"unknown field", `"coverage":{`, `"coverage":{"unexpected":"field",`},
		{"duplicate field", `"coverage":{`, `"coverage":{"edition":"ambiguous",`},
		{"case variant", `"coverage":`, `"Coverage":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modified := bytes.Replace(body, []byte(tc.before), []byte(tc.after), 1)
			if bytes.Equal(body, modified) || validCompliancePersistedEvidence(modified, identity) {
				t.Fatal("unexpected frozen coverage field accepted")
			}
		})
	}
}
