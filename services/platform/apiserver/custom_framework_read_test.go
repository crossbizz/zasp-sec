package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCustomFrameworkCoverageReadsBoundEditionBeforeReporting(t *testing.T) {
	actor := fixtureRequestIdentity(t)
	actor.CredentialKind = CredentialBrowserSession
	const op = "listComplianceCoverage"
	ctx := context.WithValue(context.Background(), requestAuthorizationContextKey{}, RequestAuthorization{OperationID: op, Identity: actor})
	digest := "sha256:" + strings.Repeat("b", 64)
	payload := map[string]any{
		"framework": "custom_policy", "name": "Regional access policy", "edition": "2026-01",
		"license": "Internal", "source_url": "https://policies.example.org/registry", "source_digest": digest,
		"controls": []customFrameworkControl{{ID: "C2", Title: "Access review"}, {ID: "C1", Title: "Access policy"}},
	}
	encode := func(value any) json.RawMessage {
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	db := &discoveryCallDatabase{responses: map[string]json.RawMessage{customFrameworkEditionsSQL: encode(payload)}}
	repo := &ComplianceRepository{database: db}
	query := url.Values{"framework": {"custom_policy"}, "edition": {"2026-01"}, "limit": {"1"}}
	f, valid := parseCoverageFilter(query, false)
	if !valid {
		t.Fatal("valid custom selection rejected")
	}
	catalog, rows, err := repo.coverageSelection(ctx, actor, op, f)
	if err != nil {
		t.Fatal(err)
	}
	args := []any{actor.Scope.OrganizationID().String(), actor.Scope.WorkspaceID().String(), actor.Scope.EnvironmentID().String(), actor.PrincipalID.String(), op, "custom_policy", "2026-01"}
	if len(db.queries) != 1 || db.queries[0] != customFrameworkEditionsSQL || !reflect.DeepEqual(db.arguments[0], args) || len(rows) != 0 {
		t.Fatal("expected one tenant-scoped metadata read and zero evidence queries")
	}
	page := catalog.page(f, rows, time.Now().UTC())
	if page.Total != 2 || page.Matched != 2 || page.Summary.Controls != 2 || page.Summary.Unassessed != 2 ||
		page.Summary.Applicable != 0 || page.Summary.Verified != 0 || page.Name != "Regional access policy" || page.Digest != digest ||
		len(page.Items) != 1 || page.Items[0].Control.UpstreamID != "C1" || page.Next == nil || *page.Next != "C1" {
		t.Fatal("unexpected control ordering, provenance or coverage", page)
	}
	f.after = *page.Next
	if page := catalog.page(f, rows, time.Now().UTC()); page.Next != nil || len(page.Items) != 1 || page.Items[0].Control.UpstreamID != "C2" {
		t.Fatal("second page omitted control")
	}
	f.after = ""
	f.kind = "tested_control"
	if page := catalog.page(f, rows, time.Now().UTC()); page.Matched != 0 || page.Total != 2 || len(page.Items) != 0 {
		t.Fatal("filter reported evidence without a reviewed mapping")
	}
	f.kind = ""
	f.upstream = "unknown"
	if _, _, err := repo.coverageSelection(ctx, actor, op, f); !errors.Is(err, ErrRepositoryNotFound) {
		t.Fatal("unowned control visible", err)
	}
	f.upstream = ""
	payload["framework"] = "custom_other"
	db.responses[customFrameworkEditionsSQL] = encode(payload)
	if _, _, err := repo.coverageSelection(ctx, actor, op, f); !errors.Is(err, ErrRepositoryUnavailable) {
		t.Fatal("mismatched returned framework accepted", err)
	}
	db.responses[customFrameworkEditionsSQL] = json.RawMessage("null")
	if _, _, err := repo.coverageSelection(ctx, actor, op, f); !errors.Is(err, ErrRepositoryNotFound) {
		t.Fatal("absent edition visible", err)
	}
	before := len(db.queries)
	if _, _, err := repo.coverageSelection(ctx, actor, "createComplianceExport", f); !errors.Is(err, ErrComplianceForbidden) || before != len(db.queries) {
		t.Fatal("coverage read grant crossed operation boundary", err)
	}
}

func TestCustomFrameworkAdmissionBoundsFrozenExportSize(t *testing.T) {
	p := customFrameworkPack{Key: "custom_policy", Edition: "2026", Name: "Policy", SourceURL: "https://policies.example.org", License: "Internal"}
	for n := 1; n <= 1000; n++ {
		p.Controls = append(p.Controls, customFrameworkControl{ID: fmt.Sprintf("C-%04d", n), Title: "Review the assigned evidence"})
	}
	if !p.valid() || !customFrameworkExportFits(p) {
		t.Fatal("ordinary thousand-control edition cannot be exported")
	}
	p.SourceURL += "/document?query=" + strings.Repeat("&", 1200)
	file, err := json.Marshal(p)
	if err != nil || len(file) > 512<<10 || !p.valid() {
		t.Fatal("test import is outside the file contract", err)
	}
	if customFrameworkExportFits(p) {
		t.Fatal("small file with repeated escaped metadata exceeded export capacity")
	}
}
