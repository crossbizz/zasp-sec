package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/compliancemap"
)

const customFrameworkEditionsSQL = `SELECT zasp_authorization80.custom_framework_editions($1,$2,$3,$4,$5,$6,$7)`

func init() {
	productStatementRules[customFrameworkEditionsSQL] = productStatementRule{
		operations: []string{"listComplianceEditions", "listComplianceCoverage", "listComplianceCoverageEvidence", "createComplianceExport"},
		arguments:  7, scope: 1, actor: 4, browserOnly: true,
		check: func(grant RequestAuthorization, args []any) bool {
			if args[4] != grant.OperationID || !addonEnvAllowed(grant, args) {
				return false
			}
			if grant.OperationID == "listComplianceEditions" {
				return args[5] == "" && args[6] == ""
			}
			key, _ := args[5].(string)
			edition, _ := args[6].(string)
			return validCustomFrameworkKey(key) && validCustomFrameworkID(edition)
		},
	}
}

func (r *ComplianceRepository) customFrameworkRead(ctx context.Context, i RequestIdentity, op, framework, edition string) (json.RawMessage, error) {
	grant, ok := requestAuthorizationFromContext(ctx)
	if !ok || grant.OperationID != op || i.CredentialKind != CredentialBrowserSession ||
		grant.Identity.Scope != i.Scope || grant.Identity.PrincipalID != i.PrincipalID {
		return nil, ErrComplianceForbidden
	}
	raw, err := r.database.QueryJSON(ctx, customFrameworkEditionsSQL, i.Scope.OrganizationID().String(), i.Scope.WorkspaceID().String(), i.Scope.EnvironmentID().String(), i.PrincipalID.String(), op, framework, edition)
	if err != nil {
		return nil, complianceExportError(err)
	}
	return raw, nil
}

func (r *ComplianceRepository) coverageEditions(ctx context.Context, i RequestIdentity) ([]coverageEdition, error) {
	raw, err := r.customFrameworkRead(ctx, i, "listComplianceEditions", "", "")
	if err != nil {
		return nil, err
	}
	var editions []coverageEdition
	if decodeStrictDiscovery(raw, &editions) != nil || editions == nil || len(editions) > 64 {
		return nil, ErrRepositoryUnavailable
	}
	seen := make(map[coverageEditionKey]bool, len(editions))
	for _, row := range editions {
		key := coverageEditionKey{row.Framework, row.Edition}
		if !validCustomFrameworkKey(row.Framework) || !validCustomFrameworkID(row.Edition) || !validCustomFrameworkText(row.Name, 120) ||
			!addonDigest.MatchString(row.Digest) || row.Total < 1 || row.Total > 1000 || seen[key] {
			return nil, ErrRepositoryUnavailable
		}
		seen[key] = true
	}
	for _, catalog := range builtInCoverageCatalogs {
		editions = append(editions, catalog.edition)
	}
	slices.SortFunc(editions, func(a, b coverageEdition) int {
		if a.Framework != b.Framework {
			return strings.Compare(a.Framework, b.Framework)
		}
		return strings.Compare(a.Edition, b.Edition)
	})
	return editions, nil
}

// Organization-defined entries do not participate in publisher-reviewed rule
// mappings. Resolving them only consults the authenticated organization's
// catalog and never reads or infers source evidence.
func (r *ComplianceRepository) coverageSelection(ctx context.Context, i RequestIdentity, op string, f coverageFilter) (coverageCatalog, []coverageEvidence, error) {
	if !validCustomFrameworkKey(f.framework) {
		rows, err := r.frameworkEvidence(ctx, i, op, f)
		return builtInCoverageCatalogs[coverageEditionKey{f.framework, f.edition}], rows, err
	}
	raw, err := r.customFrameworkRead(ctx, i, op, f.framework, f.edition)
	if err != nil {
		return coverageCatalog{}, nil, err
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return coverageCatalog{}, nil, ErrRepositoryNotFound
	}
	var data struct {
		Framework string                   `json:"framework"`
		Edition   string                   `json:"edition"`
		Name      string                   `json:"name"`
		SourceURL string                   `json:"source_url"`
		License   string                   `json:"license"`
		Controls  []customFrameworkControl `json:"controls"`
		Digest    string                   `json:"source_digest"`
	}
	if decodeStrictDiscovery(raw, &data) != nil || !addonDigest.MatchString(data.Digest) || data.Framework != f.framework || data.Edition != f.edition {
		return coverageCatalog{}, nil, ErrRepositoryUnavailable
	}
	pack := customFrameworkPack{Key: data.Framework, Edition: data.Edition, Name: data.Name, SourceURL: data.SourceURL, License: data.License, Controls: data.Controls}
	if !pack.valid() {
		return coverageCatalog{}, nil, ErrRepositoryUnavailable
	}
	if f.upstream != "" && !slices.ContainsFunc(pack.Controls, func(c customFrameworkControl) bool { return c.ID == f.upstream }) {
		return coverageCatalog{}, nil, ErrRepositoryNotFound
	}
	return customCatalog(pack, data.Digest), []coverageEvidence{}, nil
}

func customCatalog(pack customFrameworkPack, digest string) coverageCatalog {
	edition := coverageEdition{Framework: pack.Key, Edition: pack.Edition, Name: pack.Name, Digest: digest, Total: len(pack.Controls)}
	entries := make([]compliancemap.CatalogEntry, 0, len(pack.Controls))
	for _, control := range pack.Controls {
		entries = append(entries, compliancemap.CatalogEntry{
			Framework: pack.Key, Edition: pack.Edition, UpstreamID: control.ID, Title: control.Title,
			Kind: "control", Owner: "Organization administrator", Applicability: "unassessed",
			Scope: "Organization framework", Rationale: "Applicability and evidence mappings await review.",
			SourceURL: pack.SourceURL, SourceDigest: digest, DigestBasis: "organization_import",
			License: pack.License, Attribution: "Imported by the organization", Status: "active",
		})
	}
	return coverageCatalog{edition, entries}
}

// Ensure every admitted edition can be exported whole. Metadata repeats once
// per control in a frozen report. Indented JSON with no indentation prefix
// includes at least as much separator whitespace as PostgreSQL's jsonb::text.
// Reserve the maximum timestamp, scope IDs, and optional selector fields too.
func customFrameworkExportFits(pack customFrameworkPack) bool {
	digest := "sha256:" + strings.Repeat("0", 64)
	scopeID := "pid_00000000-0000-4000-8000-000000000000"
	f := coverageFilter{framework: pack.Key, edition: pack.Edition}
	at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	snapshot := freezeFrameworkReport(customCatalog(pack, digest), nil, f, scopeID, scopeID, scopeID, at)
	snapshot.Selector.Upstream = strings.Repeat("X", 64)
	snapshot.Selector.EvidenceKind = "verified_prevention"
	encoded, err := json.MarshalIndent(snapshot, "", "")
	return err == nil && len(encoded) <= frameworkSnapshotLimit
}
