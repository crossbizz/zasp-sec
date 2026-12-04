package assessmentreport

import (
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const sarifSample = `{
  "version": "2.1.0",
  "runs": [{
    "tool": {"driver":{"name":"partner-check","rules":[{"id":"policy/check","defaultConfiguration":{"level":"warning"}}]}},
    "results": [{
      "ruleId":"policy/check",
      "guid":"96b4df4c-8ba2-4cf0-99df-38617634f953",
      "message":{"text":"synthetic-private-marker"},
      "locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/index.ts"},"region":{"startLine":42}}}]
    }]
  }]
}`

// T-R07 covers the producer and subject boundary and the inputs to durable replay.
func TestTR07SignedReport(t *testing.T) {
	grant, claim, key, now := fixture(t, FormatSARIF)
	raw := []byte(sarifSample)
	claim.ReportDigest = digest(raw)
	sign := func(e Envelope) []byte { return ed25519.Sign(key, e.SigningMessage()) }
	signature := sign(claim)
	first, err := Verify(grant, claim, raw, signature, now)
	if err != nil || first.Receipt == "" || first.ReplayKey == "" {
		t.Fatalf("valid producer admission = %#v, %v", first, err)
	}
	retry, err := Verify(grant, claim, raw, signature, now.Add(time.Hour))
	if err != nil || !reflect.DeepEqual(first, retry) {
		t.Fatalf("retry = %#v, %v", retry, err)
	}
	revised := []byte(strings.ReplaceAll(sarifSample, "synthetic-private-marker", "replacement-marker"))
	updated := claim
	updated.ReportDigest = digest(revised)
	change, err := Verify(grant, updated, revised, sign(updated), now)
	if err != nil || change.ReplayKey != first.ReplayKey || change.Receipt == first.Receipt ||
		change.Findings[0].ObservationID != first.Findings[0].ObservationID {
		t.Fatalf("changed upload did not share the replay key or retained observation identity: %#v, %v", change, err)
	}
	otherTenant := claim
	otherTenant.OrganizationID = productID(t).String()
	wrongSubject := claim
	wrongSubject.Subject.Commit = strings.Repeat("b", 40)
	for name, tc := range map[string]struct {
		claim     Envelope
		raw       []byte
		signature []byte
		now       time.Time
	}{
		"wrong tenant even when signed":  {otherTenant, raw, sign(otherTenant), now},
		"wrong subject even when signed": {wrongSubject, raw, sign(wrongSubject), now},
		"tampered body":                  {claim, revised, signature, now},
		"tampered envelope":              {updated, revised, signature, now},
		"revoked via expired grant":      {claim, raw, signature, grant.ExpiresAt},
		"signature required":             {claim, raw, nil, now},
	} {
		t.Run(name, func(t *testing.T) {
			if report, err := Verify(grant, tc.claim, tc.raw, tc.signature, tc.now); !errors.Is(err, ErrUnauthorized) || report.Receipt != "" {
				t.Fatalf("got %#v, %v", report, err)
			}
		})
	}
	if _, err := Verify(grant, claim, make([]byte, MaxReportBytes+1), signature, now); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversize input = %v", err)
	}
}

// T-R08 and T-E04 exercise redacted SARIF locations, exact-digest CycloneDX and unknown coverage.
func TestTR08TE04Normalize(t *testing.T) {
	grant, claim, key, now := fixture(t, FormatSARIF)
	verify := func(raw string) (Report, error) {
		bytes := []byte(raw)
		claim.ReportDigest = digest(bytes)
		return Verify(grant, claim, bytes, ed25519.Sign(key, claim.SigningMessage()), now)
	}
	result, err := verify(sarifSample)
	if err != nil || len(result.Findings) != 1 || result.Coverage != "complete" ||
		result.Claim.Subject.Commit != grant.Subject.Commit || result.Claim.EnvironmentID != grant.Scope.EnvironmentID().String() ||
		result.Claim.ProducerID != grant.ProducerID.String() || result.Claim.ObservedAt != claim.ObservedAt {
		t.Fatalf("SARIF report = %#v, %v", result, err)
	}
	observation := result.Findings[0]
	if observation.RuleID != "policy/check" || observation.OriginalLevel != "warning" ||
		observation.UpstreamID != "96b4df4c-8ba2-4cf0-99df-38617634f953" ||
		!reflect.DeepEqual(observation.Locations, []Location{{Path: "src/index.ts", Line: 42}}) {
		t.Fatalf("SARIF finding = %#v", observation)
	}
	normalized, err := json.Marshal(result)
	if err != nil || strings.Contains(string(normalized), "synthetic-private-marker") {
		t.Fatalf("unredacted or invalid normalized report: %v", err)
	}
	partial, err := verify(strings.Replace(sarifSample, "src/index.ts", "%2E%2E%2Fprivate.txt", 1))
	if err != nil || partial.Coverage != "partial" || len(partial.Findings) != 1 || len(partial.Findings[0].Locations) != 0 {
		t.Fatalf("unresolved location = %#v, %v", partial, err)
	}
	partial, err = verify(strings.Replace(sarifSample, `"results":`, `"invocations":[{"executionSuccessful":false}],"results":`, 1))
	if err != nil || partial.Coverage != "partial" {
		t.Fatalf("interrupted SARIF = %#v, %v", partial, err)
	}
	if _, err := verify(strings.Replace(sarifSample, "2.1.0", "2.0.0", 1)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unsupported SARIF = %v", err)
	}
	claim.Boundary = &AssessmentBoundary{Method: "GET", RouteTemplate: "/api/orders/{order_id}"}
	independent, err := verify(sarifSample)
	if err != nil || independent.RoleCoverage != "unknown" || independent.Claim.Boundary.RouteTemplate != claim.Boundary.RouteTemplate ||
		independent.Claim.EnvironmentID != grant.Scope.EnvironmentID().String() || independent.ReplayKey != result.ReplayKey ||
		independent.Receipt == result.Receipt || independent.Findings[0].UpstreamID != observation.UpstreamID {
		t.Fatalf("independent staging assessment = %#v, %v", independent, err)
	}
	repeated, err := verify(sarifSample)
	if err != nil || !reflect.DeepEqual(repeated, independent) {
		t.Fatalf("independent intake replay = %#v, %v", repeated, err)
	}
	claim.Boundary = &AssessmentBoundary{Method: "GET", RouteTemplate: "/api/orders/{order_id}", CoveredRoles: []string{productID(t).String()}}
	if reported, err := verify(sarifSample); err != nil || reported.RoleCoverage != "reported" {
		t.Fatalf("reported role coverage = %#v, %v", reported, err)
	}
	claim.Boundary = &AssessmentBoundary{Method: "GET", RouteTemplate: "/api/orders?secret=synthetic-private-marker"}
	if _, err := verify(sarifSample); !errors.Is(err, ErrInvalid) {
		t.Fatalf("non-template route = %v", err)
	}

	grant, claim, key, now = fixture(t, FormatCycloneDX)
	sbom := `{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
	  {"type":"application","components":[{"type":"library","purl":"pkg:npm/%40example/client@2.4.2","description":"synthetic-private-marker"}]},
	  {"type":"library","purl":"pkg:npm/%40example/client@2.4.2"}
	]}`
	result, err = verify(sbom)
	if err != nil || result.Coverage != "complete" ||
		result.Claim.Subject.ImageDigest != grant.Subject.ImageDigest ||
		!reflect.DeepEqual(result.NPMPackages, []Package{{Ecosystem: "npm", Name: "@example/client", Version: "2.4.2"}}) {
		t.Fatalf("SBOM report = %#v, %v", result, err)
	}
	partial, err = verify(strings.Replace(sbom, `"components":`, `"compositions":[{"aggregate":"incomplete"}],"components":`, 1))
	if err != nil || partial.Coverage != "partial" {
		t.Fatalf("incomplete SBOM = %#v, %v", partial, err)
	}
	claim.Subject.ImageDigest = ""
	if _, err := verify(sbom); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unbound SBOM = %v", err)
	}
}

func fixture(t *testing.T, format string) (Grant, Envelope, ed25519.PrivateKey, time.Time) {
	t.Helper()
	scope, err := domain.NewScope(productID(t), productID(t), productID(t))
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.December, 3, 19, 0, 0, 0, time.UTC)
	grant := Grant{
		Scope: scope, ProducerID: productID(t), ApplicationID: productID(t),
		PublicKey: public, ExpiresAt: now.Add(24 * time.Hour),
	}
	switch format {
	case FormatSARIF:
		grant.Subject = Subject{RepositoryID: productID(t).String(), Commit: strings.Repeat("a", 40)}
	case FormatCycloneDX:
		grant.Subject = Subject{ImageDigest: digest([]byte("selected registry manifest"))}
	}
	claim := Envelope{
		OrganizationID: scope.OrganizationID().String(), WorkspaceID: scope.WorkspaceID().String(),
		EnvironmentID: scope.EnvironmentID().String(), ProducerID: grant.ProducerID.String(),
		ApplicationID: grant.ApplicationID.String(), RunID: "github/assessment-42",
		Subject: grant.Subject, Format: format, Coverage: "complete", ObservedAt: now.Add(-time.Hour),
	}
	return grant, claim, private, now
}

func productID(t *testing.T) domain.ProductID {
	t.Helper()
	id, err := domain.NewProductID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}
