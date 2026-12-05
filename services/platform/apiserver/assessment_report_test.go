package apiserver

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
)

type assessmentTestDatabase struct {
	t              *testing.T
	identity       RequestIdentity
	subject        assessmentreport.Subject
	key            ed25519.PublicKey
	bindingCalls   int
	stored         map[string]assessmentReportReceipt
	allow          bool
	revokeOnSubmit bool
}

func (*assessmentTestDatabase) SchemaVersion(context.Context) (string, error) { return "", nil }
func (*assessmentTestDatabase) Exec(context.Context, string, ...any) error {
	return ErrRepositoryOperation
}
func (d *assessmentTestDatabase) QueryJSON(_ context.Context, q string, args ...any) (json.RawMessage, error) {
	scope := d.identity.Scope
	for i, want := range []string{scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), d.identity.PrincipalID.String()} {
		if args[i] != want {
			d.t.Fatalf("statement argument %d used a different scope or principal", i)
		}
	}
	switch q {
	case assessmentReportBindingSQL:
		d.bindingCalls++
		var subject assessmentreport.Subject
		if !d.allow || json.Unmarshal([]byte(args[6].(string)), &subject) != nil || subject != d.subject {
			return json.RawMessage("null"), nil
		}
		return json.Marshal(map[string]any{"public_key": hex.EncodeToString(d.key), "expires_at": time.Now().Add(time.Hour), "version": 1})
	case assessmentReportSubmitSQL:
		if d.revokeOnSubmit {
			return json.RawMessage(`"forbidden"`), nil
		}
		data := args[5].(string)
		var report assessmentreport.Report
		if args[4] != int64(1) || strings.Contains(data, "raw-fixture-marker") || json.Unmarshal([]byte(data), &report) != nil {
			d.t.Fatal("submission failed to preserve the grant version or redact raw data")
		}
		if len(report.Findings) != 1 || report.Findings[0].OriginalLevel != "warning" || report.Findings[0].Locations[0].Path != "src/config.ts" {
			d.t.Fatalf("normalized finding does not match its source: %+v", report.Findings)
		}
		if prior, ok := d.stored[report.ReplayKey]; ok {
			if prior.Receipt != report.Receipt {
				return json.RawMessage(`"conflict"`), nil
			}
			return json.Marshal(prior)
		}
		receipt := assessmentReportReceipt{Receipt: report.Receipt, ReplayKey: report.ReplayKey, Format: report.Claim.Format, Coverage: report.Coverage, FindingCount: len(report.Findings)}
		d.stored[report.ReplayKey] = receipt
		return json.Marshal(receipt)
	}
	d.t.Fatalf("unexpected product statement %q", q)
	return nil, ErrRepositoryOperation
}

func TestAssessmentReportTR07TR08PrivateAPI(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.CredentialKind = CredentialBearerToken
	identity.Permissions = []string{permissionSubmitAssessmentReports}
	identity.credentialBinding = CredentialBinding{
		Kind: CredentialBearerToken, ID: "pid_10000005-0000-4000-8000-000000000005",
		PATCeiling: []string{permissionSubmitAssessmentReports},
	}
	publicKey, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	subject := assessmentreport.Subject{RepositoryID: "pid_10000007-0000-4000-8000-000000000007", Commit: strings.Repeat("a", 40)}
	db := &assessmentTestDatabase{t: t, identity: identity, key: publicKey, subject: subject, stored: make(map[string]assessmentReportReceipt), allow: true}
	composition, err := NewComposition(Dependencies{
		Session: handlerResponse("session"), Identity: handlerResponse("identity"), Inventory: handlerResponse("inventory"),
		Risk: handlerResponse("risk"), Workflow: &discoveryWorkflowSurface{evidenceDB: db}, Connector: handlerResponse("connector"),
	})
	if err != nil {
		t.Fatal(err)
	}
	router, err := NewProductMiddleware(ProductSecurity{
		PublicOrigin: "https://app.example.test", MaximumBodyBytes: 16 << 10,
		GenerateCorrelationID: func() string { return testCorrelationID },
		Authenticate: func(_ context.Context, credential Credential) (RequestIdentity, error) {
			if credential.Kind != CredentialBearerToken || credential.Value != "assessment-fixture" {
				return RequestIdentity{}, ErrAuthenticationRequired
			}
			return identity, nil
		},
	}, composition)
	if err != nil {
		t.Fatal(err)
	}
	scope := identity.Scope
	claim := assessmentreport.Envelope{
		OrganizationID: scope.OrganizationID().String(), WorkspaceID: scope.WorkspaceID().String(), EnvironmentID: scope.EnvironmentID().String(),
		ProducerID: "pid_10000006-0000-4000-8000-000000000006", ApplicationID: "pid_10000008-0000-4000-8000-000000000008",
		RunID: "build-123", Subject: subject, Format: assessmentreport.FormatSARIF, Coverage: "complete", ObservedAt: time.Now().Add(-time.Minute),
	}
	report := []byte(fmt.Sprintf(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fixture"}},"results":[{"ruleId":"fixture/configuration","level":"warning","message":{"text":%q},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/config.ts"},"region":{"startLine":4}}}]}]}]}`, strings.Repeat("raw-fixture-marker", 1024)))
	sign := func(claim assessmentreport.Envelope, report []byte) assessmentSubmission {
		claim.ReportDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(report))
		return assessmentSubmission{Envelope: claim, Report: report, Signature: ed25519.Sign(secret, claim.SigningMessage())}
	}
	send := func(submission assessmentSubmission, token string) *httptest.ResponseRecorder {
		t.Helper()
		payload, err := json.Marshal(submission)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, assessmentReportPath, strings.NewReader(string(payload)))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer "+token)
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	submission := sign(claim, report)
	first := send(submission, "assessment-fixture")
	retry := send(submission, "assessment-fixture")
	if first.Code != http.StatusOK || retry.Code != http.StatusOK || first.Body.String() != retry.Body.String() ||
		len(db.stored) != 1 || strings.Contains(first.Body.String(), "raw-fixture-marker") {
		t.Fatalf("expected identical redacted receipts, got %d %s and %d %s", first.Code, first.Body, retry.Code, retry.Body)
	}
	altered := []byte(strings.Replace(string(report), "raw-fixture-marker", "edited-fixture-value", 1))
	if response := send(sign(claim, altered), "assessment-fixture"); response.Code != http.StatusConflict {
		t.Fatalf("different evidence for the same run = %d %s", response.Code, response.Body)
	}
	tampered := submission
	tampered.Report = altered
	wrongScope := claim
	wrongScope.EnvironmentID = "pid_20000003-0000-4000-8000-000000000003"
	wrongRevision := claim
	wrongRevision.Subject.Commit = strings.Repeat("b", 40)
	wrongKey := submission
	wrongKey.Signature = make([]byte, ed25519.SignatureSize)
	for label, candidate := range map[string]assessmentSubmission{
		"tampered": tampered, "different environment": sign(wrongScope, report),
		"different revision": sign(wrongRevision, report), "wrong signing key": wrongKey,
	} {
		t.Run(label, func(t *testing.T) {
			if response := send(candidate, "assessment-fixture"); response.Code != http.StatusForbidden {
				t.Fatalf("expected refusal, got %d %s", response.Code, response.Body)
			}
		})
	}
	db.revokeOnSubmit = true
	if response := send(submission, "assessment-fixture"); response.Code != http.StatusForbidden || len(db.stored) != 1 {
		t.Fatalf("revocation did not fence the idempotent write: %d %s", response.Code, response.Body)
	}
	if response := send(submission, "unknown-token"); response.Code != http.StatusUnauthorized {
		t.Fatalf("unrecognized credential = %d %s", response.Code, response.Body)
	}
}
