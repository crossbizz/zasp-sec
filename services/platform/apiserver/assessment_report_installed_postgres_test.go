package apiserver

import (
	"bytes"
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

func TestAssessmentReportTR07TR08TE04InstalledPostgres(t *testing.T) {
	baseline := startInstalledV2Baseline(t)
	admin := baseline.member("security_admin", "manage_api_tokens", "view")
	if err := baseline.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repository, err := NewPostgresRepository(baseline.product)
	if err != nil {
		t.Fatal(err)
	}
	issue, _ := installedWorkloadTokenIssuer(t, baseline, repository, admin)
	producer := issue("CI assessment fixture", `["submit_assessment_reports"]`)
	sibling := issue("Other CI credential", `["submit_assessment_reports"]`)
	if !exactAssessmentPAT(producer.binding) {
		t.Fatal("issued token did not retain its submission-only scope")
	}
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mustJSON := func(value any) string {
		t.Helper()
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return string(encoded)
	}
	producerID, applicationID, repositoryID := baseline.id(), baseline.id(), baseline.id()
	subject := assessmentreport.Subject{RepositoryID: repositoryID, Commit: strings.Repeat("a", 40)}
	grantPath := "/api/v1/assessment-producer-grants/" + producerID
	handler := &discoveryWorkflowSurface{evidenceDB: baseline.product}
	put := func(input string) *httptest.ResponseRecorder {
		t.Helper()
		return baseline.serve(handler, admin, "putAssessmentProducerGrant", http.MethodPut, grantPath,
			map[string]string{"id": producerID}, input, nil)
	}
	enroll := mustJSON(map[string]any{"expected_version": 0, "grant": assessmentProducerGrant{
		CredentialID: producer.binding.ID, ApplicationID: applicationID, ApplicationName: "CI staging application", Owner: admin.identity.PrincipalID.String(),
		PublicKey: hex.EncodeToString(public), Subject: subject, ExpiresAt: time.Now().UTC().Add(30 * time.Minute),
	}})
	created := put(enroll)
	if created.Code != http.StatusOK || !strings.Contains(created.Body.String(), `"version":1`) {
		t.Fatalf("enroll standalone CI producer: %d %s", created.Code, created.Body)
	}
	claim := assessmentreport.Envelope{
		OrganizationID: baseline.o, WorkspaceID: baseline.w, EnvironmentID: baseline.e,
		ProducerID: producerID, ApplicationID: applicationID, RunID: "ci-staging-1", Subject: subject, Format: assessmentreport.FormatSARIF,
		Coverage: "complete", ObservedAt: time.Now().UTC().Add(-time.Minute),
		Boundary: &assessmentreport.AssessmentBoundary{Method: "GET", RouteTemplate: "/api/orders/{id}"},
	}
	const privateMarker = "unretained-scanner-message-3a904"
	raw := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"fixture"}},"results":[{"ruleId":"fixture/rule","level":"warning","message":{"text":"` + privateMarker + `"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/orders.ts"},"region":{"startLine":4}}}]}]}]}`)
	sign := func(report []byte) string {
		t.Helper()
		claim.ReportDigest = fmt.Sprintf("sha256:%x", sha256.Sum256(report))
		return mustJSON(assessmentSubmission{Envelope: claim, Report: report, Signature: ed25519.Sign(private, claim.SigningMessage())})
	}
	post := func(caller installedPrincipal, payload string) *httptest.ResponseRecorder {
		t.Helper()
		return baseline.serve(handler, caller, "submitAssessmentReport", http.MethodPost, assessmentReportPath, nil, payload, nil)
	}
	payload := sign(raw)
	first := post(producer, payload)
	retry := post(producer, payload)
	if first.Code != http.StatusOK || retry.Code != http.StatusOK || !bytes.Equal(first.Body.Bytes(), retry.Body.Bytes()) ||
		!strings.Contains(first.Body.String(), `"finding_count":1`) || strings.Contains(first.Body.String(), privateMarker) {
		t.Fatalf("submit and replay: %d %s; %d %s", first.Code, first.Body, retry.Code, retry.Body)
	}
	if other := post(sibling, payload); other.Code != http.StatusForbidden {
		t.Fatalf("another dedicated credential used this grant: %d %s", other.Code, other.Body)
	}
	changed := sign(bytes.Replace(raw, []byte(privateMarker), []byte("other-message"), 1))
	if conflict := post(producer, changed); conflict.Code != http.StatusConflict {
		t.Fatalf("changed report reused the receipt: %d %s", conflict.Code, conflict.Body)
	}
	if revoked := put(`{"expected_version":1,"grant":{"revoke":true}}`); revoked.Code != http.StatusOK {
		t.Fatalf("revoke producer: %d %s", revoked.Code, revoked.Body)
	}
	if after := post(producer, payload); after.Code != http.StatusForbidden {
		t.Fatalf("revoked producer kept its binding: %d %s", after.Code, after.Body)
	}
}
