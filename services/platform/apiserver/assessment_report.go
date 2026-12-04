package apiserver

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	assessmentReportPath              = "/api/v1/assessment-reports"
	permissionSubmitAssessmentReports = "submit_assessment_reports"
	assessmentReportBindingSQL        = `SELECT zasp_authorization80.assessment_producer_binding($1,$2,$3,$4,$5,$6,$7::jsonb)`
	assessmentReportSubmitSQL         = `SELECT zasp_authorization80.assessment_report_submit($1,$2,$3,$4,$5,$6::jsonb)`
	assessmentProducerPutSQL          = `SELECT zasp_authorization80.assessment_producer_put($1,$2,$3,$4,$5,$6,$7::jsonb)`
)

var (
	assessmentReportBodyLimit = int64(base64.StdEncoding.EncodedLen(assessmentreport.MaxReportBytes) + 8192)
	assessmentDigest          = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	assessmentRevision        = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)
)

type assessmentSubmission struct {
	Envelope  assessmentreport.Envelope `json:"envelope"`
	Report    []byte                    `json:"report"`
	Signature []byte                    `json:"signature"`
}

type assessmentProducerGrant struct {
	CredentialID    string                   `json:"credential_id,omitempty"`
	ApplicationID   string                   `json:"application_id,omitempty"`
	PublicKey       string                   `json:"public_key,omitempty"`
	Subject         assessmentreport.Subject `json:"subject,omitzero"`
	ExpiresAt       time.Time                `json:"expires_at,omitzero"`
	Revoke          bool                     `json:"revoke,omitempty"`
	ApplicationName string                   `json:"application_name,omitempty"`
	Owner           string                   `json:"owner,omitempty"`
}

type assessmentReportReceipt struct {
	Receipt        string `json:"receipt"`
	ReplayKey      string `json:"replay_key"`
	Format         string `json:"format"`
	Coverage       string `json:"coverage"`
	FindingCount   int    `json:"finding_count"`
	ComponentCount int    `json:"component_count"`
}

func validAssessmentProducerSubject(subject assessmentreport.Subject) bool {
	if subject.ImageDigest != "" {
		return assessmentDigest.MatchString(subject.ImageDigest) && subject.RepositoryID == "" && subject.Commit == ""
	}
	return validProductID(subject.RepositoryID) && (subject.Commit == "" || assessmentRevision.MatchString(subject.Commit))
}

func exactAssessmentPAT(binding CredentialBinding) bool {
	return binding.Kind == CredentialBearerToken && len(binding.PATCeiling) == 1 && binding.PATCeiling[0] == permissionSubmitAssessmentReports
}

func serveAssessmentReports(db JSONDatabase, w http.ResponseWriter, r *http.Request, route RoutedOperation) {
	w.Header().Set("Cache-Control", "no-store")
	identity, ok := IdentityFromRequest(r)
	if !ok {
		writeProductionError(w, r, ErrRepositoryAuthentication)
		return
	}
	if r.URL.RawQuery != "" {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	switch route.OperationID {
	case "submitAssessmentReport":
		submitAssessmentReport(db, w, r, identity, time.Now().UTC())
	case "submitBuildAttestation":
		submitBuildAttestation(db, w, r, identity, time.Now().UTC())
	case "putAssessmentProducerGrant":
		putAssessmentProducerGrant(db, w, r, identity, route.PathParameters["id"], time.Now().UTC())
	default:
		writeProductionError(w, r, ErrRepositoryNotFound)
	}
}

func submitAssessmentReport(db JSONDatabase, w http.ResponseWriter, r *http.Request, identity RequestIdentity, now time.Time) {
	if r.Method != http.MethodPost || identity.CredentialKind != CredentialBearerToken || !exactAssessmentPAT(identity.credentialBinding) {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	var submission assessmentSubmission
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Body == nil || err != nil || mediaType != "application/json" {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, assessmentReportBodyLimit+1))
	defer clear(body)
	if err != nil || int64(len(body)) > assessmentReportBodyLimit ||
		!validUniqueLowercaseJSONKeys(json.NewDecoder(bytes.NewReader(body)), 0) ||
		!exactJSONFields(body, "envelope", "report", "signature") || decodeStrictRisk(body, &submission) != nil ||
		len(submission.Report) == 0 || len(submission.Report) > assessmentreport.MaxReportBytes || len(submission.Signature) != ed25519.SignatureSize {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	defer clear(submission.Report)
	claim := submission.Envelope
	scope := identity.Scope
	o, ws, e := scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String()
	producer, producerErr := domain.ParseProductID(claim.ProducerID)
	application, applicationErr := domain.ParseProductID(claim.ApplicationID)
	if claim.OrganizationID != o || claim.WorkspaceID != ws || claim.EnvironmentID != e || producerErr != nil || applicationErr != nil ||
		!validAssessmentProducerSubject(claim.Subject) {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	actor := identity.PrincipalID.String()
	subject, _ := json.Marshal(claim.Subject)
	binding, err := db.QueryJSON(r.Context(), assessmentReportBindingSQL, o, ws, e, actor, claim.ProducerID, claim.ApplicationID, string(subject))
	if err != nil {
		writeWorkflowMutationError(w, r, err)
		return
	}
	if bytes.Equal(binding, []byte("null")) || bytes.Equal(binding, []byte(`"forbidden"`)) {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	var recorded struct {
		PublicKey string    `json:"public_key"`
		ExpiresAt time.Time `json:"expires_at"`
		Version   int64     `json:"version"`
	}
	if !exactJSONFields(binding, "public_key", "expires_at", "version") ||
		decodeStrictRisk(binding, &recorded) != nil || recorded.Version < 1 {
		writeProductionError(w, r, ErrRepositoryUnavailable)
		return
	}
	key, err := hex.DecodeString(recorded.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		writeProductionError(w, r, ErrRepositoryUnavailable)
		return
	}
	grant := assessmentreport.Grant{
		Scope: scope, ProducerID: producer, ApplicationID: application,
		PublicKey: key, Subject: claim.Subject, ExpiresAt: recorded.ExpiresAt,
	}
	report, err := assessmentreport.Verify(grant, claim, submission.Report, submission.Signature, now)
	if errors.Is(err, assessmentreport.ErrUnauthorized) {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	if errors.Is(err, assessmentreport.ErrUnsupported) {
		writeProductionStatusError(w, r, http.StatusBadRequest, "unsupported_assessment_format", "The assessment format or version is unsupported", false)
		return
	}
	if err != nil {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	normalized, err := json.Marshal(report)
	if err != nil {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	result, err := db.QueryJSON(r.Context(), assessmentReportSubmitSQL, o, ws, e, actor, recorded.Version, string(normalized))
	if routeAssessmentMutationError(w, r, result, err) {
		return
	}
	var receipt assessmentReportReceipt
	if !exactJSONFields(result, "receipt", "replay_key", "format", "coverage", "finding_count", "component_count") ||
		decodeStrictRisk(result, &receipt) != nil || receipt.Receipt != report.Receipt || receipt.ReplayKey != report.ReplayKey ||
		receipt.Format != report.Claim.Format || receipt.Coverage != report.Coverage ||
		receipt.FindingCount != len(report.Findings) || receipt.ComponentCount != len(report.NPMPackages) {
		writeProductionError(w, r, ErrRepositoryUnavailable)
		return
	}
	writeJSONValue(w, r, http.StatusOK, receipt, nil)
}

func putAssessmentProducerGrant(db JSONDatabase, w http.ResponseWriter, r *http.Request, identity RequestIdentity, producer string, now time.Time) {
	if r.Method != http.MethodPut || identity.CredentialKind != CredentialBrowserSession || !identity.FreshAuthenticated {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	var input struct {
		ExpectedVersion *int64          `json:"expected_version"`
		Grant           json.RawMessage `json:"grant"`
	}
	if r.Body == nil || r.Header.Get("Content-Type") != "application/json" {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024+1))
	if err != nil || len(body) > 16*1024 || !validProductID(producer) ||
		!validUniqueLowercaseJSONKeys(json.NewDecoder(bytes.NewReader(body)), 0) || !exactJSONFields(body, "expected_version", "grant") ||
		decodeStrictRisk(body, &input) != nil || input.ExpectedVersion == nil ||
		*input.ExpectedVersion < 0 || *input.ExpectedVersion >= 1<<31 || len(input.Grant) == 0 {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	version := *input.ExpectedVersion
	var grant assessmentProducerGrant
	if decodeStrictRisk(input.Grant, &grant) != nil || !validAssessmentGrantInput(input.Grant, grant, version, now) {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	scope := identity.Scope
	result, err := db.QueryJSON(r.Context(), assessmentProducerPutSQL, scope.OrganizationID().String(), scope.WorkspaceID().String(),
		scope.EnvironmentID().String(), identity.PrincipalID.String(), producer, version, string(input.Grant))
	if routeAssessmentMutationError(w, r, result, err) {
		return
	}
	var receipt struct {
		ProducerID string `json:"producer_id"`
		Version    int64  `json:"version"`
		Status     string `json:"status"`
	}
	if !exactJSONFields(result, "producer_id", "version", "status") || decodeStrictRisk(result, &receipt) != nil ||
		receipt.ProducerID != producer || receipt.Version != version+1 ||
		(grant.Revoke && receipt.Status != "revoked") || (!grant.Revoke && receipt.Status != "active") {
		writeProductionError(w, r, ErrRepositoryUnavailable)
		return
	}
	writeJSONValue(w, r, http.StatusOK, receipt, nil)
}

func validAssessmentGrantInput(raw json.RawMessage, grant assessmentProducerGrant, version int64, now time.Time) bool {
	if grant.Revoke {
		return version > 0 && exactJSONFields(raw, "revoke")
	}
	key, err := hex.DecodeString(grant.PublicKey)
	fields := []string{"credential_id", "application_id", "public_key", "subject", "expires_at"}
	if extractJSONField(raw, "application_name") != nil {
		if grant.ApplicationName == "" || strings.TrimSpace(grant.ApplicationName) != grant.ApplicationName ||
			len(grant.ApplicationName) > 128 || strings.ContainsFunc(grant.ApplicationName, unicode.IsControl) {
			return false
		}
		fields = append(fields, "application_name")
	}
	if extractJSONField(raw, "owner") != nil {
		if !validProductID(grant.Owner) {
			return false
		}
		fields = append(fields, "owner")
	}
	return exactJSONFields(raw, fields...) &&
		validProductID(grant.CredentialID) && validProductID(grant.ApplicationID) && err == nil &&
		len(key) == ed25519.PublicKeySize && hex.EncodeToString(key) == grant.PublicKey &&
		validAssessmentProducerSubject(grant.Subject) && grant.ExpiresAt.After(now)
}

func routeAssessmentMutationError(w http.ResponseWriter, r *http.Request, raw json.RawMessage, err error) bool {
	if err == nil {
		switch string(raw) {
		case `"conflict"`:
			err = ErrRepositoryConflict
		case "null", `"forbidden"`:
			err = ErrRepositoryAuthorization
		}
	}
	if err == nil {
		return false
	}
	writeWorkflowMutationError(w, r, err)
	return true
}

func init() {
	env := func(g RequestAuthorization) bool {
		return authorizationNativeTargetAllowed(g, "environment", g.Identity.Scope.EnvironmentID().String())
	}
	narrow := func(g RequestAuthorization, _ []any) bool {
		return env(g) && g.Identity.CredentialKind == CredentialBearerToken && exactAssessmentPAT(g.Credential)
	}
	productStatementRules[buildAttestationBindingSQL] = productStatementRule{operations: []string{"submitBuildAttestation"}, arguments: 7, scope: 1, actor: 4, check: narrow}
	productStatementRules[buildAttestationSubmitSQL] = productStatementRule{operations: []string{"submitBuildAttestation"}, arguments: 8, scope: 1, actor: 4, check: narrow}
	productStatementRules[assessmentReportBindingSQL] = productStatementRule{operations: []string{"submitAssessmentReport"}, arguments: 7, scope: 1, actor: 4, check: narrow}
	productStatementRules[assessmentReportSubmitSQL] = productStatementRule{operations: []string{"submitAssessmentReport"}, arguments: 6, scope: 1, actor: 4, check: narrow}
	productStatementRules[assessmentProducerPutSQL] = productStatementRule{
		operations: []string{"putAssessmentProducerGrant"}, arguments: 7, scope: 1, actor: 4, object: 5, fresh: true, browserOnly: true,
		check: func(g RequestAuthorization, _ []any) bool { return env(g) },
	}
}
