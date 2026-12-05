package apiserver

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	buildAttestationPath       = "/api/v1/build-attestations"
	buildAttestationBodyLimit  = 4096
	buildAttestationBindingSQL = `SELECT zasp_authorization80.build_attestation_binding($1,$2,$3,$4,$5,$6,$7)`
	buildAttestationSubmitSQL  = `SELECT zasp_authorization80.build_attestation_submit($1,$2,$3,$4,$5,$6,$7,$8)`
)

type buildAttestationInput struct {
	Claim     assessmentreport.BuildProvenance `json:"claim"`
	Signature []byte                           `json:"signature"`
}

type buildAttestationBinding struct {
	RepositoryID       string    `json:"repository_id"`
	Commit             string    `json:"commit"`
	ImageDigest        string    `json:"image_digest"`
	DeploymentEvidence string    `json:"deployment_evidence_id"`
	Issuer             string    `json:"issuer"`
	Builder            string    `json:"builder"`
	Workflow           string    `json:"workflow"`
	PublicKey          string    `json:"public_key"`
	ExpiresAt          time.Time `json:"expires_at"`
}

type buildAttestationReceipt struct {
	Kind         string `json:"kind"`
	Receipt      string `json:"receipt"`
	RepositoryID string `json:"repository_id"`
	Commit       string `json:"commit"`
	ImageDigest  string `json:"image_digest"`
}

func submitBuildAttestation(db JSONDatabase, w http.ResponseWriter, r *http.Request, identity RequestIdentity, now time.Time) {
	if r.Method != http.MethodPost || identity.CredentialKind != CredentialBearerToken || !exactAssessmentPAT(identity.credentialBinding) {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if r.Body == nil || err != nil || media != "application/json" {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, buildAttestationBodyLimit+1))
	var input buildAttestationInput
	if err != nil || len(body) > buildAttestationBodyLimit || !validUniqueLowercaseJSONKeys(json.NewDecoder(bytes.NewReader(body)), 0) ||
		!exactJSONFields(body, "claim", "signature") ||
		!exactJSONFields(extractJSONField(body, "claim"), "producer_id", "application_id", "trust_version", "organization_id", "workspace_id",
			"environment_id", "kind", "issuer", "builder", "workflow", "repository_id", "commit", "image_digest", "run_id", "observed_at") ||
		decodeStrictRisk(body, &input) != nil || len(input.Signature) != ed25519.SignatureSize {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	claim := input.Claim
	scope := identity.Scope
	o, ws, e := scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String()
	if claim.OrganizationID != o || claim.WorkspaceID != ws || claim.EnvironmentID != e ||
		!validProductID(claim.ProducerID) || !validProductID(claim.ApplicationID) || claim.TrustVersion < 1 {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	actor := identity.PrincipalID.String()
	rawBinding, err := db.QueryJSON(r.Context(), buildAttestationBindingSQL, o, ws, e, actor, claim.ProducerID, claim.ApplicationID, claim.TrustVersion)
	if routeAssessmentMutationError(w, r, rawBinding, err) {
		return
	}
	var binding buildAttestationBinding
	if !exactJSONFields(rawBinding, "repository_id", "commit", "image_digest", "deployment_evidence_id", "issuer", "builder", "workflow", "public_key", "expires_at") ||
		decodeStrictRisk(rawBinding, &binding) != nil || !validProductID(binding.DeploymentEvidence) {
		writeProductionError(w, r, ErrRepositoryUnavailable)
		return
	}
	repository, repoErr := domain.ParseProductID(binding.RepositoryID)
	publicKey, keyErr := hex.DecodeString(binding.PublicKey)
	if repoErr != nil || keyErr != nil || len(publicKey) != ed25519.PublicKeySize {
		writeProductionError(w, r, ErrRepositoryUnavailable)
		return
	}
	trust := assessmentreport.BuildTrust{
		Scope: scope, RepositoryID: repository, Issuer: binding.Issuer, Builder: binding.Builder,
		Workflow: binding.Workflow, PublicKey: publicKey, ExpiresAt: binding.ExpiresAt,
	}
	receipt, err := assessmentreport.VerifyBuildProvenance(trust, binding.Commit, binding.ImageDigest, claim, input.Signature, now)
	if errors.Is(err, assessmentreport.ErrUnauthorized) {
		writeWorkflowMutationError(w, r, ErrRepositoryAuthorization)
		return
	}
	if err != nil {
		writeProductionError(w, r, ErrRepositoryOperation)
		return
	}
	// Send the canonical signing encoding so the database can recompute the receipt.
	message := claim.SigningMessage()
	history, err := db.QueryJSON(r.Context(), buildAttestationSubmitSQL, o, ws, e, actor, binding.DeploymentEvidence, receipt,
		string(message), input.Signature)
	if routeAssessmentMutationError(w, r, history, err) {
		return
	}
	var result buildAttestationReceipt
	expected := buildAttestationReceipt{Kind: assessmentreport.BuildProvenanceKind, Receipt: receipt,
		RepositoryID: binding.RepositoryID, Commit: binding.Commit, ImageDigest: binding.ImageDigest}
	if !exactJSONFields(history, "kind", "receipt", "repository_id", "commit", "image_digest") ||
		decodeStrictRisk(history, &result) != nil || result != expected {
		writeProductionError(w, r, ErrRepositoryUnavailable)
		return
	}
	writeJSONValue(w, r, http.StatusOK, result, nil)
}
