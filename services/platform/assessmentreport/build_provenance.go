package assessmentreport

import (
	"crypto/ed25519"
	"encoding/json"
	"regexp"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const BuildProvenanceKind = "build_provenance"

var builderIdentityPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/@+-]{0,511}$`)

// BuildTrust is configured for a trusted CI issuer, individual builder and
// workflow, repository and key. Image reports have their own producer grant.
type BuildTrust struct {
	Scope                     domain.Scope
	RepositoryID              domain.ProductID
	Issuer, Builder, Workflow string
	PublicKey                 ed25519.PublicKey
	ExpiresAt                 time.Time
}

type BuildProvenance struct {
	ProducerID     string    `json:"producer_id,omitempty"`
	ApplicationID  string    `json:"application_id,omitempty"`
	TrustVersion   int64     `json:"trust_version,omitempty"`
	OrganizationID string    `json:"organization_id"`
	WorkspaceID    string    `json:"workspace_id"`
	EnvironmentID  string    `json:"environment_id"`
	Kind           string    `json:"kind"`
	Issuer         string    `json:"issuer"`
	Builder        string    `json:"builder"`
	Workflow       string    `json:"workflow"`
	RepositoryID   string    `json:"repository_id"`
	Commit         string    `json:"commit"`
	ImageDigest    string    `json:"image_digest"`
	RunID          string    `json:"run_id"`
	ObservedAt     time.Time `json:"observed_at"`
}

func (value BuildProvenance) SigningMessage() []byte {
	value.ObservedAt = value.ObservedAt.UTC()
	payload, _ := json.Marshal(value)
	return append([]byte("zasp-build-provenance.v1\n"), payload...)
}

// VerifyBuildProvenance proves a scoped source edge for an already resolved
// image digest. A signed package inventory independently establishes SBOM
// coverage. Its signature cannot establish a source edge.
func VerifyBuildProvenance(trust BuildTrust, expectedRevision, deployedDigest string, claim BuildProvenance, signature []byte, now time.Time) (string, error) {
	if trust.Scope.Validate() != nil || trust.RepositoryID.IsZero() || len(trust.PublicKey) != ed25519.PublicKeySize || !trust.ExpiresAt.After(now) ||
		!builderIdentityPattern.MatchString(trust.Issuer) || !builderIdentityPattern.MatchString(trust.Builder) || !builderIdentityPattern.MatchString(trust.Workflow) ||
		claim.OrganizationID != trust.Scope.OrganizationID().String() || claim.WorkspaceID != trust.Scope.WorkspaceID().String() ||
		claim.EnvironmentID != trust.Scope.EnvironmentID().String() || claim.RepositoryID != trust.RepositoryID.String() ||
		claim.Issuer != trust.Issuer || claim.Builder != trust.Builder || claim.Workflow != trust.Workflow {
		return "", ErrUnauthorized
	}
	if claim.Kind != BuildProvenanceKind || !commitPattern.MatchString(expectedRevision) || !digestPattern.MatchString(deployedDigest) ||
		claim.Commit != expectedRevision || claim.ImageDigest != deployedDigest || !tokenPattern.MatchString(claim.RunID) ||
		claim.ObservedAt.IsZero() || claim.ObservedAt.After(now) {
		return "", ErrInvalid
	}
	message := claim.SigningMessage()
	if !ed25519.Verify(trust.PublicKey, message, signature) {
		return "", ErrUnauthorized
	}
	return digest(message), nil
}
