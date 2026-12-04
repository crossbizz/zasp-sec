// Package assessmentreport verifies and normalizes redacted CI evidence.
package assessmentreport

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	FormatSARIF     = "sarif"
	FormatCycloneDX = "cyclonedx"
	MaxReportBytes  = 4 << 20
	maxEntries      = 10_000
)

var (
	ErrUnauthorized = errors.New("report producer or subject is unauthorized")
	ErrInvalid      = errors.New("invalid assessment report")
	ErrUnsupported  = errors.New("unsupported assessment format or version")

	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	commitPattern = regexp.MustCompile(`^[a-f0-9]{40}([a-f0-9]{24})?$`)
	tokenPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:/+-]{0,127}$`)
	routePart     = regexp.MustCompile(`^(?:[A-Za-z0-9][A-Za-z0-9._~-]*|\{[A-Za-z][A-Za-z0-9_]*\})$`)
)

// Grant is the server-side authorization for a producer and its exact report subject.
type Grant struct {
	Scope         domain.Scope
	ProducerID    domain.ProductID
	ApplicationID domain.ProductID
	PublicKey     ed25519.PublicKey
	Subject       Subject
	ExpiresAt     time.Time
}

type Subject struct {
	RepositoryID string `json:"repository_id,omitempty"`
	Commit       string `json:"commit,omitempty"`
	ImageDigest  string `json:"image_digest,omitempty"`
}

func (s Subject) valid(format string) bool {
	switch format {
	case FormatSARIF:
		_, err := domain.ParseProductID(s.RepositoryID)
		return err == nil && commitPattern.MatchString(s.Commit) && s.ImageDigest == ""
	case FormatCycloneDX:
		return digestPattern.MatchString(s.ImageDigest) && s.RepositoryID == "" && s.Commit == ""
	default:
		return false
	}
}

// AssessmentBoundary records the redacted scope supplied by an independent issuer.
// Routes use templates and roles use product identifiers rather than account labels.
type AssessmentBoundary struct {
	Method        string   `json:"method"`
	RouteTemplate string   `json:"route_template"`
	CoveredRoles  []string `json:"covered_roles,omitempty"`
}

func (b AssessmentBoundary) valid() bool {
	if !slices.Contains([]string{"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}, b.Method) ||
		len(b.RouteTemplate) == 0 || len(b.RouteTemplate) > 256 || b.RouteTemplate[0] != '/' || len(b.CoveredRoles) > 20 {
		return false
	}
	if b.RouteTemplate != "/" {
		for part := range strings.SplitSeq(b.RouteTemplate[1:], "/") {
			if !routePart.MatchString(part) {
				return false
			}
		}
	}
	seen := make(map[string]struct{}, len(b.CoveredRoles))
	for _, role := range b.CoveredRoles {
		if _, err := domain.ParseProductID(role); err != nil {
			return false
		}
		if _, duplicate := seen[role]; duplicate {
			return false
		}
		seen[role] = struct{}{}
	}
	return true
}

// Envelope binds the exact report bytes to an authorized producer, run and subject.
type Envelope struct {
	OrganizationID string              `json:"organization_id"`
	WorkspaceID    string              `json:"workspace_id"`
	EnvironmentID  string              `json:"environment_id"`
	ProducerID     string              `json:"producer_id"`
	ApplicationID  string              `json:"application_id"`
	RunID          string              `json:"run_id"`
	Subject        Subject             `json:"subject"`
	Format         string              `json:"format"`
	ReportDigest   string              `json:"report_digest"`
	Coverage       string              `json:"coverage"`
	ObservedAt     time.Time           `json:"observed_at"`
	Boundary       *AssessmentBoundary `json:"assessment_boundary,omitempty"`
}

// SigningMessage is the versioned encoding signed by the CI producer.
func (e Envelope) SigningMessage() []byte {
	e.ObservedAt = e.ObservedAt.UTC()
	payload, _ := json.Marshal(e)
	return append([]byte("zasp-assessment-report.v1\n"), payload...)
}

type Location struct {
	Path string `json:"path"`
	Line int    `json:"line,omitempty"`
}

type Finding struct {
	ObservationID string     `json:"observation_id"`
	UpstreamID    string     `json:"upstream_id,omitempty"`
	RuleID        string     `json:"rule_id"`
	OriginalLevel string     `json:"original_level"`
	Locations     []Location `json:"locations"`
}

type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

type Report struct {
	Claim        Envelope  `json:"claim"`
	ReplayKey    string    `json:"replay_key"`
	Receipt      string    `json:"receipt"`
	Version      string    `json:"version"`
	Coverage     string    `json:"coverage"`
	Findings     []Finding `json:"findings,omitempty"`
	NPMPackages  []Package `json:"npm_packages,omitempty"`
	RoleCoverage string    `json:"role_coverage,omitempty"`
}

// Verify checks integrity and authorization before interpreting the report. Its
// result contains no scanner messages, source, or arbitrary scanner metadata.
func Verify(grant Grant, claim Envelope, raw, signature []byte, now time.Time) (Report, error) {
	if len(raw) == 0 || len(raw) > MaxReportBytes {
		return Report{}, ErrInvalid
	}
	if grant.Scope.Validate() != nil || len(grant.PublicKey) != ed25519.PublicKeySize ||
		!grant.ExpiresAt.After(now) || claim.Subject != grant.Subject ||
		claim.OrganizationID != grant.Scope.OrganizationID().String() ||
		claim.WorkspaceID != grant.Scope.WorkspaceID().String() ||
		claim.EnvironmentID != grant.Scope.EnvironmentID().String() ||
		claim.ProducerID != grant.ProducerID.String() || claim.ApplicationID != grant.ApplicationID.String() {
		return Report{}, ErrUnauthorized
	}
	_, producerErr := domain.ParseProductID(claim.ProducerID)
	_, applicationErr := domain.ParseProductID(claim.ApplicationID)
	if producerErr != nil || applicationErr != nil || !ed25519.Verify(grant.PublicKey, claim.SigningMessage(), signature) ||
		claim.ReportDigest != digest(raw) {
		return Report{}, ErrUnauthorized
	}
	if claim.Format != FormatSARIF && claim.Format != FormatCycloneDX {
		return Report{}, ErrUnsupported
	}
	if !claim.Subject.valid(claim.Format) || !tokenPattern.MatchString(claim.RunID) ||
		claim.ObservedAt.IsZero() || claim.ObservedAt.After(now) ||
		(claim.Coverage != "complete" && claim.Coverage != "partial") ||
		(claim.Boundary != nil && (claim.Format != FormatSARIF || !claim.Boundary.valid())) {
		return Report{}, ErrInvalid
	}

	claim.ObservedAt = claim.ObservedAt.UTC()
	// One producer run can submit multiple subjects. Changed evidence for an
	// identical run and subject has the same replay key and a different receipt.
	key := claim
	key.ReportDigest, key.Coverage, key.ObservedAt = "", "", time.Time{}
	key.Boundary = nil
	report := Report{Claim: claim, ReplayKey: digest(key.SigningMessage()), Receipt: digest(claim.SigningMessage()), Coverage: claim.Coverage}
	if claim.Boundary != nil {
		report.RoleCoverage = "unknown"
		if len(claim.Boundary.CoveredRoles) > 0 {
			report.RoleCoverage = "reported"
		}
	}
	var err error
	switch claim.Format {
	case FormatSARIF:
		err = report.normalizeSARIF(raw)
	case FormatCycloneDX:
		err = report.normalizeCycloneDX(raw)
	}
	if err != nil {
		return Report{}, err
	}
	return report, nil
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}
