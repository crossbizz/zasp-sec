// Package deploymentverification evaluates independent production evidence for
// an occurrence. Change-system events alone cannot verify a deployment.
package deploymentverification

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

var (
	ErrEvidence             = errors.New("invalid deployment verification evidence")
	digestPattern           = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imageRepositoryPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,319}$`)
	containerNamePattern    = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	componentNamePattern    = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9._/@-]{0,255}$`)
	componentVersionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$`)
)

// ValidContainerName reports whether a container name can bind deployment evidence.
func ValidContainerName(value string) bool {
	return containerNamePattern.MatchString(value)
}

type ChangeProgress string

const (
	ChangeOpen         ChangeProgress = "open"
	ChangePRLinked     ChangeProgress = "pr_linked"
	ChangeMerged       ChangeProgress = "merged"
	ChangeTicketClosed ChangeProgress = "ticket_closed"
	ChangePlanApproved ChangeProgress = "plan_approved"
)

type Coverage string

const (
	CoverageUnknown Coverage = "unknown"
	CoveragePartial Coverage = "partial"
	CoverageCurrent Coverage = "current"
)

type Disposition string

const (
	DispositionOpen     Disposition = "open"
	DispositionVerified Disposition = "verified"
	DispositionReopened Disposition = "reopened"
)

type AdvisoryImpact string

const (
	ImpactAffected AdvisoryImpact = "affected"
	ImpactNoMatch  AdvisoryImpact = "assessed_without_match"
	ImpactUnknown  AdvisoryImpact = "unknown"
)

type Target struct {
	Scope              domain.Scope     `json:"-"`
	FindingID          domain.ProductID `json:"finding_id"`
	OccurrenceID       domain.ProductID `json:"occurrence_id"`
	WorkloadID         domain.ProductID `json:"workload_id"`
	DeploymentReaderID domain.ProductID `json:"deployment_reader_id"`
	AssessmentReaderID domain.ProductID `json:"assessment_reader_id"`
	DeploymentUID      string           `json:"deployment_uid"`
	ServiceUID         string           `json:"service_uid"`
	ContainerName      string           `json:"container_name"`
	AffectedDigest     string           `json:"affected_digest"`
	ReplacementDigest  string           `json:"replacement_digest"`
	Ecosystem          string           `json:"ecosystem"`
	Package            string           `json:"package"`
	Advisory           string           `json:"advisory"`
	AffectedVersion    string           `json:"affected_version"`
	ReplacementVersion string           `json:"replacement_version"`
	Freshness          time.Duration    `json:"freshness_ns"`
}

// Observation orders complete and failed reads from the same scope and source.
// Cursor is assigned by the authoritative reader. ObservedAt belongs to the
// provider observation, and IngestedAt records when the platform received it.
type Observation struct {
	Scope      domain.Scope     `json:"-"`
	ReaderID   domain.ProductID `json:"reader_id"`
	EvidenceID domain.ProductID `json:"evidence_id"`
	Cursor     uint64           `json:"cursor"`
	ObservedAt time.Time        `json:"observed_at"`
	IngestedAt time.Time        `json:"ingested_at"`
}

type Instance struct {
	// UID identifies one workload replica, including replicas still draining.
	UID             string `json:"uid"`
	Digest          string `json:"digest"`
	Eligible        bool   `json:"eligible"`
	ImageRepository string `json:"image_repository,omitempty"`
}

type Deployment struct {
	Observation
	WorkloadID       domain.ProductID `json:"workload_id"`
	DeploymentUID    string           `json:"deployment_uid"`
	ServiceUID       string           `json:"service_uid"`
	ContainerName    string           `json:"container_name"`
	Complete         bool             `json:"complete"`
	ExpectedReplicas int              `json:"expected_replicas"`
	Instances        []Instance       `json:"instances"`
}

// Assessment is a digest- and advisory-bound result. Versions lists every
// observed version of the target package within the stated scanner coverage.
type Assessment struct {
	Observation
	Digest           string     `json:"digest"`
	Ecosystem        string     `json:"ecosystem"`
	Package          string     `json:"package"`
	Advisory         string     `json:"advisory"`
	Complete         bool       `json:"complete"`
	Affected         bool       `json:"affected"`
	Versions         []string   `json:"versions"`
	AssessedAt       *time.Time `json:"assessed_at,omitempty"`
	ReportReceipt    string     `json:"report_receipt,omitempty"`
	AdvisorySnapshot string     `json:"advisory_snapshot,omitempty"`
}

type Receipt struct {
	ID                   string           `json:"id"`
	DeploymentEvidenceID domain.ProductID `json:"deployment_evidence_id"`
	AssessmentEvidenceID domain.ProductID `json:"assessment_evidence_id,omitzero"`
	Disposition          Disposition      `json:"disposition"`
	Digest               string           `json:"digest"`
	ObservedAt           time.Time        `json:"observed_at"`
	RecordedAt           time.Time        `json:"recorded_at"`
}

type Status struct {
	ChangeProgress    ChangeProgress `json:"change_progress"`
	Coverage          Coverage       `json:"coverage"`
	CoverageReason    string         `json:"coverage_reason,omitempty"`
	Disposition       Disposition    `json:"disposition"`
	CurrentlyVerified bool           `json:"currently_verified"`
	Eligible          int            `json:"eligible"`
	OnReplacement     int            `json:"on_replacement"`
	OnAffected        int            `json:"on_affected,omitempty"`
	AdvisoryImpact    AdvisoryImpact `json:"advisory_impact,omitempty"`
	ObservedAt        *time.Time     `json:"observed_at,omitempty"`
	LastCompleteAt    *time.Time     `json:"last_complete_at,omitempty"`
	LastVerification  *Receipt       `json:"last_verification,omitempty"`
}

// Rollout evaluates evidence for a single occurrence and workload.
// Callers serialize access while reconciling an occurrence.
type Rollout struct {
	target           Target
	change           ChangeProgress
	disposition      Disposition
	deployment       Deployment
	assessment       Assessment
	lastCompleteAt   time.Time
	lastVerification *Receipt
}

func NewRollout(target Target) (*Rollout, error) {
	if target.Scope.Validate() != nil || target.FindingID.IsZero() || target.OccurrenceID.IsZero() ||
		target.WorkloadID.IsZero() || target.DeploymentReaderID.IsZero() || target.AssessmentReaderID.IsZero() ||
		!componentVersionPattern.MatchString(target.DeploymentUID) || !componentVersionPattern.MatchString(target.ServiceUID) || !ValidContainerName(target.ContainerName) ||
		!digestPattern.MatchString(target.AffectedDigest) || !digestPattern.MatchString(target.ReplacementDigest) || target.AffectedDigest == target.ReplacementDigest ||
		!componentNamePattern.MatchString(target.Ecosystem) || !componentNamePattern.MatchString(target.Package) || !componentNamePattern.MatchString(target.Advisory) ||
		!componentVersionPattern.MatchString(target.AffectedVersion) || !componentVersionPattern.MatchString(target.ReplacementVersion) || target.AffectedVersion == target.ReplacementVersion ||
		target.Freshness <= 0 {
		return nil, ErrEvidence
	}
	return &Rollout{target: target, change: ChangeOpen, disposition: DispositionOpen}, nil
}

func (rollout *Rollout) RecordChange(progress ChangeProgress) error {
	switch progress {
	case ChangeOpen, ChangePRLinked, ChangeMerged, ChangeTicketClosed, ChangePlanApproved:
		rollout.change = progress
		return nil
	default:
		return ErrEvidence
	}
}

// RecordDeployment consumes the reader's complete scoped snapshot or a report
// of lost coverage. An accepted snapshot replaces the previous read as a unit.
func (rollout *Rollout) RecordDeployment(value Deployment, now time.Time) (*Receipt, error) {
	if err := rollout.validateDeployment(value, now); err != nil {
		return nil, err
	}
	if !newObservation(value.Observation, rollout.deployment.Observation) {
		return nil, nil
	}
	value.Instances = slices.Clone(value.Instances)
	rollout.deployment = value
	if value.Complete {
		rollout.lastCompleteAt = value.ObservedAt
	}
	return rollout.reconcile(now), nil
}

func (rollout *Rollout) validateDeployment(value Deployment, now time.Time) error {
	if !validBoundObservation(value.Observation, rollout.target.Scope, rollout.target.DeploymentReaderID, now) || value.WorkloadID != rollout.target.WorkloadID ||
		value.DeploymentUID != rollout.target.DeploymentUID || value.ServiceUID != rollout.target.ServiceUID || value.ContainerName != rollout.target.ContainerName ||
		value.ExpectedReplicas < 0 || value.ExpectedReplicas > 10_000 || len(value.Instances) > 10_000 {
		return ErrEvidence
	}
	seen := make(map[string]struct{}, len(value.Instances))
	for _, instance := range value.Instances {
		if !componentVersionPattern.MatchString(instance.UID) || (instance.Digest != "" && !digestPattern.MatchString(instance.Digest)) ||
			instance.ImageRepository != "" && (instance.Digest == "" || !imageRepositoryPattern.MatchString(instance.ImageRepository)) {
			return ErrEvidence
		}
		if _, exists := seen[instance.UID]; exists {
			return ErrEvidence
		}
		seen[instance.UID] = struct{}{}
	}
	return nil
}

func (rollout *Rollout) RecordAssessment(value Assessment, now time.Time) (*Receipt, error) {
	if err := rollout.validateAssessment(value, now); err != nil {
		return nil, err
	}
	if !newObservation(value.Observation, rollout.assessment.Observation) {
		return nil, nil
	}
	value.Versions = slices.Clone(value.Versions)
	if value.AssessedAt != nil {
		assessedAt := *value.AssessedAt
		value.AssessedAt = &assessedAt
	}
	rollout.assessment = value
	return rollout.reconcile(now), nil
}

func (rollout *Rollout) validateAssessment(value Assessment, now time.Time) error {
	if !validBoundObservation(value.Observation, rollout.target.Scope, rollout.target.AssessmentReaderID, now) ||
		value.Digest != rollout.target.ReplacementDigest || value.Ecosystem != rollout.target.Ecosystem ||
		value.Package != rollout.target.Package || value.Advisory != rollout.target.Advisory || len(value.Versions) > 1000 ||
		(value.AssessedAt != nil && (value.AssessedAt.IsZero() || value.AssessedAt.After(value.ObservedAt))) {
		return ErrEvidence
	}
	if value.ReportReceipt != "" && !digestPattern.MatchString(value.ReportReceipt) ||
		value.AdvisorySnapshot != "" && !componentVersionPattern.MatchString(value.AdvisorySnapshot) {
		return ErrEvidence
	}
	for _, version := range value.Versions {
		if !componentVersionPattern.MatchString(version) {
			return ErrEvidence
		}
	}
	return nil
}

func (rollout *Rollout) Status(now time.Time) Status {
	status := Status{ChangeProgress: rollout.change, Disposition: rollout.disposition, Coverage: CoverageUnknown, AdvisoryImpact: ImpactUnknown}
	if rollout.lastVerification != nil {
		receipt := *rollout.lastVerification
		status.LastVerification = &receipt
	}
	if !rollout.lastCompleteAt.IsZero() {
		observed := rollout.lastCompleteAt
		status.LastCompleteAt = &observed
	}
	if rollout.deployment.EvidenceID.IsZero() {
		status.CoverageReason = "deployment_evidence_missing"
		return status
	}
	if !rollout.fresh(rollout.deployment.Observation, now) {
		status.CoverageReason = "deployment_evidence_stale"
		return status
	}
	if !rollout.deployment.Complete {
		status.CoverageReason = "deployment_read_incomplete"
		return status
	}
	observed := rollout.deployment.ObservedAt
	status.ObservedAt = &observed
	known := 0
	for _, instance := range rollout.deployment.Instances {
		if !instance.Eligible {
			continue
		}
		status.Eligible++
		if instance.Digest != "" {
			known++
		}
		if instance.Digest == rollout.target.ReplacementDigest {
			status.OnReplacement++
		}
		if instance.Digest == rollout.target.AffectedDigest {
			status.OnAffected++
		}
	}
	if rollout.deployment.ExpectedReplicas == 0 || status.Eligible == 0 {
		status.CoverageReason = "no_eligible_replicas"
		status.OnAffected = 0
		return status
	}
	if status.Eligible != known {
		status.CoverageReason = "running_digest_unknown"
		status.OnAffected = 0
		return status
	}
	if status.OnAffected > 0 || status.OnReplacement > 0 && rollout.replacementAffected(now) {
		status.AdvisoryImpact = ImpactAffected
	} else if status.Eligible >= rollout.deployment.ExpectedReplicas && status.OnReplacement == status.Eligible && rollout.assessmentCurrent(now) {
		status.AdvisoryImpact = ImpactNoMatch
	}
	if status.Eligible < rollout.deployment.ExpectedReplicas || status.OnReplacement < status.Eligible {
		status.Coverage = CoveragePartial
		status.CoverageReason = "rollout_incomplete"
		return status
	}
	status.CoverageReason = rollout.assessmentCoverageReason(now)
	if status.CoverageReason == "" {
		status.Coverage = CoverageCurrent
		status.CurrentlyVerified = rollout.disposition == DispositionVerified
	}
	return status
}

func (rollout *Rollout) assessmentCoverageReason(now time.Time) string {
	value := rollout.assessment
	switch {
	case value.EvidenceID.IsZero():
		return "assessment_evidence_missing"
	case !rollout.fresh(value.Observation, now) || !now.Before(value.freshUntil(rollout.target.Freshness)):
		return "assessment_evidence_stale"
	case !value.Complete:
		return "assessment_incomplete"
	case value.Affected || !slices.Contains(value.Versions, rollout.target.ReplacementVersion) || slices.Contains(value.Versions, rollout.target.AffectedVersion):
		return "replacement_version_unconfirmed"
	default:
		return ""
	}
}

func (rollout *Rollout) assessmentCurrent(now time.Time) bool {
	value := rollout.assessment
	return value.Complete && rollout.fresh(value.Observation, now) && now.Before(value.freshUntil(rollout.target.Freshness))
}

func (rollout *Rollout) replacementAffected(now time.Time) bool {
	return rollout.assessmentCurrent(now) && (rollout.assessment.Affected || slices.Contains(rollout.assessment.Versions, rollout.target.AffectedVersion))
}

func (value Assessment) freshUntil(window time.Duration) time.Time {
	if value.AssessedAt != nil {
		return value.AssessedAt.Add(window)
	}
	return value.ObservedAt.Add(window)
}

func (rollout *Rollout) reconcile(now time.Time) *Receipt {
	status := rollout.Status(now)
	if rollout.disposition != DispositionVerified && status.Coverage == CoverageCurrent {
		rollout.disposition = DispositionVerified
		receipt := rollout.receipt(DispositionVerified, rollout.target.ReplacementDigest, rollout.assessment.EvidenceID, now)
		recorded := receipt
		rollout.lastVerification = &recorded
		return &receipt
	}
	if rollout.disposition == DispositionVerified && rollout.deployment.Complete && rollout.fresh(rollout.deployment.Observation, now) {
		replacementEligible := false
		for _, instance := range rollout.deployment.Instances {
			if !instance.Eligible {
				continue
			}
			if instance.Digest == rollout.target.AffectedDigest {
				rollout.disposition = DispositionReopened
				receipt := rollout.receipt(DispositionReopened, rollout.target.AffectedDigest, domain.ProductID{}, now)
				return &receipt
			}
			replacementEligible = replacementEligible || instance.Digest == rollout.target.ReplacementDigest
		}
		if replacementEligible && rollout.replacementAffected(now) {
			rollout.disposition = DispositionReopened
			receipt := rollout.receipt(DispositionReopened, rollout.target.ReplacementDigest, rollout.assessment.EvidenceID, now)
			if rollout.assessment.ObservedAt.After(receipt.ObservedAt) {
				receipt.ObservedAt = rollout.assessment.ObservedAt
			}
			return &receipt
		}
	}
	return nil
}

func (rollout *Rollout) receipt(disposition Disposition, digest string, assessment domain.ProductID, now time.Time) Receipt {
	target, deployment := rollout.target, rollout.deployment
	key := fmt.Sprintf("deployment-verification-v1\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%s\n%d", target.Scope.OrganizationID(), target.Scope.WorkspaceID(),
		target.Scope.EnvironmentID(), target.FindingID, target.OccurrenceID, target.WorkloadID, target.DeploymentUID, target.ServiceUID, target.ContainerName, disposition, deployment.EvidenceID, assessment, deployment.Cursor)
	return Receipt{ID: fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(key))), DeploymentEvidenceID: deployment.EvidenceID,
		AssessmentEvidenceID: assessment, Disposition: disposition, Digest: digest, ObservedAt: deployment.ObservedAt, RecordedAt: now}
}

func validBoundObservation(value Observation, scope domain.Scope, source domain.ProductID, now time.Time) bool {
	return value.Scope == scope && value.ReaderID == source && !value.EvidenceID.IsZero() && value.Cursor > 0 &&
		!value.ObservedAt.IsZero() && !value.IngestedAt.Before(value.ObservedAt) && !value.IngestedAt.After(now)
}

func (rollout *Rollout) fresh(value Observation, now time.Time) bool {
	return !value.ObservedAt.After(now) && now.Before(value.ObservedAt.Add(rollout.target.Freshness))
}

func newObservation(value, previous Observation) bool {
	return value.Cursor > previous.Cursor && value.EvidenceID != previous.EvidenceID && !value.ObservedAt.Before(previous.ObservedAt)
}
