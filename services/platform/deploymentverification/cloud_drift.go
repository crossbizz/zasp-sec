package deploymentverification

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

var (
	iamRoleARN   = regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn):iam::([0-9]{12}):role/([A-Za-z0-9_+=,.@/-]{1,512})$`)
	iamRoleID    = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	iamPolicyARN = regexp.MustCompile(`^arn:(aws|aws-us-gov|aws-cn):iam::(aws|[0-9]{12}):policy/[A-Za-z0-9_+=,.@/-]{1,512}$`)
	iacAddress   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,255}$`)
	iacRevision  = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

type CloudIAMRole struct {
	Scope                  domain.Scope
	AccountID, ARN, RoleID string
}

func (role CloudIAMRole) Valid() bool {
	parts := iamRoleARN.FindStringSubmatch(role.ARN)
	return role.Scope.Validate() == nil && len(parts) == 4 && parts[2] == role.AccountID && iamRoleID.MatchString(role.RoleID) &&
		!strings.HasPrefix(parts[3], "/") && !strings.HasSuffix(parts[3], "/") && !strings.Contains(parts[3], "//")
}

func (role CloudIAMRole) AcceptsPolicy(policy string) bool {
	parts := iamPolicyARN.FindStringSubmatch(policy)
	return role.Valid() && len(parts) == 3 && strings.HasPrefix(role.ARN, "arn:"+parts[1]+":") &&
		(parts[2] == "aws" || parts[2] == role.AccountID)
}

type IaCStateBinding struct {
	Role                                      CloudIAMRole
	RepositoryID                              domain.ProductID
	Address, StateVersion, RepositoryRevision string
}

func (binding IaCStateBinding) valid() bool {
	return binding.Role.Valid() && !binding.RepositoryID.IsZero() && iacAddress.MatchString(binding.Address) &&
		digestPattern.MatchString(binding.StateVersion) && iacRevision.MatchString(binding.RepositoryRevision)
}

type DeclaredIAMAttachment struct {
	Binding   IaCStateBinding
	PolicyARN string
	Attached  bool
}

type CloudAttachmentTarget struct {
	Binding                     IaCStateBinding
	FindingID, OccurrenceID     domain.ProductID
	OwnerID, ReaderID, WriterID domain.ProductID
	BoundAt                     time.Time
	Freshness                   time.Duration
}

type IAMAttachmentSnapshot struct {
	Observation
	Role        CloudIAMRole
	Complete    bool
	Attachments []string
}

type CloudAttachmentStatus struct {
	Change                 ChangeProgress
	Coverage               Coverage
	Disposition            Disposition
	Drift                  string
	Reason                 string
	OwnerID, EvidenceID    domain.ProductID
	Attachment             PermissionPresence
	EffectiveAdministrator PermissionPresence
	SourceProposalEligible bool
	CurrentlyVerified      bool
}

type CloudDriftTransition struct {
	EvidenceID  domain.ProductID
	Drift       string
	Disposition Disposition
	ObservedAt  time.Time
}

type CloudAttachmentMonitor struct {
	target           CloudAttachmentTarget
	declared         DeclaredIAMAttachment
	latest           IAMAttachmentSnapshot
	change           ChangeProgress
	changedAt        time.Time
	changeReadCursor uint64
	disposition      Disposition
}

func NewCloudAttachmentMonitor(target CloudAttachmentTarget, declared DeclaredIAMAttachment, now time.Time) (*CloudAttachmentMonitor, error) {
	if !target.Binding.valid() || !declared.Binding.valid() || !declared.Binding.Role.AcceptsPolicy(declared.PolicyARN) ||
		target.FindingID.IsZero() || target.OccurrenceID.IsZero() || target.OwnerID.IsZero() || target.ReaderID.IsZero() || target.WriterID.IsZero() ||
		target.ReaderID == target.WriterID || target.Freshness <= 0 || target.BoundAt.IsZero() || target.BoundAt.After(now) {
		return nil, ErrEvidence
	}
	return &CloudAttachmentMonitor{target: target, declared: declared, change: ChangeOpen, disposition: DispositionOpen}, nil
}

func (monitor *CloudAttachmentMonitor) RecordChange(binding IaCStateBinding, progress ChangeProgress, recordedAt, now time.Time) error {
	if binding != monitor.target.Binding || (progress != ChangePRLinked && progress != ChangeMerged && progress != ChangePlanApproved) ||
		recordedAt.IsZero() || recordedAt.After(now) || !recordedAt.After(monitor.target.BoundAt) || recordedAt.Before(monitor.changedAt) ||
		recordedAt.Equal(monitor.changedAt) && progress != monitor.change || monitor.change == ChangeMerged && progress != ChangeMerged {
		return ErrEvidence
	}
	if recordedAt.Equal(monitor.changedAt) {
		return nil
	}
	monitor.change, monitor.changedAt = progress, recordedAt
	monitor.changeReadCursor = monitor.latest.Cursor
	return nil
}

// Observe advances only an exact authorized reader's evidence. Changes in one
// named attachment are distinct from claims about effective administrator access.
func (monitor *CloudAttachmentMonitor) Observe(value IAMAttachmentSnapshot, now time.Time) (*CloudDriftTransition, error) {
	if value.Role != monitor.target.Binding.Role || !validBoundObservation(value.Observation, value.Role.Scope, monitor.target.ReaderID, now) || len(value.Attachments) > 2000 {
		return nil, ErrEvidence
	}
	seen := make(map[string]struct{}, len(value.Attachments))
	for _, attachment := range value.Attachments {
		if _, duplicate := seen[attachment]; duplicate || !value.Role.AcceptsPolicy(attachment) {
			return nil, ErrEvidence
		}
		seen[attachment] = struct{}{}
	}
	if !newObservation(value.Observation, monitor.latest.Observation) {
		return nil, nil
	}
	previous := monitor.Status(now)
	value.Attachments = slices.Clone(value.Attachments)
	monitor.latest = value
	current := monitor.Status(now)
	if current.CurrentlyVerified {
		monitor.disposition = DispositionVerified
	} else if monitor.disposition == DispositionVerified && current.Drift == "drifted" {
		monitor.disposition = DispositionReopened
	}
	if current.Drift != "unknown" && (current.Drift != previous.Drift || monitor.disposition != previous.Disposition) {
		return &CloudDriftTransition{EvidenceID: value.EvidenceID, Drift: current.Drift, Disposition: monitor.disposition, ObservedAt: value.ObservedAt}, nil
	}
	return nil, nil
}

func (monitor *CloudAttachmentMonitor) Status(now time.Time) CloudAttachmentStatus {
	result := CloudAttachmentStatus{Change: monitor.change, Coverage: CoverageUnknown, Disposition: monitor.disposition, Drift: "unknown", OwnerID: monitor.target.OwnerID,
		Attachment: PermissionUnknown, EffectiveAdministrator: PermissionUnknown}
	if monitor.target.Binding != monitor.declared.Binding {
		result.Reason = "iac_mapping_unconfirmed"
		return result
	}
	if !currentCloudEvidence(monitor.target.BoundAt, now, monitor.target.Freshness) {
		result.Reason = "iac_mapping_stale"
		return result
	}
	if !currentCloudEvidence(monitor.latest.ObservedAt, now, monitor.target.Freshness) || monitor.latest.ObservedAt.Before(monitor.target.BoundAt) {
		result.Reason = "iam_read_stale_or_missing"
		return result
	}
	if !monitor.latest.Complete {
		result.Reason = "iam_read_incomplete"
		return result
	}
	result.Coverage, result.EvidenceID = CoverageCurrent, monitor.latest.EvidenceID
	attached := slices.Contains(monitor.latest.Attachments, monitor.declared.PolicyARN)
	result.Attachment = permissionPresence(attached)
	if attached != monitor.declared.Attached {
		result.Drift = "drifted"
		result.SourceProposalEligible = monitor.change == ChangeOpen || monitor.change == ChangePRLinked
		return result
	}
	result.Drift = "in_sync"
	result.CurrentlyVerified = (monitor.change == ChangeMerged || monitor.change == ChangePlanApproved) &&
		monitor.latest.Cursor > monitor.changeReadCursor && monitor.latest.ObservedAt.After(monitor.changedAt)
	return result
}

// SourceFix checks the existing typed proposal against the exact live binding
// immediately before rendering the reviewed source edit.
func (monitor *CloudAttachmentMonitor) SourceFix(proposal fixplan.Proposal, now time.Time) (fixplan.Preview, error) {
	target := monitor.target
	if !monitor.Status(now).SourceProposalEligible || proposal.Category != fixplan.Cloud || proposal.FindingID != target.FindingID.String() ||
		proposal.Cloud == nil || proposal.Source == nil || proposal.Cloud.OccurrenceID != target.OccurrenceID.String() ||
		proposal.Cloud.AccountID != target.Binding.Role.AccountID || proposal.Cloud.ResourceID != target.Binding.Role.ARN ||
		proposal.Cloud.Revision != target.Binding.StateVersion || proposal.Source.Source.RepositoryID != target.Binding.RepositoryID.String() ||
		proposal.Source.Source.Revision != target.Binding.RepositoryRevision || len(proposal.Source.Targets) != 1 {
		return fixplan.Preview{}, fixplan.ErrStale
	}
	id := target.OccurrenceID.String()
	return fixplan.Select(proposal, fixplan.Selection{OccurrenceIDs: []string{id}}, map[string]bool{id: true})
}

func currentCloudEvidence(value, now time.Time, freshness time.Duration) bool {
	return !value.IsZero() && !value.After(now) && now.Before(value.Add(freshness))
}
