package deploymentverification

import (
	"slices"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/graphstore"
)

type PermissionSubject struct {
	Scope                            domain.Scope
	AgentID, PrincipalID, ResourceID domain.ProductID
	Operation                        string
}

type AgentPermissionFact struct {
	Subject    PermissionSubject
	EvidenceID domain.ProductID
}

type GatewayPermissionFact struct {
	Subject  PermissionSubject
	Evidence graphstore.ActionEvidence
}

type AgentPermissionEvidence struct {
	Binding, ConfiguredGrant, DestinationOperation *AgentPermissionFact
	Gateway                                        *GatewayPermissionFact
}

// AgentPermission describes only the facts attached to the exact binding.
// A gateway decision and a destination record have independent evidence IDs.
type AgentPermission struct {
	BindingEvidenceID              domain.ProductID `json:"binding_evidence_id"`
	ConfiguredGrantEvidenceID      domain.ProductID `json:"configured_grant_evidence_id,omitzero"`
	GatewayEvidenceID              domain.ProductID `json:"gateway_evidence_id,omitzero"`
	GatewayDecision                string           `json:"gateway_decision,omitempty"`
	DestinationOperationEvidenceID domain.ProductID `json:"destination_operation_evidence_id,omitzero"`
}

func DescribeAgentPermission(subject PermissionSubject, evidence AgentPermissionEvidence) (AgentPermission, error) {
	if !subject.valid() || subject.AgentID.IsZero() || !matchesPermissionFact(subject, evidence.Binding) {
		return AgentPermission{}, ErrEvidence
	}
	result := AgentPermission{BindingEvidenceID: evidence.Binding.EvidenceID}
	if matchesPermissionFact(subject, evidence.ConfiguredGrant) {
		result.ConfiguredGrantEvidenceID = evidence.ConfiguredGrant.EvidenceID
	}
	if gateway := evidence.Gateway; gateway != nil && gateway.Subject == subject && gateway.Evidence.Valid() &&
		(gateway.Evidence.EventType == "action_decision" || gateway.Evidence.EventType == "hook_decision") {
		result.GatewayEvidenceID, result.GatewayDecision = gateway.Evidence.EvidenceID, gateway.Evidence.Verdict
	}
	if matchesPermissionFact(subject, evidence.DestinationOperation) {
		result.DestinationOperationEvidenceID = evidence.DestinationOperation.EvidenceID
	}
	return result, nil
}

type PermissionPresence string

const (
	PermissionUnknown PermissionPresence = "unknown"
	PermissionPresent PermissionPresence = "present"
	PermissionAbsent  PermissionPresence = "absent"
)

type PermissionTarget struct {
	Subject                             PermissionSubject
	IndependentReaderID, ChangeWriterID domain.ProductID
	// Attachment is optional. Attachment verification requires its own full
	// list. Effective grants may include inherited or parallel grants.
	Attachment        domain.ProductID
	PreserveOperation string
	ChangedAt         time.Time
	Freshness         time.Duration
}

type EffectiveGrant struct {
	ID        domain.ProductID
	Operation string
}

type PermissionReadback struct {
	Subject PermissionSubject
	Observation
	CompleteAttachments     bool
	Attachments             []domain.ProductID
	CompleteEffectiveGrants bool
	// The provider read must resolve effective allows, including inherited
	// permissions and applicable denies, before asserting complete coverage.
	EffectiveGrants []EffectiveGrant
}

type PermissionVerification struct {
	EvidenceID              domain.ProductID   `json:"evidence_id,omitzero"`
	Attachment              PermissionPresence `json:"attachment"`
	EffectiveGrant          PermissionPresence `json:"effective_grant"`
	PreservedGrant          PermissionPresence `json:"preserved_grant"`
	AttachmentVerified      bool               `json:"attachment_verified"`
	EffectiveChangeVerified bool               `json:"effective_change_verified"`
}

// VerifyPermissions treats an approved or completed change as a freshness
// boundary. Only complete subsequent reads can satisfy either claim.
func VerifyPermissions(target PermissionTarget, value PermissionReadback, now time.Time) (PermissionVerification, error) {
	result := PermissionVerification{Attachment: PermissionUnknown, EffectiveGrant: PermissionUnknown, PreservedGrant: PermissionUnknown}
	if !target.Subject.valid() || target.IndependentReaderID.IsZero() || target.ChangeWriterID.IsZero() ||
		target.IndependentReaderID == target.ChangeWriterID || target.ChangedAt.IsZero() || target.ChangedAt.After(now) || target.Freshness <= 0 ||
		(target.PreserveOperation != "" && (!componentNamePattern.MatchString(target.PreserveOperation) || target.PreserveOperation == target.Subject.Operation)) {
		return result, ErrEvidence
	}
	if value.EvidenceID.IsZero() {
		return result, nil
	}
	if value.Subject != target.Subject || !validBoundObservation(value.Observation, target.Subject.Scope, target.IndependentReaderID, now) ||
		len(value.Attachments) > 10_000 || len(value.EffectiveGrants) > 10_000 {
		return result, ErrEvidence
	}
	if !value.ObservedAt.After(target.ChangedAt) || !now.Before(value.ObservedAt.Add(target.Freshness)) {
		return result, nil
	}
	for _, attachment := range value.Attachments {
		if attachment.IsZero() {
			return result, ErrEvidence
		}
	}
	for _, grant := range value.EffectiveGrants {
		if grant.ID.IsZero() || !componentNamePattern.MatchString(grant.Operation) {
			return result, ErrEvidence
		}
	}
	result.EvidenceID = value.EvidenceID
	if !target.Attachment.IsZero() && value.CompleteAttachments {
		result.Attachment = permissionPresence(slices.Contains(value.Attachments, target.Attachment))
		result.AttachmentVerified = result.Attachment == PermissionAbsent
	}
	if value.CompleteEffectiveGrants {
		result.EffectiveGrant = permissionPresence(grantsOperation(value.EffectiveGrants, target.Subject.Operation))
		preserved := target.PreserveOperation == ""
		if target.PreserveOperation != "" {
			preserved = grantsOperation(value.EffectiveGrants, target.PreserveOperation)
			result.PreservedGrant = permissionPresence(preserved)
		}
		result.EffectiveChangeVerified = result.EffectiveGrant == PermissionAbsent && preserved
	}
	return result, nil
}

func (subject PermissionSubject) valid() bool {
	return subject.Scope.Validate() == nil && !subject.PrincipalID.IsZero() && !subject.ResourceID.IsZero() && componentNamePattern.MatchString(subject.Operation)
}

func matchesPermissionFact(subject PermissionSubject, fact *AgentPermissionFact) bool {
	return fact != nil && fact.Subject == subject && !fact.EvidenceID.IsZero()
}

func grantsOperation(grants []EffectiveGrant, operation string) bool {
	return slices.ContainsFunc(grants, func(grant EffectiveGrant) bool { return grant.Operation == operation })
}

func permissionPresence(allowed bool) PermissionPresence {
	if allowed {
		return PermissionPresent
	}
	return PermissionAbsent
}
