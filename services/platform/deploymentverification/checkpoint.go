package deploymentverification

import (
	"slices"
	"time"
)

// Checkpoint stores the last observations and disposition for one immutable
// target. Scope is supplied by the primary key when loading an observation.
// Receipt history is stored separately and appended in the same transaction.
type Checkpoint struct {
	Change           ChangeProgress `json:"change"`
	Disposition      Disposition    `json:"disposition"`
	Deployment       *Deployment    `json:"deployment,omitempty"`
	Assessment       *Assessment    `json:"assessment,omitempty"`
	LastCompleteAt   *time.Time     `json:"last_complete_at,omitempty"`
	LastVerification *Receipt       `json:"last_verification,omitempty"`
}

func RestoreRollout(target Target, state *Checkpoint, now time.Time) (*Rollout, error) {
	rollout, err := NewRollout(target)
	if err != nil || state == nil {
		return rollout, err
	}
	if err := rollout.RecordChange(state.Change); err != nil {
		return nil, err
	}
	if state.Deployment != nil {
		deployment := *state.Deployment
		if !deployment.Scope.IsZero() && deployment.Scope != target.Scope {
			return nil, ErrEvidence
		}
		deployment.Scope = target.Scope
		if err := rollout.validateDeployment(deployment, now); err != nil {
			return nil, err
		}
		deployment.Instances = slices.Clone(deployment.Instances)
		rollout.deployment = deployment
	}
	if state.Assessment != nil {
		assessment := *state.Assessment
		if !assessment.Scope.IsZero() && assessment.Scope != target.Scope {
			return nil, ErrEvidence
		}
		assessment.Scope = target.Scope
		if err := rollout.validateAssessment(assessment, now); err != nil {
			return nil, err
		}
		assessment.Versions = slices.Clone(assessment.Versions)
		if assessment.AssessedAt != nil {
			assessedAt := *assessment.AssessedAt
			assessment.AssessedAt = &assessedAt
		}
		rollout.assessment = assessment
	}
	if state.LastCompleteAt != nil {
		if state.LastCompleteAt.IsZero() || rollout.deployment.EvidenceID.IsZero() || state.LastCompleteAt.After(rollout.deployment.ObservedAt) ||
			rollout.deployment.Complete && !state.LastCompleteAt.Equal(rollout.deployment.ObservedAt) {
			return nil, ErrEvidence
		}
		rollout.lastCompleteAt = *state.LastCompleteAt
	} else if rollout.deployment.Complete {
		return nil, ErrEvidence
	}
	switch state.Disposition {
	case DispositionOpen:
		if state.LastVerification != nil {
			return nil, ErrEvidence
		}
	case DispositionVerified, DispositionReopened:
		last := state.LastVerification
		if last == nil || last.Disposition != DispositionVerified || last.Digest != target.ReplacementDigest || !last.Valid(now) ||
			last.ObservedAt.After(rollout.lastCompleteAt) || rollout.assessment.EvidenceID.IsZero() {
			return nil, ErrEvidence
		}
		receipt := *last
		rollout.lastVerification = &receipt
	default:
		return nil, ErrEvidence
	}
	rollout.disposition = state.Disposition
	return rollout, nil
}

func (rollout *Rollout) checkpoint() Checkpoint {
	state := Checkpoint{Change: rollout.change, Disposition: rollout.disposition}
	if !rollout.deployment.EvidenceID.IsZero() {
		deployment := rollout.deployment
		deployment.Instances = slices.Clone(deployment.Instances)
		state.Deployment = &deployment
	}
	if !rollout.assessment.EvidenceID.IsZero() {
		assessment := rollout.assessment
		assessment.Versions = slices.Clone(assessment.Versions)
		if assessment.AssessedAt != nil {
			assessedAt := *assessment.AssessedAt
			assessment.AssessedAt = &assessedAt
		}
		state.Assessment = &assessment
	}
	if !rollout.lastCompleteAt.IsZero() {
		last := rollout.lastCompleteAt
		state.LastCompleteAt = &last
	}
	if rollout.lastVerification != nil {
		receipt := *rollout.lastVerification
		state.LastVerification = &receipt
	}
	return state
}

func (receipt Receipt) Valid(now time.Time) bool {
	return digestPattern.MatchString(receipt.ID) && digestPattern.MatchString(receipt.Digest) && !receipt.DeploymentEvidenceID.IsZero() &&
		((receipt.Disposition == DispositionVerified && !receipt.AssessmentEvidenceID.IsZero()) || receipt.Disposition == DispositionReopened) &&
		!receipt.ObservedAt.IsZero() && !receipt.RecordedAt.Before(receipt.ObservedAt) && !receipt.RecordedAt.After(now)
}
