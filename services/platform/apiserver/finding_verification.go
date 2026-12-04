package apiserver

import (
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
)

type findingVerification struct {
	OccurrenceID          string                           `json:"occurrence_id"`
	Status                deploymentverification.Status    `json:"status"`
	History               []deploymentverification.Receipt `json:"history"`
	RepositoryAssociation *findingRepositoryAssociation    `json:"repository_association,omitempty"`
}

type findingRepositoryAssociation struct {
	RepositoryID string `json:"repository_id"`
	Kind         string `json:"kind"`
}

func validFindingVerification(occurrences []findingOccurrence, values []findingVerification) bool {
	if len(values) == 0 {
		return true
	}
	visible := make(map[string]bool, len(occurrences))
	for _, occurrence := range occurrences {
		visible[occurrence.ID] = occurrence.Surface == "runtime"
	}
	for _, value := range values {
		status := value.Status
		if !visible[value.OccurrenceID] || !validProductID(value.OccurrenceID) || value.History == nil || len(value.History) > 50 ||
			!stringIn(string(status.ChangeProgress), "open", "pr_linked", "merged", "ticket_closed", "plan_approved") ||
			!stringIn(string(status.Coverage), "unknown", "partial", "current") || !stringIn(string(status.Disposition), "open", "verified", "reopened") ||
			!stringIn(string(status.AdvisoryImpact), "", "affected", "assessed_without_match", "unknown") ||
			!stringIn(status.CoverageReason, "", "deployment_evidence_missing", "deployment_evidence_stale", "deployment_read_incomplete", "no_eligible_replicas", "running_digest_unknown", "rollout_incomplete", "assessment_evidence_missing", "assessment_evidence_stale", "assessment_incomplete", "replacement_version_unconfirmed") ||
			(status.Coverage == deploymentverification.CoverageCurrent) != (status.CoverageReason == "") ||
			status.Eligible < 0 || status.Eligible > 10_000 || status.OnReplacement < 0 || status.OnReplacement > status.Eligible ||
			status.OnAffected < 0 || status.OnAffected > status.Eligible-status.OnReplacement ||
			status.CurrentlyVerified != (status.Disposition == deploymentverification.DispositionVerified && status.Coverage == deploymentverification.CoverageCurrent) ||
			status.CurrentlyVerified && (status.Eligible == 0 || status.OnReplacement != status.Eligible || status.ObservedAt == nil) ||
			(status.LastVerification == nil) != (status.Disposition == deploymentverification.DispositionOpen) {
			return false
		}
		delete(visible, value.OccurrenceID)
		if associated := value.RepositoryAssociation; associated != nil && (associated.Kind != "finding_group_anchor" || !validProductID(associated.RepositoryID)) {
			return false
		}
		if receipt := status.LastVerification; receipt != nil && (receipt.Disposition != deploymentverification.DispositionVerified || !receipt.Valid(receipt.RecordedAt)) {
			return false
		}
		for index, receipt := range value.History {
			if !receipt.Valid(receipt.RecordedAt) || index > 0 && receipt.RecordedAt.After(value.History[index-1].RecordedAt) {
				return false
			}
		}
	}
	return true
}

func scopedFindingVerification(occurrences []findingOccurrence, values []findingVerification) []findingVerification {
	if len(values) == 0 {
		return nil
	}
	visible := make(map[string]struct{}, len(occurrences))
	for _, occurrence := range occurrences {
		visible[occurrence.ID] = struct{}{}
	}
	result := make([]findingVerification, 0, len(values))
	for _, value := range values {
		if _, allowed := visible[value.OccurrenceID]; allowed {
			result = append(result, value)
		}
	}
	return result
}

func applyFindingVerification(finding *RiskFinding, now time.Time) {
	if len(finding.ProductionVerification) == 0 {
		return
	}
	statusByOccurrence := make(map[string]deploymentverification.Status, len(finding.ProductionVerification))
	for _, value := range finding.ProductionVerification {
		statusByOccurrence[value.OccurrenceID] = value.Status
	}
	for index := range finding.Occurrences {
		occurrence := &finding.Occurrences[index]
		status, registered := statusByOccurrence[occurrence.ID]
		if !registered || occurrenceSuppressed(*occurrence) {
			continue
		}
		if receipt := status.LastVerification; status.CurrentlyVerified && receipt != nil && !receipt.RecordedAt.After(now) {
			at := receipt.RecordedAt
			occurrence.Disposition, occurrence.VerifiedAt = "verified", &at
			occurrence.ExpiresAt = nil
		} else if occurrence.Disposition == "verified" {
			occurrence.Disposition, occurrence.VerifiedAt = "active", nil
		}
	}
}
