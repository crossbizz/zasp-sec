package deploymentverification

import (
	"context"
	"slices"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// Keep this read behind the same operator-only rollout loader used by the
// writer. The report must match both the bound digest and the active producer.
const advisoryReportSelectionSQL = `WITH bound AS MATERIALIZED (
 SELECT zasp_code_cloud.load_rollout($1,$2,$3,$4,$5)->'target' AS target
), report AS MATERIALIZED (
 SELECT r.normalized,r.receipt
 FROM bound JOIN zasp_code_cloud.assessment_reports r
   ON (r.organization_id,r.workspace_id,r.environment_id,r.producer_id)=($1,$2,$3,bound.target->>'assessment_reader_id')
 JOIN zasp_code_cloud.assessment_producers p
   ON (p.organization_id,p.workspace_id,p.environment_id,p.producer_id,p.version)=($1,$2,$3,r.producer_id,r.producer_version)
 WHERE p.revoked_at IS NULL AND p.expires_at>transaction_timestamp()
   AND r.normalized#>>'{claim,application_id}'=p.application_id
   AND r.normalized#>>'{claim,format}'='cyclonedx'
   AND r.normalized#>>'{claim,subject,image_digest}'=bound.target->>'replacement_digest'
   AND (r.normalized#>'{claim,subject}') @> p.subject
 ORDER BY (r.normalized#>>'{claim,observed_at}')::timestamptz DESC,r.recorded_at DESC,r.replay_key
 LIMIT 1 FOR SHARE OF p
)
`

const loadAdvisoryReportSQL = advisoryReportSelectionSQL + `SELECT coalesce((SELECT normalized FROM report),'null'::jsonb)`

const commitAdvisoryRefreshSQL = advisoryReportSelectionSQL + `SELECT CASE WHEN coalesce((SELECT receipt FROM report),'')=$12
 THEN to_jsonb(zasp_code_cloud.commit_rollout($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9,$10,$11::jsonb))
 ELSE 'false'::jsonb END`

type advisoryCommitGuard struct{ reportReceipt string }

type AdvisoryRefresh struct {
	EffectID                   string
	PreviousSnapshot, Snapshot string
	ReaderID, EvidenceID       domain.ProductID
	Cursor                     uint64
	Evaluate                   func(context.Context, Target, []assessmentreport.Package) (versions []string, affected bool, err error)
}

type AdvisoryRefreshResult struct {
	Status        Status
	Snapshot      string
	RefreshReason string
	Updated       bool
}

// ReplayNPMAdvisory re-evaluates one enrolled runtime occurrence. The caller
// supplies the next position from the same authoritative assessment reader.
// Refreshing the feed never advances the age of signed package evidence.
func (store *Store) ReplayNPMAdvisory(ctx context.Context, key Key, refresh AdvisoryRefresh, now time.Time) (AdvisoryRefreshResult, error) {
	if !digestPattern.MatchString(refresh.Snapshot) || (refresh.PreviousSnapshot != "" && !digestPattern.MatchString(refresh.PreviousSnapshot)) ||
		refresh.ReaderID.IsZero() || refresh.EvidenceID.IsZero() || refresh.Cursor == 0 || refresh.Evaluate == nil {
		return AdvisoryRefreshResult{}, ErrEvidence
	}
	if err := collection.RequireScopedProductEffect(ctx, refresh.EffectID, key.Scope); err != nil {
		return AdvisoryRefreshResult{}, err
	}
	result := AdvisoryRefreshResult{Snapshot: refresh.Snapshot}
	guard := &advisoryCommitGuard{}
	status, err := store.update(ctx, key, now, guard, func(rollout *Rollout) (*Receipt, bool, error) {
		result.Updated, result.RefreshReason = false, ""
		target, previous := rollout.target, rollout.assessment
		if target.Ecosystem != "npm" || target.AssessmentReaderID != refresh.ReaderID {
			return nil, false, ErrEvidence
		}
		if previous.AdvisorySnapshot != refresh.PreviousSnapshot && previous.AdvisorySnapshot != refresh.Snapshot {
			return nil, false, ErrConcurrentUpdate
		}
		current := rollout.Status(now)
		if !rollout.deployment.Complete || !rollout.fresh(rollout.deployment.Observation, now) || rollout.deployment.ExpectedReplicas == 0 || current.OnReplacement == 0 {
			result.RefreshReason = "running_digest_unconfirmed"
			return nil, false, nil
		}
		if err := collection.CheckEffectBoundary(ctx); err != nil {
			return nil, false, err
		}
		report, err := store.advisoryReport(ctx, key, target, now)
		if err != nil {
			return nil, false, err
		}
		value := Assessment{Digest: target.ReplacementDigest, Ecosystem: target.Ecosystem, Package: target.Package, Advisory: target.Advisory, AdvisorySnapshot: refresh.Snapshot}
		switch {
		case report == nil:
			result.RefreshReason = "assessment_evidence_missing"
		case !now.Before(report.Claim.ObservedAt.Add(target.Freshness)):
			result.RefreshReason = "assessment_evidence_stale"
		case report.Coverage != "complete":
			result.RefreshReason = "assessment_incomplete"
		default:
			value.Versions, value.Affected, err = refresh.Evaluate(ctx, target, report.NPMPackages)
			if err != nil {
				return nil, false, err
			}
			value.Complete = true
		}
		if report != nil {
			value.ReportReceipt, value.AssessedAt = report.Receipt, &report.Claim.ObservedAt
		}
		guard.reportReceipt = value.ReportReceipt
		if err := collection.CheckEffectBoundary(ctx); err != nil {
			return nil, false, err
		}
		if previous.AdvisorySnapshot == value.AdvisorySnapshot && previous.ReportReceipt == value.ReportReceipt &&
			previous.Complete == value.Complete && previous.Affected == value.Affected && slices.Equal(previous.Versions, value.Versions) {
			return nil, false, nil
		}
		value.Observation = Observation{Scope: key.Scope, ReaderID: refresh.ReaderID, EvidenceID: refresh.EvidenceID, Cursor: refresh.Cursor, ObservedAt: now, IngestedAt: now}
		if !newObservation(value.Observation, previous.Observation) || (report != nil && previous.AssessedAt != nil && report.Claim.ObservedAt.Before(*previous.AssessedAt)) {
			return nil, false, ErrConcurrentUpdate
		}
		receipt, err := rollout.RecordAssessment(value, now)
		result.Updated = err == nil
		return receipt, result.Updated, err
	})
	if err != nil {
		return AdvisoryRefreshResult{}, err
	}
	result.Status = status
	return result, nil
}

func (store *Store) advisoryReport(ctx context.Context, key Key, target Target, now time.Time) (*assessmentreport.Report, error) {
	raw, err := store.database.QueryJSON(ctx, loadAdvisoryReportSQL, key.arguments()...)
	if err != nil {
		return nil, err
	}
	var report *assessmentreport.Report
	if decodeStoredVerification(raw, &report) != nil {
		return nil, ErrEvidence
	}
	if report == nil {
		return nil, nil
	}
	claim, scope := report.Claim, key.Scope
	if claim.OrganizationID != scope.OrganizationID().String() || claim.WorkspaceID != scope.WorkspaceID().String() || claim.EnvironmentID != scope.EnvironmentID().String() ||
		claim.ProducerID != target.AssessmentReaderID.String() || claim.Subject != (assessmentreport.Subject{ImageDigest: target.ReplacementDigest}) ||
		claim.Format != assessmentreport.FormatCycloneDX || claim.ObservedAt.IsZero() || claim.ObservedAt.After(now) ||
		!digestPattern.MatchString(report.Receipt) || !digestPattern.MatchString(claim.ReportDigest) ||
		(report.Coverage != "complete" && report.Coverage != "partial") || (report.Coverage == "complete" && claim.Coverage != "complete") {
		return nil, ErrEvidence
	}
	return report, nil
}
