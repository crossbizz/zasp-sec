package deploymentverification

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
)

type rolloutDatabaseFixture struct {
	storedTarget
	key               Key
	rejectFirstCommit bool
	competingRollout  *Deployment
	commits           int
	receipts          []Receipt
}

func (fixture *rolloutDatabaseFixture) QueryJSON(_ context.Context, sql string, args ...any) (json.RawMessage, error) {
	if len(args) < 5 || !reflect.DeepEqual(args[:5], fixture.key.arguments()) {
		return json.RawMessage(`null`), nil
	}
	switch sql {
	case loadTargetSQL:
		return json.Marshal(fixture.storedTarget)
	case commitTargetSQL:
		fixture.commits++
		if deployment := fixture.competingRollout; deployment != nil {
			fixture.competingRollout = nil
			fixture.Checkpoint.Deployment = deployment
			fixture.Checkpoint.LastCompleteAt = &deployment.ObservedAt
			fixture.Version++
			return json.RawMessage("false"), nil
		}
		if fixture.rejectFirstCommit {
			fixture.rejectFirstCommit = false
			return json.RawMessage(`false`), nil
		}
		if args[5] != fixture.Version {
			return json.RawMessage(`false`), nil
		}
		var receipt *Receipt
		if json.Unmarshal([]byte(args[6].(string)), &fixture.Checkpoint) != nil || json.Unmarshal([]byte(args[10].(string)), &receipt) != nil {
			return nil, ErrEvidence
		}
		if receipt != nil {
			fixture.receipts = append(fixture.receipts, *receipt)
		}
		fixture.Version++
		return json.RawMessage(`true`), nil
	default:
		return nil, ErrEvidence
	}
}

// T-G10-a, T-G10-b, T-F13. The database round trip includes a failed CAS and
// reconstructed Store instances to model a stopped process and replay.
func TestDeploymentVerificationStoreRestoresCheckpointAndReceiptsAfterRestart(t *testing.T) {
	ctx := context.Background()
	target := fixtureTarget(t)
	key := Key{Scope: target.Scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
	db := &rolloutDatabaseFixture{storedTarget: storedTarget{Target: target}, key: key, rejectFirstCommit: true}
	store, _ := NewStore(db)
	if status, err := store.ApplyAssessment(ctx, key, fixtureAssessment(t, target, 1, fixtureTime), fixtureTime); err != nil || status.CurrentlyVerified || db.commits != 2 {
		t.Fatalf("assessment retry: %+v, %v, %d writes", status, err, db.commits)
	}
	verifiedAt := fixtureTime.Add(time.Minute)
	full := fixtureDeployment(t, target, 1, verifiedAt, 3)
	status, err := store.ApplyDeployment(ctx, key, full, verifiedAt)
	if err != nil || !status.CurrentlyVerified || len(db.receipts) != 1 {
		t.Fatalf("complete scope: %+v, %v, receipts=%v", status, err, db.receipts)
	}
	verified := status.LastVerification.ID
	store, _ = NewStore(db)
	status, err = store.ApplyDeployment(ctx, key, full, verifiedAt)
	if err != nil || status.LastVerification.ID != verified || len(db.receipts) != 1 || db.Version != 2 {
		t.Fatalf("replay after restart: %+v, %v, receipts=%v", status, err, db.receipts)
	}
	lostAt := verifiedAt.Add(time.Minute)
	loss := fixtureDeployment(t, target, 2, lostAt, 0)
	loss.Complete = false
	status, err = store.ApplyDeployment(ctx, key, loss, lostAt)
	if err != nil || status.CurrentlyVerified || status.LastVerification.ID != verified || status.CoverageReason != "deployment_read_incomplete" {
		t.Fatalf("coverage loss: %+v, %v", status, err)
	}
	rollBackAt := lostAt.Add(time.Minute)
	rollback := fixtureDeployment(t, target, 3, rollBackAt, 2)
	store, _ = NewStore(db)
	status, err = store.ApplyDeployment(ctx, key, rollback, rollBackAt)
	if err != nil || status.Disposition != DispositionReopened || status.LastVerification.ID != verified || len(db.receipts) != 2 || db.receipts[1].Disposition != DispositionReopened {
		t.Fatalf("reopened scope: %+v, %v, receipts=%v", status, err, db.receipts)
	}
	other := key
	other.OccurrenceID = fixtureID(t, 219)
	if _, err = store.ApplyDeployment(ctx, other, rollback, rollBackAt); !errors.Is(err, ErrTargetUnavailable) {
		t.Fatalf("unregistered occurrence accepted: %v", err)
	}
}

func TestDeploymentVerificationAssessmentUsesSignedContentAge(t *testing.T) {
	rollout := fixtureRollout(t)
	value := fixtureAssessment(t, rollout.target, 1, fixtureTime)
	old := fixtureTime.Add(-rollout.target.Freshness)
	value.AssessedAt = &old
	recordAssessment(t, rollout, value, fixtureTime)
	if receipt := recordDeployment(t, rollout, fixtureDeployment(t, rollout.target, 1, fixtureTime, 3), fixtureTime); receipt != nil {
		t.Fatalf("a fresh manifest read made an expired SBOM current: %+v", receipt)
	}
	if status := rollout.Status(fixtureTime); status.CoverageReason != "assessment_evidence_stale" || status.CurrentlyVerified {
		t.Fatalf("expected stale package coverage: %+v", status)
	}
}

// T-R11. A CAS retry must recheck the exact deployment observation that
// authorized the registry read, even if the same digest is still running.
func TestRunningImageAssessmentRefusesNewDeploymentDuringCommit(t *testing.T) {
	target := fixtureTarget(t)
	key := Key{Scope: target.Scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
	effect := strings.Repeat("1", 64)
	ctx, cancel, err := collection.WithScopedProductEffect(t.Context(), effect, key.Scope, time.Now().Add(time.Minute), func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	db := &rolloutDatabaseFixture{storedTarget: storedTarget{Target: target}, key: key}
	store, err := NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	const repository = "123456789012.dkr.ecr.us-east-1.amazonaws.com/support/api"
	previousDeployment := fixtureDeployment(t, target, 1, fixtureTime, 3)
	if _, err := store.ApplyDeployment(ctx, key, previousDeployment, fixtureTime); err != nil {
		t.Fatal(err)
	}
	image := RunningImage{DeploymentEvidenceID: previousDeployment.EvidenceID, Digest: target.ReplacementDigest, Repository: repository, EffectID: effect}
	if _, err := store.RunningImageTarget(ctx, key, image, fixtureTime); !errors.Is(err, ErrRunningImageUnconfirmed) {
		t.Fatalf("legacy evidence established registry membership: %v", err)
	}
	deployment := func(cursor uint64, observedAt time.Time) Deployment {
		value := fixtureDeployment(t, target, cursor, observedAt, 3)
		for index := range value.Instances {
			value.Instances[index].ImageRepository = repository
		}
		return value
	}
	initial := deployment(2, fixtureTime)
	if _, err := store.ApplyDeployment(ctx, key, initial, fixtureTime); err != nil {
		t.Fatal(err)
	}
	image.DeploymentEvidenceID = initial.EvidenceID
	now := fixtureTime.Add(time.Minute)
	if got, err := store.RunningImageTarget(ctx, key, image, now); err != nil || got != target {
		t.Fatalf("read subject: %+v, %v", got, err)
	}
	next := deployment(3, now)
	db.competingRollout = &next
	assessment := fixtureAssessment(t, target, 1, now)
	if _, err := store.ApplyRunningImageAssessment(ctx, key, image, assessment, now); !errors.Is(err, ErrRunningImageUnconfirmed) ||
		db.Checkpoint.Assessment != nil || len(db.receipts) != 0 || db.commits != 3 {
		t.Fatalf("superseded proof was committed: %v, commits=%d, receipts=%v", err, db.commits, db.receipts)
	}
	image.DeploymentEvidenceID = next.EvidenceID
	if status, err := store.ApplyRunningImageAssessment(ctx, key, image, assessment, now); err != nil || !status.CurrentlyVerified ||
		len(db.receipts) != 1 || db.receipts[0].DeploymentEvidenceID != next.EvidenceID {
		t.Fatalf("current proof refused: %+v, %v", status, err)
	}
}

// T-G10-a and T-P14. An advisory replay may establish that a verified digest
// is affected without a rollback. Preserve the prior receipt and record the
// exact assessment that reopened the occurrence.
func TestDeploymentVerificationAffectedReplacementRetainsBothReceipts(t *testing.T) {
	ctx := context.Background()
	target := fixtureTarget(t)
	key := Key{Scope: target.Scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
	db := &rolloutDatabaseFixture{storedTarget: storedTarget{Target: target}, key: key}
	store, _ := NewStore(db)
	assessment := fixtureAssessment(t, target, 1, fixtureTime)
	if _, err := store.ApplyAssessment(ctx, key, assessment, fixtureTime); err != nil {
		t.Fatal(err)
	}
	deployment := fixtureDeployment(t, target, 1, fixtureTime, 3)
	verified, err := store.ApplyDeployment(ctx, key, deployment, fixtureTime)
	if err != nil || !verified.CurrentlyVerified || len(db.receipts) != 1 {
		t.Fatalf("complete rollout failed: %+v, %v", verified, err)
	}
	updatedAt := fixtureTime.Add(time.Minute)
	reassessment := fixtureAssessment(t, target, 2, updatedAt)
	reassessment.Affected = true
	store, _ = NewStore(db)
	for range 2 {
		status, err := store.ApplyAssessment(ctx, key, reassessment, updatedAt)
		if err != nil || status.CurrentlyVerified || status.Disposition != DispositionReopened || status.AdvisoryImpact != ImpactAffected ||
			status.LastVerification == nil || status.LastVerification.ID != verified.LastVerification.ID || len(db.receipts) != 2 {
			t.Fatalf("advisory replay: %+v, %v, %v", status, err, db.receipts)
		}
	}
	reopened := db.receipts[1]
	if !reopened.Valid(updatedAt) || reopened.Disposition != DispositionReopened || reopened.Digest != target.ReplacementDigest ||
		reopened.DeploymentEvidenceID != deployment.EvidenceID || reopened.AssessmentEvidenceID != reassessment.EvidenceID || !reopened.ObservedAt.Equal(updatedAt) {
		t.Fatalf("wrong reopening receipt: %+v", reopened)
	}
}
