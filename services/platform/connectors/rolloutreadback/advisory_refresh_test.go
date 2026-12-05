package rolloutreadback

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/assessmentreport"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/collection"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type advisoryReplayDB struct {
	key                  deploymentverification.Key
	target               deploymentverification.Target
	report               *assessmentreport.Report
	checkpoint           *deploymentverification.Checkpoint
	version              int64
	receipts             []deploymentverification.Receipt
	revokeReportOnCommit bool
}

func (db *advisoryReplayDB) QueryJSON(_ context.Context, statement string, args ...any) (json.RawMessage, error) {
	scope := db.key.Scope
	if len(args) < 5 || !reflect.DeepEqual(args[:5], []any{scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(), db.key.FindingID.String(), db.key.OccurrenceID.String()}) {
		return json.RawMessage(`null`), nil
	}
	switch {
	case strings.HasPrefix(statement, "SELECT zasp_code_cloud.load_rollout("):
		return json.Marshal(map[string]any{"target": db.target, "checkpoint": db.checkpoint, "version": db.version})
	case strings.Contains(statement, "zasp_code_cloud.commit_rollout("):
		if args[5] != db.version {
			return json.RawMessage(`false`), nil
		}
		if strings.Contains(statement, "zasp_code_cloud.assessment_reports") {
			if db.revokeReportOnCommit {
				db.revokeReportOnCommit, db.report = false, nil
			}
			receipt := ""
			if db.report != nil {
				receipt = db.report.Receipt
			}
			if args[11] != receipt {
				return json.RawMessage(`false`), nil
			}
		}
		var checkpoint deploymentverification.Checkpoint
		var receipt *deploymentverification.Receipt
		if json.Unmarshal([]byte(args[6].(string)), &checkpoint) != nil || json.Unmarshal([]byte(args[10].(string)), &receipt) != nil {
			return nil, deploymentverification.ErrEvidence
		}
		db.checkpoint = &checkpoint
		db.version++
		if receipt != nil {
			db.receipts = append(db.receipts, *receipt)
		}
		return json.RawMessage(`true`), nil
	case strings.Contains(statement, "zasp_code_cloud.assessment_reports"):
		return json.Marshal(db.report)
	default:
		return nil, deploymentverification.ErrEvidence
	}
}

// T-P14. A new pinned feed acts on immutable stored package lists. The feed
// can change the classification while the exact digest, group and report stay
// fixed. A replay cannot emit a second transition receipt.
func TestAdvisoryReplayTP14ClassifiesStoredDigestsAndDeduplicates(t *testing.T) {
	id := func() domain.ProductID {
		t.Helper()
		value, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	scope, err := domain.NewScope(id(), id(), id())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	const effect = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	ctx, cancel, err := collection.WithScopedProductEffect(t.Context(), effect, scope, now.Add(time.Minute), func(context.Context) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	feed := func(body string) *githubdiscovery.PinnedNPMAdvisories {
		t.Helper()
		feed, err := githubdiscovery.LoadNPMAdvisorySnapshot(strings.NewReader(body), fmt.Sprintf("%x", sha256.Sum256([]byte(body))))
		if err != nil {
			t.Fatal(err)
		}
		return feed
	}
	before := feed(`{"format":"zasp-npm-advisories-1","matches":[]}`)
	after := feed(`{"format":"zasp-npm-advisories-1","matches":[{"name":"client","version":"2.4.1","advisoryId":"ZADV-026","severity":"high","fixedVersion":"2.4.2"}]}`)
	for _, item := range []struct {
		name, digestDigit, version string
		impact                     deploymentverification.AdvisoryImpact
		reason                     string
		receipts                   int
		revoked                    bool
	}{
		{"affected", "2", "2.4.1", ImpactAffected, "", 2, false},
		{"patched", "3", "2.4.2", ImpactNoMatch, "", 1, false},
		{"unassessed", "4", "", ImpactUnknown, "assessment_evidence_missing", 0, false},
		{"revoked producer", "5", "2.4.1", ImpactUnknown, "assessment_evidence_missing", 1, true},
	} {
		t.Run(item.name, func(t *testing.T) {
			replacement := "sha256:" + strings.Repeat(item.digestDigit, 64)
			expected := item.version
			if expected == "" {
				expected = "2.4.2"
			}
			target := deploymentverification.Target{Scope: scope, FindingID: id(), OccurrenceID: id(), WorkloadID: id(), DeploymentReaderID: id(), AssessmentReaderID: id(), DeploymentUID: "deployment-uid", ServiceUID: "service-uid", ContainerName: "api",
				AffectedDigest: "sha256:" + strings.Repeat("1", 64), ReplacementDigest: replacement, Ecosystem: "npm", Package: "client", Advisory: "ZADV-026", AffectedVersion: "2.4.0", ReplacementVersion: expected, Freshness: time.Hour}
			key := deploymentverification.Key{Scope: scope, FindingID: target.FindingID, OccurrenceID: target.OccurrenceID}
			db := &advisoryReplayDB{key: key, target: target}
			if item.version != "" {
				public, private, err := ed25519.GenerateKey(nil)
				if err != nil {
					t.Fatal(err)
				}
				body := []byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[{"type":"library","purl":"pkg:npm/client@%s"}]}`, item.version))
				grant := assessmentreport.Grant{Scope: scope, ProducerID: target.AssessmentReaderID, ApplicationID: id(), PublicKey: public, Subject: assessmentreport.Subject{ImageDigest: replacement}, ExpiresAt: now.Add(time.Hour)}
				claim := assessmentreport.Envelope{OrganizationID: scope.OrganizationID().String(), WorkspaceID: scope.WorkspaceID().String(), EnvironmentID: scope.EnvironmentID().String(), ProducerID: target.AssessmentReaderID.String(), ApplicationID: grant.ApplicationID.String(),
					RunID: "build-42", Subject: grant.Subject, Format: assessmentreport.FormatCycloneDX, ReportDigest: fmt.Sprintf("sha256:%x", sha256.Sum256(body)), Coverage: "complete", ObservedAt: now.Add(-time.Minute)}
				report, err := assessmentreport.Verify(grant, claim, body, ed25519.Sign(private, claim.SigningMessage()), now)
				if err != nil {
					t.Fatal(err)
				}
				db.report = &report
			}
			store, _ := deploymentverification.NewStore(db)
			deployment := deploymentverification.Deployment{Observation: deploymentverification.Observation{Scope: scope, ReaderID: target.DeploymentReaderID, EvidenceID: id(), Cursor: 1, ObservedAt: now, IngestedAt: now},
				WorkloadID: target.WorkloadID, DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName, ExpectedReplicas: 1, Complete: true,
				Instances: []deploymentverification.Instance{{UID: "pod-a", Digest: replacement, Eligible: true}}}
			if _, err := store.ApplyDeployment(ctx, key, deployment, now); err != nil {
				t.Fatal(err)
			}
			initial := AdvisoryReplay{EffectID: effect, Feed: before, Position: EvidencePosition{ReaderID: target.AssessmentReaderID, EvidenceID: id(), Cursor: 1}}
			if result, err := initial.Apply(ctx, store, key, now); err != nil || !result.Updated || result.Status.CurrentlyVerified != (db.report != nil) {
				t.Fatalf("initial feed: %+v, %v", result, err)
			}
			store, _ = deploymentverification.NewStore(db)
			db.revokeReportOnCommit = item.revoked
			update := AdvisoryReplay{EffectID: effect, PreviousSnapshot: before.Digest(), Feed: after, Position: EvidencePosition{ReaderID: target.AssessmentReaderID, EvidenceID: id(), Cursor: 2}}
			if _, err := update.Apply(t.Context(), store, key, now); err == nil {
				t.Fatal("missing scoped effect accepted")
			}
			for attempt := range 2 {
				result, err := update.Apply(ctx, store, key, now.Add(time.Second))
				if err != nil || result.Updated != (attempt == 0) || result.Status.AdvisoryImpact != item.impact || result.Snapshot != after.Digest() || result.RefreshReason != item.reason || len(db.receipts) != item.receipts {
					t.Fatalf("apply %d: %+v, %v, receipts=%v", attempt, result, err, db.receipts)
				}
			}
			if db.target.FindingID != key.FindingID || db.checkpoint.Assessment.Digest != replacement || db.checkpoint.Assessment.AdvisorySnapshot != after.Digest() ||
				(db.report != nil && (!db.checkpoint.Assessment.AssessedAt.Equal(db.report.Claim.ObservedAt) || db.checkpoint.Assessment.ReportReceipt != db.report.Receipt)) {
				t.Fatalf("refresh changed source evidence: %+v", db.checkpoint.Assessment)
			}
			if _, err := initial.Apply(ctx, store, key, now.Add(2*time.Second)); !errors.Is(err, deploymentverification.ErrConcurrentUpdate) {
				t.Fatalf("older feed was reapplied: %v", err)
			}
			if db.report != nil {
				expired := now.Add(target.Freshness)
				deployment.EvidenceID, deployment.Cursor, deployment.ObservedAt, deployment.IngestedAt = id(), 2, expired, expired
				if _, err := store.ApplyDeployment(ctx, key, deployment, expired); err != nil {
					t.Fatal(err)
				}
				update.Position.EvidenceID, update.Position.Cursor = id(), 3
				result, err := update.Apply(ctx, store, key, expired)
				if err != nil || result.Status.CurrentlyVerified || result.Status.AdvisoryImpact != ImpactUnknown || result.RefreshReason != "assessment_evidence_stale" || len(db.receipts) != item.receipts {
					t.Fatalf("stale input: %+v, %v", result, err)
				}
			}
		})
	}
}
