package deploymentverification

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

var fixtureTime = time.Date(2026, time.December, 3, 16, 0, 0, 0, time.UTC)

func fixtureID(t *testing.T, index int) domain.ProductID {
	t.Helper()
	id, err := domain.ParseProductID(fmt.Sprintf("pid_3fc15135-c667-4a76-a80e-%012d", index))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func fixtureTarget(t *testing.T) Target {
	t.Helper()
	scope, err := domain.NewScope(fixtureID(t, 11), fixtureID(t, 12), fixtureID(t, 13))
	if err != nil {
		t.Fatal(err)
	}
	return Target{
		Scope: scope, FindingID: fixtureID(t, 184), OccurrenceID: fixtureID(t, 185), WorkloadID: fixtureID(t, 186),
		DeploymentReaderID: fixtureID(t, 14), AssessmentReaderID: fixtureID(t, 15),
		DeploymentUID: "support-deployment", ServiceUID: "support-service", ContainerName: "api",
		AffectedDigest: "sha256:" + strings.Repeat("1", 64), ReplacementDigest: "sha256:" + strings.Repeat("2", 64),
		Ecosystem: "npm", Package: "@northstar/request-kit", Advisory: "ZADV-026",
		AffectedVersion: "2.4.1", ReplacementVersion: "2.4.2", Freshness: 10 * time.Minute,
	}
}

func fixtureRollout(t *testing.T) *Rollout {
	t.Helper()
	rollout, err := NewRollout(fixtureTarget(t))
	if err != nil {
		t.Fatal(err)
	}
	return rollout
}

func fixtureDeployment(t *testing.T, target Target, cursor uint64, observed time.Time, replacementCount int) Deployment {
	t.Helper()
	value := Deployment{
		Observation: Observation{Scope: target.Scope, ReaderID: target.DeploymentReaderID, EvidenceID: fixtureID(t, 100+int(cursor)), Cursor: cursor, ObservedAt: observed, IngestedAt: observed},
		WorkloadID:  target.WorkloadID, DeploymentUID: target.DeploymentUID, ServiceUID: target.ServiceUID, ContainerName: target.ContainerName, Complete: true, ExpectedReplicas: 3,
	}
	for index := range 3 {
		digest := target.AffectedDigest
		if index < replacementCount {
			digest = target.ReplacementDigest
		}
		value.Instances = append(value.Instances, Instance{UID: fmt.Sprintf("pod-%d", index), Digest: digest, Eligible: true})
	}
	return value
}

func fixtureAssessment(t *testing.T, target Target, cursor uint64, observed time.Time) Assessment {
	t.Helper()
	return Assessment{
		Observation: Observation{Scope: target.Scope, ReaderID: target.AssessmentReaderID, EvidenceID: fixtureID(t, 200+int(cursor)), Cursor: cursor, ObservedAt: observed, IngestedAt: observed},
		Digest:      target.ReplacementDigest, Ecosystem: target.Ecosystem, Package: target.Package, Advisory: target.Advisory, Complete: true, Versions: []string{target.ReplacementVersion},
	}
}

func recordDeployment(t *testing.T, rollout *Rollout, value Deployment, now time.Time) *Receipt {
	t.Helper()
	receipt, err := rollout.RecordDeployment(value, now)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

func recordAssessment(t *testing.T, rollout *Rollout, value Assessment, now time.Time) *Receipt {
	t.Helper()
	receipt, err := rollout.RecordAssessment(value, now)
	if err != nil {
		t.Fatal(err)
	}
	return receipt
}

// T-G09-a and T-F13 lifecycle fixture. UI and partner read-back are separate.
func TestDeploymentVerificationMixedThenCompleteRollout(t *testing.T) {
	rollout := fixtureRollout(t)
	start, mixedAt, completeAt := fixtureTime, fixtureTime.Add(time.Minute), fixtureTime.Add(2*time.Minute)
	for _, progress := range []ChangeProgress{ChangePRLinked, ChangeMerged, ChangeTicketClosed, ChangePlanApproved} {
		if err := rollout.RecordChange(progress); err != nil {
			t.Fatal(err)
		}
		status := rollout.Status(start)
		if status.ChangeProgress != progress || status.Disposition != DispositionOpen || status.CurrentlyVerified {
			t.Fatalf("change %s verified the occurrence: %+v", progress, status)
		}
	}
	assessment := fixtureAssessment(t, rollout.target, 1, start)
	if receipt := recordAssessment(t, rollout, assessment, start); receipt != nil {
		t.Fatal("an assessment alone produced a receipt")
	}
	mixed := fixtureDeployment(t, rollout.target, 2, mixedAt, 2)
	if receipt := recordDeployment(t, rollout, mixed, mixedAt); receipt != nil {
		t.Fatal("a partial rollout produced a receipt")
	}
	if status := rollout.Status(mixedAt); status.Coverage != CoveragePartial || status.Disposition != DispositionOpen || status.OnReplacement != 2 || status.OnAffected != 1 || status.Eligible != 3 || status.AdvisoryImpact != ImpactAffected {
		t.Fatalf("two of three must stay open: %+v", status)
	}
	complete := fixtureDeployment(t, rollout.target, 3, completeAt, 3)
	receipt := recordDeployment(t, rollout, complete, completeAt)
	if receipt == nil || receipt.DeploymentEvidenceID != complete.EvidenceID || receipt.AssessmentEvidenceID != assessment.EvidenceID || receipt.Disposition != DispositionVerified {
		t.Fatalf("wrong verification evidence: %+v", receipt)
	}
	if status := rollout.Status(completeAt); !status.CurrentlyVerified || status.Coverage != CoverageCurrent || status.LastVerification.ID != receipt.ID || status.OnReplacement != 3 || status.AdvisoryImpact != ImpactNoMatch {
		t.Fatalf("complete rollout must be verifiable: %+v", status)
	}
	if duplicate := recordDeployment(t, rollout, complete, completeAt); duplicate != nil {
		t.Fatal("replay produced a second receipt")
	}
}

// T-G09-b and T-G07-b negative coverage contracts.
func TestDeploymentVerificationRequiresEligibleReplicasAndExactAssessment(t *testing.T) {
	for name, variant := range map[string]struct {
		deployment       func(*Deployment)
		assessment       func(*Assessment)
		absentAssessment bool
	}{
		"old draining endpoint": {deployment: func(value *Deployment) {
			value.Instances = append(value.Instances, Instance{UID: "old-draining-pod", Digest: fixtureTarget(t).AffectedDigest, Eligible: true})
		}},
		"zero eligible replicas":                     {deployment: func(value *Deployment) { value.Instances = nil }},
		"scaled to zero":                             {deployment: func(value *Deployment) { value.ExpectedReplicas = 0 }},
		"fewer eligible than desired":                {deployment: func(value *Deployment) { value.Instances = value.Instances[:2] }},
		"unknown running digest":                     {deployment: func(value *Deployment) { value.Instances[0].Digest = "" }},
		"missing assessment":                         {absentAssessment: true},
		"bundled component without package coverage": {assessment: func(value *Assessment) { value.Complete = false; value.Versions = nil }},
		"old and new component both present":         {assessment: func(value *Assessment) { value.Versions = append(value.Versions, "2.4.1") }},
		"advisory remains applicable":                {assessment: func(value *Assessment) { value.Affected = true }},
	} {
		t.Run(name, func(t *testing.T) {
			rollout := fixtureRollout(t)
			if !variant.absentAssessment {
				assessment := fixtureAssessment(t, rollout.target, 1, fixtureTime)
				if variant.assessment != nil {
					variant.assessment(&assessment)
				}
				recordAssessment(t, rollout, assessment, fixtureTime)
			}
			deployment := fixtureDeployment(t, rollout.target, 1, fixtureTime, 3)
			if variant.deployment != nil {
				variant.deployment(&deployment)
			}
			if receipt := recordDeployment(t, rollout, deployment, fixtureTime); receipt != nil {
				t.Fatalf("incomplete evidence produced a receipt: %+v", receipt)
			}
			if status := rollout.Status(fixtureTime); status.Disposition != DispositionOpen || status.CurrentlyVerified {
				t.Fatalf("incomplete evidence verified the occurrence: %+v", status)
			}
		})
	}
}

// T-G10-a and T-G10-b replay, access loss, freshness, and recovery contracts.
func TestDeploymentVerificationRejectsLateEvidenceAndRetainsDatedHistory(t *testing.T) {
	rollout := fixtureRollout(t)
	start, missingAt, rollbackAt := fixtureTime, fixtureTime.Add(time.Minute), fixtureTime.Add(2*time.Minute)
	recordAssessment(t, rollout, fixtureAssessment(t, rollout.target, 1, start), start)
	initial := fixtureDeployment(t, rollout.target, 4, start, 3)
	verified := recordDeployment(t, rollout, initial, start)
	if verified == nil {
		t.Fatal("initial complete rollout did not verify")
	}
	for _, event := range []Deployment{
		fixtureDeployment(t, rollout.target, 3, start.Add(-time.Minute), 0),
		fixtureDeployment(t, rollout.target, 5, start.Add(-time.Minute), 0),
	} {
		if receipt := recordDeployment(t, rollout, event, missingAt); receipt != nil || !rollout.Status(missingAt).CurrentlyVerified {
			t.Fatal("late observation replaced current evidence")
		}
	}
	missing := fixtureDeployment(t, rollout.target, 5, missingAt, 3)
	missing.Instances, missing.Complete = nil, false
	if receipt := recordDeployment(t, rollout, missing, missingAt); receipt != nil {
		t.Fatal("coverage loss changed dated disposition")
	}
	if status := rollout.Status(missingAt); status.Coverage != CoverageUnknown || status.CoverageReason != "deployment_read_incomplete" || status.CurrentlyVerified || status.LastVerification.ID != verified.ID || !status.LastCompleteAt.Equal(start) {
		t.Fatalf("coverage loss erased history or left stale evidence valid: %+v", status)
	}
	rollback := fixtureDeployment(t, rollout.target, 6, rollbackAt, 2)
	reopened := recordDeployment(t, rollout, rollback, rollbackAt)
	if reopened == nil || reopened.Disposition != DispositionReopened || reopened.ID == verified.ID || reopened.Digest != rollout.target.AffectedDigest {
		t.Fatalf("current affected pod did not reopen occurrence: %+v", reopened)
	}
	if _, err := json.Marshal(reopened); err != nil {
		t.Fatal(err)
	}
	if receipt := recordDeployment(t, rollout, rollback, rollbackAt); receipt != nil {
		t.Fatal("duplicate rollback created a second reopening")
	}
	if status := rollout.Status(rollbackAt); status.LastVerification.ID != verified.ID || status.CurrentlyVerified || status.Disposition != DispositionReopened {
		t.Fatalf("rollback erased the previous receipt or left closure active: %+v", status)
	}
	recoveryAt := start.Add(rollout.target.Freshness)
	recovery := fixtureDeployment(t, rollout.target, 7, recoveryAt, 3)
	if receipt := recordDeployment(t, rollout, recovery, recoveryAt); receipt != nil {
		t.Fatal("expired assessment verified a recovered rollout")
	}
	assessment := fixtureAssessment(t, rollout.target, 2, recoveryAt)
	reverified := recordAssessment(t, rollout, assessment, recoveryAt)
	if reverified == nil || reverified.ID == verified.ID || !rollout.Status(recoveryAt).CurrentlyVerified {
		t.Fatalf("fresh exact assessment did not verify recovered rollout: %+v", reverified)
	}
	if status := rollout.Status(recoveryAt.Add(rollout.target.Freshness)); status.Coverage != CoverageUnknown || status.CoverageReason != "deployment_evidence_stale" || status.CurrentlyVerified || status.LastVerification.ID != reverified.ID {
		t.Fatalf("expiry must invalidate current coverage and retain the dated receipt: %+v", status)
	}
}

func TestDeploymentVerificationRejectsUnrelatedEvidence(t *testing.T) {
	rollout := fixtureRollout(t)
	deployment := fixtureDeployment(t, rollout.target, 1, fixtureTime, 3)
	for name, tamper := range map[string]func(*Deployment){
		"scope":              func(value *Deployment) { value.Scope = domain.Scope{} },
		"workload":           func(value *Deployment) { value.WorkloadID = fixtureID(t, 187) },
		"another deployment": func(value *Deployment) { value.DeploymentUID = "another-deployment" },
		"another service":    func(value *Deployment) { value.ServiceUID = "another-service" },
		"another container":  func(value *Deployment) { value.ContainerName = "sidecar" },
		"reader":             func(value *Deployment) { value.ReaderID = rollout.target.AssessmentReaderID },
		"duplicate replica":  func(value *Deployment) { value.Instances = append(value.Instances, value.Instances[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			value := deployment
			tamper(&value)
			if receipt, err := rollout.RecordDeployment(value, fixtureTime); receipt != nil || !errors.Is(err, ErrEvidence) {
				t.Fatalf("accepted unrelated evidence: %+v, %v", receipt, err)
			}
		})
	}
	assessment := fixtureAssessment(t, rollout.target, 1, fixtureTime)
	assessment.Digest = rollout.target.AffectedDigest
	if receipt, err := rollout.RecordAssessment(assessment, fixtureTime); receipt != nil || !errors.Is(err, ErrEvidence) {
		t.Fatalf("accepted the wrong digest: %+v, %v", receipt, err)
	}
}
