package apiserver

import (
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/deploymentverification"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

func TestFindingQueueTG08AdvisorySearchKeepsSourceAssociationSeparate(t *testing.T) {
	findings := findingQueueFixture()
	unknown := findings[0]
	unknown.Rule = "ZADV-026"
	unknown.ProductionVerification = []findingVerification{{OccurrenceID: unknown.Occurrences[2].ID, History: []deploymentverification.Receipt{},
		Status:                deploymentverification.Status{ChangeProgress: deploymentverification.ChangeOpen, Coverage: deploymentverification.CoverageUnknown, CoverageReason: "deployment_evidence_missing", Disposition: deploymentverification.DispositionOpen, AdvisoryImpact: deploymentverification.ImpactUnknown},
		RepositoryAssociation: &findingRepositoryAssociation{RepositoryID: findings[1].ID, Kind: "finding_group_anchor"}}}
	other := findings[1]
	other.Rule = "ZADV-026-preview"
	query := url.Values{"view": {"all"}, "advisory": {"ZADV-026"}}
	filter, valid := parseFindingQueueFilter(query)
	if !valid {
		t.Fatal("exact advisory filter rejected")
	}
	now := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)
	results, summary, _ := buildFindingQueue([]RiskFinding{unknown, other}, filter, now, now.Truncate(24*time.Hour), "", 100)
	if len(results) != 1 || results[0].ID != unknown.ID || summary.TotalGroups != 1 || len(results[0].ProductionVerification) != 1 || results[0].ProductionVerification[0].RepositoryAssociation == nil || results[0].ProductionVerification[0].Status.AdvisoryImpact != deploymentverification.ImpactUnknown {
		t.Fatalf("advisory scope or source attribution: %+v %+v", results, summary)
	}
}

// T-F13 and T-G05. The same receipt drives the runtime occurrence and queue
// summary. A stale read reopens active work without erasing its receipt.
func TestFindingVerificationFollowsExactRuntimeOccurrenceAndSummary(t *testing.T) {
	item := findingQueueFixture()[0]
	repositoryOccurrence := item.Occurrences[0]
	item.Occurrences = []findingOccurrence{item.Occurrences[2]}
	record := time.Date(2026, 12, 3, 11, 0, 0, 0, time.UTC)
	evidence, err := domain.ParseProductID(riskEvidence)
	if err != nil {
		t.Fatal(err)
	}
	receipt := deploymentverification.Receipt{ID: "sha256:" + strings.Repeat("a", 64), DeploymentEvidenceID: evidence, AssessmentEvidenceID: evidence,
		Disposition: deploymentverification.DispositionVerified, Digest: "sha256:" + strings.Repeat("b", 64), ObservedAt: record, RecordedAt: record}
	item.ProductionVerification = []findingVerification{{OccurrenceID: item.Occurrences[0].ID, History: []deploymentverification.Receipt{receipt}, Status: deploymentverification.Status{
		ChangeProgress: deploymentverification.ChangeMerged, Disposition: deploymentverification.DispositionVerified, Coverage: deploymentverification.CoverageCurrent, CurrentlyVerified: true,
		Eligible: 3, OnReplacement: 3, ObservedAt: &record, LastVerification: &receipt}}}
	if !validFindingVerification(item.Occurrences, item.ProductionVerification) {
		t.Fatal("authorized verification did not validate")
	}
	if validFindingVerification([]findingOccurrence{repositoryOccurrence}, item.ProductionVerification) {
		t.Fatal("hidden runtime occurrence passed the response contract")
	}
	results, summary, _ := buildFindingQueue([]RiskFinding{item}, findingQueueFilter{View: "all"}, record, record.Truncate(24*time.Hour), "", 100)
	if len(results) != 1 || results[0].Refinement.Bucket != findingVerified || summary.VerifiedGroups != 1 || summary.OpenGroups != 0 {
		t.Fatalf("verified queue: %+v %+v", results, summary)
	}
	item.ProductionVerification[0].Status.Coverage = deploymentverification.CoverageUnknown
	item.ProductionVerification[0].Status.CoverageReason = "deployment_evidence_stale"
	item.ProductionVerification[0].Status.CurrentlyVerified = false
	item.Occurrences[0].Disposition = "verified"
	item.Occurrences[0].VerifiedAt = &record
	results, summary, _ = buildFindingQueue([]RiskFinding{item}, findingQueueFilter{View: "all"}, record, record.Truncate(24*time.Hour), "", 100)
	if len(results) != 1 || results[0].Occurrences[0].Disposition != "active" || len(results[0].ProductionVerification[0].History) != 1 || summary.VerifiedGroups != 0 || summary.OpenGroups != 1 {
		t.Fatalf("stale queue: %+v %+v", results, summary)
	}
	item.Occurrences = append(item.Occurrences, repositoryOccurrence)
	results, _, _ = buildFindingQueue([]RiskFinding{item}, findingQueueFilter{View: "all", Surface: "repository"}, record, record.Truncate(24*time.Hour), "", 100)
	if len(results) != 1 || len(results[0].ProductionVerification) != 0 {
		t.Fatalf("evidence for another surface escaped queue filter: %+v", results)
	}
}
