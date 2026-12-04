package producttelemetry

import (
	"fmt"
	"testing"
	"time"
)

func TestTP03GitHubOnboardingMilestones(t *testing.T) {
	from := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	until := from.Add(30 * 24 * time.Hour)
	start := from.Add(time.Hour)
	approved := start.Add(90 * time.Second)
	pending := start.Add(3 * time.Minute)
	waited := pending.Add(24 * time.Hour)
	owned := approved.Add(4 * time.Minute)
	id := func(n int) string { return fmt.Sprintf("pid_7b000001-0000-4000-8000-%012d", n) }
	direct := GitHubSetupAttempt{ID: id(1), State: "succeeded", StartedAt: start, ApprovedAt: &approved}
	attempts := []GitHubSetupAttempt{
		direct, direct,
		{ID: id(2), State: "succeeded", StartedAt: start, ApprovedAt: &waited, PendingAt: &pending},
		{ID: id(3), State: "consuming", StartedAt: start, PendingAt: &pending},
		{ID: id(4), State: "expired", StartedAt: start, PendingAt: &pending},
		{ID: id(5), State: "pending", StartedAt: until},
	}
	clean := GitHubBaselineScan{ID: id(20), RepositoryID: id(10), GrantAt: approved, RequestedAt: approved.Add(time.Minute), FinishedAt: approved.Add(2 * time.Minute), Coverage: "complete"}
	scans := []GitHubBaselineScan{
		clean, clean,
		{ID: id(21), RepositoryID: id(11), GrantAt: approved, RequestedAt: approved.Add(time.Minute), FinishedAt: owned, Coverage: "partial", OwnedFinding: true},
		{ID: id(22), RepositoryID: id(11), GrantAt: approved, RequestedAt: approved.Add(6 * time.Minute), FinishedAt: approved.Add(8 * time.Minute), Coverage: "complete", OwnedFinding: true},
		{ID: id(23), RepositoryID: id(11), GrantAt: approved, RequestedAt: approved.Add(16 * time.Minute), FinishedAt: approved.Add(18 * time.Minute), Coverage: "complete", OwnedFinding: true},
		{ID: id(24), RepositoryID: id(12), GrantAt: approved, RequestedAt: approved.Add(time.Minute), FinishedAt: approved.Add(3 * time.Minute), Coverage: "unknown"},
		{ID: id(25), RepositoryID: id(13), GrantAt: approved, RequestedAt: approved.Add(16 * time.Minute), FinishedAt: until, Coverage: "complete"},
	}

	summary, err := SummarizeGitHubOnboarding(from, until, attempts, scans)
	if err != nil {
		t.Fatal(err)
	}
	if summary.SetupAttempts != 4 || summary.ConfirmedGrants != 2 || summary.ApprovalRequests != 3 || summary.AwaitingApproval != 1 ||
		summary.DirectInstallSamples != 1 || summary.AdminWaitSamples != 1 || summary.CompleteBaselines != 1 ||
		summary.PartialBaselines != 1 || summary.UnknownBaselines != 1 || summary.CompleteBaselineSamples != 2 {
		t.Fatalf("onboarding denominators: %+v", summary)
	}
	for _, timing := range []struct {
		got  *int64
		want int64
	}{
		{summary.MedianDirectInstallSeconds, 90},
		{summary.MedianAdminWaitSeconds, 86400},
		{summary.P90CompleteBaselineSeconds, 480},
	} {
		if timing.got == nil || *timing.got != timing.want {
			t.Fatalf("onboarding timing: got %v, want %d", timing.got, timing.want)
		}
	}
	if summary.FirstOwnedFindingAt == nil || !summary.FirstOwnedFindingAt.Equal(owned) {
		t.Fatalf("first owned finding: %+v", summary.FirstOwnedFindingAt)
	}

	empty, err := SummarizeGitHubOnboarding(from, until, nil, nil)
	if err != nil || empty.MedianDirectInstallSeconds != nil || empty.MedianAdminWaitSeconds != nil ||
		empty.P90CompleteBaselineSeconds != nil || empty.FirstOwnedFindingAt != nil {
		t.Fatalf("empty cohort: %+v, %v", empty, err)
	}
	attempts[1].ApprovedAt = &waited
	if _, err := SummarizeGitHubOnboarding(from, until, attempts, scans); err != ErrEvent {
		t.Fatalf("conflicting setup replay returned %v", err)
	}
	scans[1].Coverage = "partial"
	if _, err := SummarizeGitHubOnboarding(from, until, attempts[:1], scans); err != ErrEvent {
		t.Fatalf("conflicting assessment replay returned %v", err)
	}
}
