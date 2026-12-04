package producttelemetry

import (
	"slices"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// GitHubSetupAttempt represents the durable scoped authorization attempt and
// its optional provider-confirmed request for installation approval.
type GitHubSetupAttempt struct {
	ID         string     `json:"id"`
	State      string     `json:"state"`
	StartedAt  time.Time  `json:"started_at"`
	ApprovedAt *time.Time `json:"grant_confirmed_at"`
	PendingAt  *time.Time `json:"approval_requested_at"`
}

// GitHubBaselineScan contains the immutable job's terminal outcome. GrantAt is
// the verified installation credential used by that job, not the current one.
type GitHubBaselineScan struct {
	ID           string    `json:"id"`
	RepositoryID string    `json:"repository_id"`
	GrantAt      time.Time `json:"grant_confirmed_at"`
	RequestedAt  time.Time `json:"requested_at"`
	FinishedAt   time.Time `json:"finished_at"`
	Coverage     string    `json:"coverage"`
	OwnedFinding bool      `json:"entered_owned_queue"`
}

type GitHubOnboardingSummary struct {
	From                       time.Time  `json:"from"`
	Until                      time.Time  `json:"until"`
	SetupAttempts              int        `json:"setup_attempts"`
	ConfirmedGrants            int        `json:"confirmed_grants"`
	ApprovalRequests           int        `json:"approval_requests"`
	AwaitingApproval           int        `json:"awaiting_approval"`
	DirectInstallSamples       int        `json:"direct_install_samples"`
	MedianDirectInstallSeconds *int64     `json:"median_direct_install_seconds"`
	AdminWaitSamples           int        `json:"admin_wait_samples"`
	MedianAdminWaitSeconds     *int64     `json:"median_admin_wait_seconds"`
	CompleteBaselines          int        `json:"complete_baselines"`
	PartialBaselines           int        `json:"partial_baselines"`
	UnknownBaselines           int        `json:"unknown_baselines"`
	CompleteBaselineSamples    int        `json:"complete_baseline_samples"`
	P90CompleteBaselineSeconds *int64     `json:"p90_complete_baseline_seconds"`
	FirstOwnedFindingAt        *time.Time `json:"first_owned_finding_at"`
}

// SummarizeGitHubOnboarding uses a half-open UTC observation window. An
// install starts at the recorded authorization attempt, admin waiting starts
// at an explicit approval request, and a baseline starts at that job's grant.
func SummarizeGitHubOnboarding(from, until time.Time, attempts []GitHubSetupAttempt, scans []GitHubBaselineScan) (GitHubOnboardingSummary, error) {
	if from.IsZero() || !until.After(from) || until.Sub(from) > 31*24*time.Hour || len(attempts) > 256 || len(scans) > 2000 {
		return GitHubOnboardingSummary{}, ErrEvent
	}
	summary := GitHubOnboardingSummary{From: from.UTC(), Until: until.UTC()}
	var installs, waits, completions []int64
	seenAttempts := make(map[string]GitHubSetupAttempt, len(attempts))
	for _, attempt := range attempts {
		if _, err := domain.ParseProductID(attempt.ID); err != nil || attempt.StartedAt.IsZero() ||
			!slices.Contains([]string{"pending", "consuming", "succeeded", "rejected", "expired"}, attempt.State) ||
			(attempt.State == "succeeded") != (attempt.ApprovedAt != nil) ||
			attempt.ApprovedAt != nil && attempt.ApprovedAt.Before(attempt.StartedAt) ||
			attempt.PendingAt != nil && (attempt.PendingAt.Before(attempt.StartedAt) || attempt.ApprovedAt != nil && attempt.PendingAt.After(*attempt.ApprovedAt)) {
			return GitHubOnboardingSummary{}, ErrEvent
		}
		if prior, ok := seenAttempts[attempt.ID]; ok {
			if prior.State != attempt.State || !prior.StartedAt.Equal(attempt.StartedAt) || !sameOptionalTime(prior.ApprovedAt, attempt.ApprovedAt) || !sameOptionalTime(prior.PendingAt, attempt.PendingAt) {
				return GitHubOnboardingSummary{}, ErrEvent
			}
			continue
		}
		seenAttempts[attempt.ID] = attempt
		if attempt.StartedAt.Before(from) || !attempt.StartedAt.Before(until) {
			continue
		}
		summary.SetupAttempts++
		granted := attempt.ApprovedAt != nil && attempt.ApprovedAt.Before(until)
		waiting := attempt.PendingAt != nil && attempt.PendingAt.Before(until)
		if granted {
			summary.ConfirmedGrants++
		}
		if waiting {
			summary.ApprovalRequests++
			if granted {
				waits = append(waits, durationSeconds(*attempt.PendingAt, *attempt.ApprovedAt))
			} else if attempt.State == "consuming" || attempt.State == "pending" {
				summary.AwaitingApproval++
			}
		} else if granted {
			installs = append(installs, durationSeconds(attempt.StartedAt, *attempt.ApprovedAt))
		}
	}

	seenScans := make(map[string]GitHubBaselineScan, len(scans))
	firstTerminal := make(map[string]GitHubBaselineScan)
	firstComplete := make(map[string]GitHubBaselineScan)
	for _, scan := range scans {
		_, idErr := domain.ParseProductID(scan.ID)
		_, repositoryErr := domain.ParseProductID(scan.RepositoryID)
		if idErr != nil || repositoryErr != nil || scan.GrantAt.IsZero() || scan.RequestedAt.Before(scan.GrantAt) || scan.FinishedAt.Before(scan.RequestedAt) ||
			!slices.Contains([]string{"complete", "partial", "unknown"}, scan.Coverage) || scan.OwnedFinding && scan.Coverage == "unknown" {
			return GitHubOnboardingSummary{}, ErrEvent
		}
		scan.GrantAt, scan.RequestedAt, scan.FinishedAt = scan.GrantAt.UTC(), scan.RequestedAt.UTC(), scan.FinishedAt.UTC()
		if prior, ok := seenScans[scan.ID]; ok {
			if prior != scan {
				return GitHubOnboardingSummary{}, ErrEvent
			}
			continue
		}
		seenScans[scan.ID] = scan
		if scan.GrantAt.Before(from) || !scan.FinishedAt.Before(until) {
			continue
		}
		if prior, ok := firstTerminal[scan.RepositoryID]; !ok || scanBefore(scan, prior) {
			firstTerminal[scan.RepositoryID] = scan
		}
		if scan.Coverage == "complete" {
			if prior, ok := firstComplete[scan.RepositoryID]; !ok || scanBefore(scan, prior) {
				firstComplete[scan.RepositoryID] = scan
			}
		}
		if scan.OwnedFinding && (summary.FirstOwnedFindingAt == nil || scan.FinishedAt.Before(*summary.FirstOwnedFindingAt)) {
			at := scan.FinishedAt
			summary.FirstOwnedFindingAt = &at
		}
	}
	for _, scan := range firstTerminal {
		switch scan.Coverage {
		case "complete":
			summary.CompleteBaselines++
		case "partial":
			summary.PartialBaselines++
		case "unknown":
			summary.UnknownBaselines++
		}
	}
	for _, scan := range firstComplete {
		completions = append(completions, durationSeconds(scan.GrantAt, scan.FinishedAt))
	}
	summary.DirectInstallSamples, summary.AdminWaitSamples, summary.CompleteBaselineSamples = len(installs), len(waits), len(completions)
	summary.MedianDirectInstallSeconds, summary.MedianAdminWaitSeconds = medianDuration(installs), medianDuration(waits)
	if n := len(completions); n > 0 {
		slices.Sort(completions)
		value := completions[(9*n+9)/10-1]
		summary.P90CompleteBaselineSeconds = &value
	}
	return summary, nil
}

func sameOptionalTime(left, right *time.Time) bool {
	if left == nil || right == nil {
		return left == right
	}
	return left.Equal(*right)
}

func scanBefore(left, right GitHubBaselineScan) bool {
	return left.FinishedAt.Before(right.FinishedAt) || left.FinishedAt.Equal(right.FinishedAt) && left.ID < right.ID
}

func durationSeconds(start, end time.Time) int64 {
	return int64(end.Sub(start) / time.Second)
}

func medianDuration(values []int64) *int64 {
	if len(values) == 0 {
		return nil
	}
	slices.Sort(values)
	middle := len(values) / 2
	value := values[middle]
	if len(values)%2 == 0 {
		value = (values[middle-1] + value) / 2
	}
	return &value
}
