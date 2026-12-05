package apiserver

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

const (
	currentFixClaimSQL  = `SELECT zasp_authorization80.finding_fix_claim($1,$2,$3,$4,$5,$6,$7)`
	currentFixFinishSQL = `SELECT zasp_authorization80.finding_fix_finish($1,$2,$3,$4,$5,$6,$7,$8)`
)

var fixReceiptPattern = regexp.MustCompile(`^https://github[.]com/[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}/pull/[1-9][0-9]{0,18}$`)

type fixDraftClaim struct {
	Proposal     fixplan.Proposal       `json:"proposal"`
	Selection    fixplan.Selection      `json:"selection"`
	Eligible     []string               `json:"eligible"`
	RepositoryID string                 `json:"repository_id"`
	Installation int64                  `json:"installation_id"`
	GitHubRepo   int64                  `json:"github_repository_id"`
	Generation   int64                  `json:"generation"`
	Recorded     *fixplan.RecordedDraft `json:"recorded_draft"`
}

type fixDraftRepository interface {
	ClaimFindingFixDraft(context.Context, RequestIdentity, string, string, string) (*fixDraftClaim, error)
	FinishFindingFixDraft(context.Context, RequestIdentity, string, string, string, *string) (FindingFixAttempt, error)
}

func deliverFindingFixDraft(ctx context.Context, repository fixDraftRepository, provider fixplan.DraftProvider, identity RequestIdentity, findingID string, attempt FindingFixAttempt, recoverOnly bool) (FindingFixAttempt, error) {
	lease, err := newWorkflowProductID()
	if err != nil {
		return FindingFixAttempt{}, ErrRepositoryUnavailable
	}
	claim, err := repository.ClaimFindingFixDraft(ctx, identity, findingID, attempt.ID, lease)
	if err != nil || claim == nil {
		return attempt, err
	}
	eligible := make(map[string]bool, len(claim.Eligible))
	for _, occurrence := range claim.Eligible {
		eligible[occurrence] = true
	}
	deliver := fixplan.DeliverDraft
	if recoverOnly {
		deliver = fixplan.RecoverDraft
	}
	draft, deliveryErr := deliver(ctx, provider, fixplan.WriterGrant{
		Scope: identity.Scope, RepositoryID: claim.RepositoryID, GitHubRepositoryID: claim.GitHubRepo,
		InstallationID: claim.Installation, Generation: claim.Generation,
	}, claim.Proposal, claim.Selection, eligible, claim.Recorded)
	var receipt *string
	if deliveryErr == nil && fixReceiptPattern.MatchString(draft.PullRequestURL) {
		receipt = &draft.PullRequestURL
	} else if deliveryErr == nil {
		deliveryErr = ErrRepositoryUnavailable
	}
	// Settle even if the client disconnected after the provider acknowledged
	// the write. PostgreSQL still checks the original scope and live proof.
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	completed, err := repository.FinishFindingFixDraft(finish, identity, findingID, attempt.ID, lease, receipt)
	if err != nil {
		return FindingFixAttempt{}, err
	}
	switch {
	case deliveryErr == nil || errors.Is(deliveryErr, fixplan.ErrDraftNotPresent):
		return completed, nil
	case errors.Is(deliveryErr, fixplan.ErrStale), errors.Is(deliveryErr, fixplan.ErrDraftConflict):
		return FindingFixAttempt{}, ErrRepositoryConflict
	case errors.Is(deliveryErr, fixplan.ErrWriterUnavailable):
		return FindingFixAttempt{}, ErrRepositoryAuthorization
	default:
		return FindingFixAttempt{}, ErrRepositoryUnavailable
	}
}

func (repository *PostgresRepository) ClaimFindingFixDraft(ctx context.Context, identity RequestIdentity, findingID, attempt, lease string) (*fixDraftClaim, error) {
	args, err := findingFixArgs(ctx, identity, findingID, "submitFindingFix")
	if err != nil {
		return nil, err
	}
	raw, err := repository.database.QueryJSON(ctx, currentFixClaimSQL, append(args, attempt, lease)...)
	if err != nil {
		return nil, findingFixDBError(err)
	}
	if string(raw) == "null" {
		return nil, nil
	}
	var claim fixDraftClaim
	if decodeStrictRisk(raw, &claim) != nil || claim.Proposal.FindingID != findingID || claim.Proposal.Validate() != nil ||
		claim.Proposal.Source == nil || claim.RepositoryID != claim.Proposal.Source.Source.RepositoryID ||
		!validFixSelection(claim.Selection) || len(claim.Eligible) == 0 || len(claim.Eligible) > 32 ||
		claim.Installation < 1 || claim.GitHubRepo < 1 || claim.Generation < 1 {
		return nil, ErrRepositoryUnavailable
	}
	if claim.Recorded != nil && (claim.Proposal.Category != fixplan.Code || !fixReceiptPattern.MatchString(claim.Recorded.PullRequestURL) ||
		!validFixSelection(fixplan.Selection{OccurrenceIDs: claim.Recorded.OccurrenceIDs})) {
		return nil, ErrRepositoryUnavailable
	}
	return &claim, nil
}

func (repository *PostgresRepository) FinishFindingFixDraft(ctx context.Context, identity RequestIdentity, findingID, attempt, lease string, receipt *string) (FindingFixAttempt, error) {
	args, err := findingFixArgs(ctx, identity, findingID, "submitFindingFix")
	if err != nil {
		return FindingFixAttempt{}, err
	}
	if !validProductID(attempt) || !validProductID(lease) || receipt != nil && !fixReceiptPattern.MatchString(*receipt) {
		return FindingFixAttempt{}, ErrRepositoryOperation
	}
	var binding any
	if receipt != nil {
		binding = *receipt
	}
	raw, err := repository.database.QueryJSON(ctx, currentFixFinishSQL, append(args, attempt, lease, binding)...)
	return decodeFixAttempt(raw, err, findingID)
}
