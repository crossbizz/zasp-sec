package fixplan

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

var (
	ErrWriterUnavailable = errors.New("separate fix writer grant is unavailable")
	ErrDraftConflict     = errors.New("fix draft no longer matches the reviewed source")
	ErrDraftNotPresent   = errors.New("no matching fix draft to recover")
)

// WriterGrant is obtained from the separately installed Fix app. Generation
// is a revocable local lease fence, while the two numeric IDs are GitHub's.
type WriterGrant struct {
	Scope              domain.Scope
	RepositoryID       string
	GitHubRepositoryID int64
	InstallationID     int64
	Generation         int64
}

type DraftLookup struct {
	PullRequestID      int64
	PullRequestURL     string
	BaseRevision       string
	DraftHead          string
	AppliedOccurrences []string
	CandidateID        string
	Closed             bool
}

type DraftFile struct {
	Path    string
	Content []byte
}

type RecordedDraft struct {
	PullRequestURL string   `json:"pull_request_url"`
	OccurrenceIDs  []string `json:"occurrence_ids"`
}

// DraftProvider must use a dedicated Fix credential limited to Grant, perform
// provider read-back, and implement atomic non-force branch updates. Find
// includes merged and closed requests and validates the reserved branch's
// lineage and retained metadata before returning a result.
type DraftProvider interface {
	CurrentRevision(context.Context, WriterGrant) (string, error)
	Find(context.Context, WriterGrant, string) (DraftLookup, error)
	ReadFile(context.Context, WriterGrant, string, string) ([]byte, error)
	Reconcile(context.Context, WriterGrant, DraftChange) (DraftLookup, error)
}

type DraftChange struct {
	Branch        string
	BaseRevision  string
	ExpectedHead  string
	ExistingPR    int64
	ExistingPRURL string
	OccurrenceIDs []string
	CandidateID   string
	Files         []DraftFile
}

// DeliverDraft uses a stable branch per proposal, validates the exact reviewed
// patch, and reuses an existing draft even after a lost provider response.
// Calling with a superset can add explicitly reviewed files to a compatible
// open draft. Unrelated or unrecorded branch changes are refused.
func DeliverDraft(ctx context.Context, provider DraftProvider, grant WriterGrant, proposal Proposal, selection Selection, eligible map[string]bool, recorded *RecordedDraft) (DraftLookup, error) {
	return deliverDraft(ctx, provider, grant, proposal, selection, eligible, recorded, false)
}

// RecoverDraft verifies the receipt of an existing draft during a write pause.
func RecoverDraft(ctx context.Context, provider DraftProvider, grant WriterGrant, proposal Proposal, selection Selection, eligible map[string]bool, recorded *RecordedDraft) (DraftLookup, error) {
	return deliverDraft(ctx, provider, grant, proposal, selection, eligible, recorded, true)
}

func deliverDraft(ctx context.Context, provider DraftProvider, grant WriterGrant, proposal Proposal, selection Selection, eligible map[string]bool, recorded *RecordedDraft, recoverOnly bool) (DraftLookup, error) {
	if ctx == nil || provider == nil || ctx.Err() != nil || grant.Scope.Validate() != nil ||
		grant.GitHubRepositoryID < 1 || grant.InstallationID < 1 || grant.Generation < 1 ||
		proposal.Source == nil || proposal.Category == Cloud || grant.RepositoryID != proposal.Source.Source.RepositoryID {
		return DraftLookup{}, ErrWriterUnavailable
	}
	preview, err := Select(proposal, selection, eligible)
	if err != nil {
		return DraftLookup{}, err
	}
	branch := "zasp/fix/" + strings.TrimPrefix(proposal.ID, "pid_")
	var base string
	if !recoverOnly {
		base, err = provider.CurrentRevision(ctx, grant)
		if err != nil {
			return DraftLookup{}, err
		}
	}
	draft, err := provider.Find(ctx, grant, branch)
	if err != nil {
		return DraftLookup{}, err
	}
	var expectedURL string
	if recorded != nil {
		expectedURL = recorded.PullRequestURL
		if draft.PullRequestID < 1 || draft.PullRequestURL != expectedURL || !strings.HasSuffix(expectedURL, "/pull/"+strconv.FormatInt(draft.PullRequestID, 10)) ||
			!allSelectedInDraft(recorded.OccurrenceIDs, draft.AppliedOccurrences) {
			return DraftLookup{}, ErrDraftConflict
		}
	}
	if draft.PullRequestID < 0 || draft.PullRequestID == 0 && (draft.Closed || len(draft.AppliedOccurrences) > 0 && draft.DraftHead == "") ||
		draft.DraftHead != "" && (!revisionID.MatchString(draft.DraftHead) || draft.BaseRevision != preview.Revision || draft.CandidateID != selection.CandidateID) ||
		draft.PullRequestID > 0 && (draft.DraftHead == "" || len(draft.AppliedOccurrences) == 0) {
		return DraftLookup{}, ErrDraftConflict
	}
	if draft.PullRequestID > 0 && allSelectedInDraft(preview.Selection.OccurrenceIDs, draft.AppliedOccurrences) {
		return draft, nil
	}
	if recoverOnly {
		return DraftLookup{}, ErrDraftNotPresent
	}
	if draft.Closed || base != preview.Revision {
		return DraftLookup{}, ErrStale
	}
	// Keep successful work when the next ordered request adds a location.
	// Rebuild the selected contents from the same immutable source revision.
	selected := slices.Clone(preview.Selection.OccurrenceIDs)
	selected = append(selected, draft.AppliedOccurrences...)
	slices.Sort(selected)
	selected = slices.Compact(selected)
	preview, err = Select(proposal, Selection{OccurrenceIDs: selected, CandidateID: selection.CandidateID}, eligible)
	if err != nil {
		return DraftLookup{}, err
	}
	files, originals, err := prepareFiles(ctx, provider, grant, preview)
	if err != nil {
		return DraftLookup{}, err
	}
	if proposal.Dependency != nil {
		var manifest, lock DraftFile
		for _, file := range files {
			if file.Path == "package.json" || strings.HasSuffix(file.Path, "/package.json") {
				manifest = file
			} else {
				lock = file
			}
		}
		if err := VerifyNPMFiles(*proposal.Dependency, originals[manifest.Path], manifest.Content, originals[lock.Path], lock.Content); err != nil {
			return DraftLookup{}, err
		}
	}
	// The provider repeats its separate writer authority lookup and exact
	// base/head comparison inside Reconcile, immediately before mutation.
	result, err := provider.Reconcile(ctx, grant, DraftChange{
		Branch: branch, BaseRevision: preview.Revision, ExpectedHead: draft.DraftHead, ExistingPR: draft.PullRequestID,
		ExistingPRURL: expectedURL, OccurrenceIDs: selected, CandidateID: selection.CandidateID, Files: files,
	})
	if err != nil {
		return DraftLookup{}, err
	}
	if result.PullRequestID < 1 || draft.PullRequestID > 0 && result.PullRequestID != draft.PullRequestID ||
		expectedURL != "" && result.PullRequestURL != expectedURL ||
		result.BaseRevision != preview.Revision || !revisionID.MatchString(result.DraftHead) ||
		result.CandidateID != selection.CandidateID || result.Closed || !slices.Equal(result.AppliedOccurrences, selected) {
		return DraftLookup{}, ErrDraftConflict
	}
	return result, nil
}

func allSelectedInDraft(selected, applied []string) bool {
	return !slices.ContainsFunc(selected, func(id string) bool { return !slices.Contains(applied, id) })
}

func prepareFiles(ctx context.Context, provider DraftProvider, grant WriterGrant, preview Preview) ([]DraftFile, map[string][]byte, error) {
	files := make([]DraftFile, 0, len(preview.Edits))
	originals := make(map[string][]byte)
	for i := 0; i < len(preview.Edits); {
		name := preview.Edits[i].Path
		end := i + 1
		for end < len(preview.Edits) && preview.Edits[end].Path == name {
			end++
		}
		content, err := provider.ReadFile(ctx, grant, preview.Revision, name)
		if err != nil {
			return nil, nil, err
		}
		modified, err := Apply(content, preview.Edits[i:end])
		if err != nil {
			return nil, nil, err
		}
		originals[name] = content
		files = append(files, DraftFile{Path: name, Content: modified})
		i = end
	}
	return files, originals, nil
}
