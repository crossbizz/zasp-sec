package fixplan

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type draftFixture struct {
	calls     []DraftChange
	original  map[string][]byte
	current   string
	draft     DraftLookup
	available bool
	lostOnce  bool
}

func (f *draftFixture) CurrentRevision(_ context.Context, grant WriterGrant) (string, error) {
	if !f.available || grant.InstallationID != 19 {
		return "", ErrWriterUnavailable
	}
	return f.current, nil
}

func (f *draftFixture) Find(context.Context, WriterGrant, string) (DraftLookup, error) {
	return f.draft, nil
}

func (f *draftFixture) ReadFile(_ context.Context, _ WriterGrant, revision, file string) ([]byte, error) {
	if !revisionID.MatchString(revision) {
		return nil, ErrStale
	}
	return f.original[file], nil
}

func (f *draftFixture) Reconcile(_ context.Context, grant WriterGrant, change DraftChange) (DraftLookup, error) {
	if !f.available || grant.InstallationID != 19 || grant.Generation != 3 {
		return DraftLookup{}, ErrWriterUnavailable
	}
	if change.BaseRevision != f.current || f.draft.DraftHead != change.ExpectedHead ||
		f.draft.PullRequestID != change.ExistingPR {
		return DraftLookup{}, ErrDraftConflict
	}
	f.calls = append(f.calls, change)
	f.draft = DraftLookup{PullRequestID: 218, PullRequestURL: "https://github.com/fixture/selected/pull/218", BaseRevision: change.BaseRevision,
		DraftHead: strings.Repeat("b", 40), AppliedOccurrences: change.OccurrenceIDs, CandidateID: change.CandidateID}
	if f.lostOnce {
		f.lostOnce = false
		return DraftLookup{}, context.DeadlineExceeded
	}
	return f.draft, nil
}

func draftGrant(t *testing.T) WriterGrant {
	t.Helper()
	org, _ := domain.ParseProductID(id(10))
	workspace, _ := domain.ParseProductID(id(11))
	environment, _ := domain.ParseProductID(id(12))
	scope, err := domain.NewScope(org, workspace, environment)
	if err != nil {
		t.Fatal(err)
	}
	return WriterGrant{Scope: scope, RepositoryID: id(3), GitHubRepositoryID: 31, InstallationID: 19, Generation: 3}
}

func TestT_F11T_F14DraftRecoveryAndExplicitAddition(t *testing.T) {
	first, second := "log(first, email);\n", "log(second, email);\n"
	proposal := Proposal{ID: id(1), FindingID: id(2), Category: Code, Version: 1, Confidence: "high", Reason: "Reduce sensitive logs", Source: source()}
	proposal.Source.Targets = []Target{
		{OccurrenceID: id(4), Edits: []Edit{edit("src/first.ts", first, 1, []string{strings.TrimSpace(first)}, []string{"log(first);"})}},
		{OccurrenceID: id(5), Edits: []Edit{edit("src/second.ts", second, 1, []string{strings.TrimSpace(second)}, []string{"log(second);"})}},
	}
	fixture := &draftFixture{original: map[string][]byte{"src/first.ts": []byte(first), "src/second.ts": []byte(second)}, current: proposal.Source.Source.Revision, available: true, lostOnce: true}
	grant := draftGrant(t)
	eligible := map[string]bool{id(4): true, id(5): true}
	selected := Selection{OccurrenceIDs: []string{id(4)}}
	if _, err := DeliverDraft(context.Background(), fixture, grant, proposal, selected, eligible, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("lost receipt fixture = %v", err)
	}
	receipt, err := DeliverDraft(context.Background(), fixture, grant, proposal, selected, eligible, nil)
	if err != nil || receipt.PullRequestID != 218 || len(fixture.calls) != 1 ||
		len(fixture.calls[0].Files) != 1 || fixture.calls[0].Files[0].Path != "src/first.ts" {
		t.Fatalf("duplicate request or unselected writes = %#v, %v, %#v", receipt, err, fixture.calls)
	}
	delete(eligible, id(5))
	if _, err = DeliverDraft(context.Background(), fixture, grant, proposal, Selection{OccurrenceIDs: []string{id(5)}}, eligible, nil); !errors.Is(err, ErrStale) || len(fixture.calls) != 1 {
		t.Fatalf("excluded occurrence dispatched: %v", err)
	}
	eligible[id(5)] = true
	recorded := &RecordedDraft{PullRequestURL: receipt.PullRequestURL, OccurrenceIDs: selected.OccurrenceIDs}
	receipt, err = DeliverDraft(context.Background(), fixture, grant, proposal, Selection{OccurrenceIDs: []string{id(5)}}, eligible, recorded)
	if err != nil || receipt.PullRequestID != 218 || len(fixture.calls) != 2 ||
		!reflect.DeepEqual(fixture.calls[1].OccurrenceIDs, []string{id(4), id(5)}) || fixture.calls[1].ExistingPR != 218 ||
		fixture.calls[1].ExistingPRURL != recorded.PullRequestURL {
		t.Fatalf("addition did not reuse the draft: %#v, %v", receipt, err)
	}
	fixture.available = false
	if _, err = DeliverDraft(context.Background(), fixture, grant, proposal, selected, eligible, nil); !errors.Is(err, ErrWriterUnavailable) || len(fixture.calls) != 2 {
		t.Fatalf("revoked grant reused provider access: %v", err)
	}
}
