package fixplan

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func id(n int) string {
	return fmt.Sprintf("pid_10000000-0000-4000-8000-%012d", n)
}

func edit(file, original string, line int, before, after []string) Edit {
	sum := sha256.Sum256([]byte(original))
	return Edit{Path: file, BeforeDigest: fmt.Sprintf("sha256:%x", sum), StartLine: line, Before: before, After: after}
}

func source() *SourceProposal {
	return &SourceProposal{Source: Source{RepositoryID: id(3), Revision: strings.Repeat("a", 40)}, Validation: "Rerun the source checks"}
}

func TestT_F14SelectiveCodeEdits(t *testing.T) {
	first := "package example\nlogEvent(name, email)\n"
	second := "package example\nlogEvent(opened, email)\n"
	proposal := Proposal{ID: id(1), FindingID: id(2), Category: Code, Version: 1, Confidence: "high", Reason: "Remove personal data from diagnostic logs", Source: source()}
	proposal.Source.Targets = []Target{
		{OccurrenceID: id(4), Edits: []Edit{edit("src/contact.ts", first, 2, []string{"logEvent(name, email)"}, []string{"logEvent(name)"})}},
		{OccurrenceID: id(5), Edits: []Edit{edit("src/profile.ts", second, 2, []string{"logEvent(opened, email)"}, []string{"logEvent(opened)"})}},
	}
	eligible := map[string]bool{id(4): true, id(5): true}
	preview, err := Select(proposal, Selection{OccurrenceIDs: []string{id(4)}}, eligible)
	if err != nil || len(preview.Edits) != 1 || preview.Edits[0].Path != "src/contact.ts" || preview.Revision != proposal.Source.Source.Revision {
		t.Fatalf("selected preview = %#v, %v", preview, err)
	}
	result, err := Apply([]byte(first), preview.Edits)
	if err != nil || string(result) != "package example\nlogEvent(name)\n" {
		t.Fatalf("selected edit = %q, %v", result, err)
	}
	if _, err = Apply([]byte(second), preview.Edits); !errors.Is(err, ErrStale) {
		t.Fatalf("other file got selected edit = %v", err)
	}
	delete(eligible, id(5))
	if _, err = Select(proposal, Selection{OccurrenceIDs: []string{id(4), id(5)}}, eligible); !errors.Is(err, ErrStale) {
		t.Fatalf("new exception did not invalidate selection = %v", err)
	}
	if _, err = Apply([]byte(first+"unreviewed\n"), preview.Edits); !errors.Is(err, ErrStale) {
		t.Fatalf("changed full source digest accepted = %v", err)
	}
}

func TestT_F15BaseImageReview(t *testing.T) {
	before := "sha256:" + strings.Repeat("a", 64)
	patch := "sha256:" + strings.Repeat("b", 64)
	minor := "sha256:" + strings.Repeat("c", 64)
	baseline := "FROM example/image@" + before
	proposal := Proposal{ID: id(1), FindingID: id(2), Category: Containers, Version: 1, Confidence: "high", Reason: "Compare assessed replacement images", Source: source()}
	proposal.Source.Targets = []Target{{OccurrenceID: id(4)}}
	proposal.Container = &ContainerChange{Current: before, OccurrenceID: id(4), SourceBindingID: id(6), Candidates: []ContainerCandidate{
		{ID: "patch", Label: "Patch", Replacement: patch, Fixed: 4, Remaining: 1, Compatibility: "Same runtime family", Edit: edit("Dockerfile", baseline+"\n", 1, []string{baseline}, []string{"FROM example/image@" + patch})},
		{ID: "minor", Label: "Minor", Replacement: minor, Fixed: 5, Introduced: 1, Compatibility: "Compatibility checks required", Edit: edit("Dockerfile", baseline+"\n", 1, []string{baseline}, []string{"FROM example/image@" + minor})},
	}}
	for _, candidate := range proposal.Container.Candidates {
		preview, err := Select(proposal, Selection{OccurrenceIDs: []string{id(4)}, CandidateID: candidate.ID}, map[string]bool{id(4): true})
		if err != nil || !reflect.DeepEqual(preview.Edits, []Edit{candidate.Edit}) {
			t.Fatalf("candidate %s = %#v, %v", candidate.ID, preview, err)
		}
	}
	proposal.Container.SourceBindingID = ""
	if err := proposal.Validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing source binding = %v", err)
	}
}

func TestT_F16CloudReviewHasExactProviderScopeAndNoEdits(t *testing.T) {
	plan := CloudPlan{OccurrenceID: id(4), AccountID: "123456789012", ResourceID: "billing-worker-role", Revision: "sha256:" + strings.Repeat("a", 64),
		CurrentState: "Named attachment exists", DesiredState: "Named attachment removed", Rollback: "Reattach the named policy", ReadBack: "Read the managed policy attachment scope"}
	proposal := Proposal{ID: id(1), FindingID: id(2), Category: Cloud, Version: 1, Confidence: "owner_review", Reason: "Review the planned change", Cloud: &plan}
	allowed := map[string]bool{id(4): true, id(5): true}
	preview, err := Select(proposal, Selection{OccurrenceIDs: []string{id(4)}}, allowed)
	if err != nil || len(preview.Edits) != 0 || preview.Revision != plan.Revision {
		t.Fatalf("owner review = %#v, %v", preview, err)
	}
	if _, err = Select(proposal, Selection{OccurrenceIDs: []string{id(5)}}, allowed); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unrelated Cloud occurrence accepted: %v", err)
	}
}

func TestT_F12PinnedNPMPatchPreservesOtherManifestAndLockEntries(t *testing.T) {
	manifest := func(v string) []byte {
		return []byte(fmt.Sprintf(`{"dependencies":{"request-kit":%q},"scripts":{"test":"node test.js"}}`, v))
	}
	lockfile := func(v string) []byte {
		return []byte(fmt.Sprintf(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"request-kit":%q}},"node_modules/request-kit":{"version":%q,"resolved":"https://registry.npmjs.org/request-kit/-/request-kit-%s.tgz","integrity":"sha512-%s=="}}}`, v, v, v, strings.Repeat("a", 86)))
	}
	change := DependencyChange{Package: "request-kit", Advisory: "ZADV-026", Current: "2.4.1", Replacement: "2.4.2", Transitive: []string{}}
	if err := VerifyNPMFiles(change, manifest("2.4.1"), manifest("2.4.2"), lockfile("2.4.1"), lockfile("2.4.2")); err != nil {
		t.Fatal(err)
	}
	invalid := strings.Replace(string(manifest("2.4.2")), "node test.js", "node other.js", 1)
	if err := VerifyNPMFiles(change, manifest("2.4.1"), []byte(invalid), lockfile("2.4.1"), lockfile("2.4.2")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unrelated manifest edit = %v", err)
	}
	change.Replacement = "3.0.0"
	if err := VerifyNPMFiles(change, manifest("2.4.1"), manifest("3.0.0"), lockfile("2.4.1"), lockfile("3.0.0")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("major bump = %v", err)
	}
}
