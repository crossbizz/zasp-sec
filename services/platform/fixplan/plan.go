// Package fixplan validates exact, revision-bound proposals from qualified
// remediation producers. Preview and delivery use the same selected edits.
package fixplan

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	Dependencies = "dependencies"
	Code         = "code"
	Containers   = "containers"
	Cloud        = "cloud"

	maxTargets    = 32
	maxPatchLines = 120
	maxFileBytes  = 1 << 20
)

var (
	ErrInvalid = errors.New("invalid fix proposal")
	ErrStale   = errors.New("fix target changed since review")

	productID   = regexp.MustCompile(`^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	revisionID  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	digestID    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	accountID   = regexp.MustCompile(`^[0-9]{12}$`)
	candidateID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

type Source struct {
	RepositoryID string `json:"repository_id"`
	Revision     string `json:"revision"`
}

// Edit records a reviewed range in a particular source file. StartLine is
// one-based. BeforeDigest names the complete file used to produce the edit.
type Edit struct {
	Path         string   `json:"path"`
	StartLine    int      `json:"start_line"`
	BeforeDigest string   `json:"before_digest"`
	Before       []string `json:"before"`
	After        []string `json:"after"`
}

type Target struct {
	OccurrenceID string `json:"occurrence_id"`
	Edits        []Edit `json:"edits"`
}

type SourceProposal struct {
	Source     Source   `json:"source"`
	Targets    []Target `json:"targets"`
	Validation string   `json:"validation"`
}

type DependencyChange struct {
	Package     string   `json:"package"`
	Advisory    string   `json:"advisory"`
	Current     string   `json:"current"`
	Replacement string   `json:"replacement"`
	Transitive  []string `json:"transitive_changes"`
}

type ContainerCandidate struct {
	ID            string `json:"id"`
	Label         string `json:"label"`
	Replacement   string `json:"replacement_digest"`
	Fixed         int    `json:"fixed"`
	Remaining     int    `json:"remaining"`
	Introduced    int    `json:"introduced"`
	Compatibility string `json:"compatibility"`
	Edit          Edit   `json:"edit"`
}

type ContainerChange struct {
	Current         string               `json:"current_digest"`
	OccurrenceID    string               `json:"occurrence_id"`
	SourceBindingID string               `json:"source_binding_id"`
	Candidates      []ContainerCandidate `json:"candidates"`
}

type CloudPlan struct {
	OccurrenceID string `json:"occurrence_id"`
	AccountID    string `json:"account_id"`
	ResourceID   string `json:"resource_id"`
	Revision     string `json:"revision"`
	CurrentState string `json:"current_state"`
	DesiredState string `json:"desired_state"`
	Rollback     string `json:"rollback"`
	ReadBack     string `json:"read_back"`
}

// CloudAmendment revises review instructions while keeping the observed
// provider scope and intended state fixed.
type CloudAmendment struct {
	Rollback string `json:"rollback"`
	ReadBack string `json:"read_back"`
}

func (p CloudAmendment) Valid() bool {
	return boundedText(p.Rollback, 512) && boundedText(p.ReadBack, 512)
}

type Proposal struct {
	ID         string            `json:"id"`
	FindingID  string            `json:"finding_id"`
	Category   string            `json:"category"`
	Version    int64             `json:"version"`
	Confidence string            `json:"confidence"`
	Reason     string            `json:"reason"`
	Source     *SourceProposal   `json:"source,omitempty"`
	Dependency *DependencyChange `json:"dependency,omitempty"`
	Container  *ContainerChange  `json:"container,omitempty"`
	Cloud      *CloudPlan        `json:"cloud,omitempty"`
}

type Selection struct {
	OccurrenceIDs []string `json:"occurrence_ids"`
	CandidateID   string   `json:"candidate_id,omitempty"`
}

type Preview struct {
	FindingID  string     `json:"finding_id"`
	ProposalID string     `json:"proposal_id"`
	Category   string     `json:"category"`
	Version    int64      `json:"version"`
	Revision   string     `json:"revision"`
	Selection  Selection  `json:"selection"`
	Edits      []Edit     `json:"edits"`
	CloudPlan  *CloudPlan `json:"cloud_plan,omitempty"`
}

func (p Proposal) Validate() error {
	if !productID.MatchString(p.ID) || !productID.MatchString(p.FindingID) || p.Version < 1 || p.Version > 1_000_000 ||
		!boundedText(p.Reason, 1024) || !slices.Contains([]string{"high", "moderate", "owner_review"}, p.Confidence) {
		return ErrInvalid
	}
	if p.Source != nil && !validSourceProposal(*p.Source) {
		return ErrInvalid
	}
	switch p.Category {
	case Code:
		if p.Source != nil && p.Dependency == nil && p.Container == nil && p.Cloud == nil && allHaveEdits(p.Source.Targets) {
			return nil
		}
	case Dependencies:
		if p.Source != nil && p.Dependency != nil && p.Container == nil && p.Cloud == nil && validDependency(*p.Dependency, p.Source.Targets) {
			return nil
		}
	case Containers:
		if p.Source != nil && p.Dependency == nil && p.Container != nil && p.Cloud == nil && validContainer(*p.Container, p.Source.Targets) {
			return nil
		}
	case Cloud:
		if p.Dependency == nil && p.Container == nil && p.Cloud != nil && p.Cloud.Valid() &&
			(p.Source == nil || allHaveEdits(p.Source.Targets)) {
			return nil
		}
	}
	return ErrInvalid
}

func validSourceProposal(p SourceProposal) bool {
	if !productID.MatchString(p.Source.RepositoryID) || !revisionID.MatchString(p.Source.Revision) ||
		!boundedText(p.Validation, 1024) || len(p.Targets) < 1 || len(p.Targets) > maxTargets {
		return false
	}
	seen := make(map[string]bool, len(p.Targets))
	totalEdits := 0
	for _, target := range p.Targets {
		if !productID.MatchString(target.OccurrenceID) || seen[target.OccurrenceID] || len(target.Edits) > maxTargets {
			return false
		}
		seen[target.OccurrenceID] = true
		totalEdits += len(target.Edits)
		if totalEdits > maxTargets {
			return false
		}
		for _, edit := range target.Edits {
			if !validEdit(edit) {
				return false
			}
		}
	}
	return true
}

func allHaveEdits(targets []Target) bool {
	return !slices.ContainsFunc(targets, func(target Target) bool { return len(target.Edits) == 0 })
}

func validEdit(e Edit) bool {
	if !validFilePath(e.Path) || !digestID.MatchString(e.BeforeDigest) || e.StartLine < 1 || e.StartLine > maxFileBytes ||
		e.Before == nil || e.After == nil || len(e.Before) < 1 || len(e.Before)+len(e.After) > maxPatchLines || slices.Equal(e.Before, e.After) {
		return false
	}
	for _, lines := range [][]string{e.Before, e.After} {
		for _, line := range lines {
			if !utf8.ValidString(line) || len(line) > 2048 || strings.IndexFunc(line, func(c rune) bool { return unicode.IsControl(c) && c != '\t' }) >= 0 {
				return false
			}
		}
	}
	return true
}

func validFilePath(value string) bool {
	if len(value) == 0 || len(value) > 512 || path.Clean(value) != value || strings.HasPrefix(value, "/") ||
		strings.ContainsAny(value, "\\:") || !utf8.ValidString(value) || strings.IndexFunc(value, unicode.IsControl) >= 0 {
		return false
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == "." || segment == ".." || strings.TrimSpace(segment) != segment ||
			strings.EqualFold(segment, ".git") || strings.EqualFold(segment, ".github") {
			return false
		}
	}
	return true
}

func boundedText(value string, limit int) bool {
	return len(value) > 0 && len(value) <= limit && utf8.ValidString(value) &&
		strings.TrimSpace(value) == value && strings.IndexFunc(value, unicode.IsControl) < 0
}

func (p CloudPlan) Valid() bool {
	if !productID.MatchString(p.OccurrenceID) || !accountID.MatchString(p.AccountID) || !digestID.MatchString(p.Revision) {
		return false
	}
	for _, value := range []string{p.ResourceID, p.CurrentState, p.DesiredState, p.Rollback, p.ReadBack} {
		if !boundedText(value, 512) {
			return false
		}
	}
	return p.CurrentState != p.DesiredState
}

func validContainer(c ContainerChange, targets []Target) bool {
	if !digestID.MatchString(c.Current) || !productID.MatchString(c.SourceBindingID) ||
		len(targets) != 1 || len(targets[0].Edits) != 0 || targets[0].OccurrenceID != c.OccurrenceID ||
		len(c.Candidates) < 1 || len(c.Candidates) > 8 {
		return false
	}
	ids, digests := make(map[string]bool), make(map[string]bool)
	for _, candidate := range c.Candidates {
		if !candidateID.MatchString(candidate.ID) || ids[candidate.ID] || !digestID.MatchString(candidate.Replacement) ||
			candidate.Replacement == c.Current || digests[candidate.Replacement] ||
			!boundedText(candidate.Label, 128) || !boundedText(candidate.Compatibility, 512) ||
			candidate.Fixed < 1 || candidate.Remaining < 0 || candidate.Introduced < 0 ||
			!validContainerEdit(candidate.Edit, c.Current, candidate.Replacement) {
			return false
		}
		ids[candidate.ID], digests[candidate.Replacement] = true, true
	}
	baseline := c.Candidates[0].Edit
	return !slices.ContainsFunc(c.Candidates, func(current ContainerCandidate) bool {
		edit := current.Edit
		return edit.Path != baseline.Path || edit.StartLine != baseline.StartLine || edit.BeforeDigest != baseline.BeforeDigest || !slices.Equal(edit.Before, baseline.Before)
	})
}

func validContainerEdit(e Edit, before, after string) bool {
	if !validEdit(e) || len(e.Before) != 1 || len(e.After) != 1 || !strings.EqualFold(path.Base(e.Path), "Dockerfile") {
		return false
	}
	prior, next := strings.Fields(e.Before[0]), strings.Fields(e.After[0])
	return len(prior) == 2 && len(next) == 2 && strings.EqualFold(prior[0], "FROM") && strings.EqualFold(next[0], "FROM") &&
		strings.HasSuffix(prior[1], "@"+before) && strings.HasSuffix(next[1], "@"+after)
}

// Select returns the deterministic preview. Eligibility supplied by the
// caller comes from the current finding and must be rechecked before dispatch.
func Select(p Proposal, selection Selection, eligible map[string]bool) (Preview, error) {
	if err := p.Validate(); err != nil {
		return Preview{}, err
	}
	if len(selection.OccurrenceIDs) == 0 || len(selection.OccurrenceIDs) > maxTargets ||
		p.Category != Containers && selection.CandidateID != "" {
		return Preview{}, ErrInvalid
	}
	result := Preview{FindingID: p.FindingID, ProposalID: p.ID, Category: p.Category, Version: p.Version,
		Selection: Selection{OccurrenceIDs: slices.Clone(selection.OccurrenceIDs), CandidateID: selection.CandidateID}, Edits: []Edit{}}
	slices.Sort(result.Selection.OccurrenceIDs)
	for index, id := range result.Selection.OccurrenceIDs {
		if !productID.MatchString(id) || index > 0 && result.Selection.OccurrenceIDs[index-1] == id {
			return Preview{}, ErrInvalid
		}
		if !eligible[id] {
			return Preview{}, ErrStale
		}
	}
	if p.Source == nil {
		if len(result.Selection.OccurrenceIDs) != 1 || result.Selection.OccurrenceIDs[0] != p.Cloud.OccurrenceID {
			return Preview{}, ErrInvalid
		}
		result.Revision = p.Cloud.Revision
		plan := *p.Cloud
		result.CloudPlan = &plan
		return result, nil
	}
	result.Revision = p.Source.Source.Revision
	for _, id := range result.Selection.OccurrenceIDs {
		target := slices.IndexFunc(p.Source.Targets, func(t Target) bool { return t.OccurrenceID == id })
		if target < 0 {
			return Preview{}, ErrInvalid
		}
		result.Edits = append(result.Edits, p.Source.Targets[target].Edits...)
	}
	if p.Container != nil {
		candidate := slices.IndexFunc(p.Container.Candidates, func(c ContainerCandidate) bool { return c.ID == selection.CandidateID })
		if candidate < 0 {
			return Preview{}, ErrInvalid
		}
		result.Edits = append(result.Edits, p.Container.Candidates[candidate].Edit)
	}
	slices.SortFunc(result.Edits, func(a, b Edit) int {
		if byPath := strings.Compare(a.Path, b.Path); byPath != 0 {
			return byPath
		}
		return a.StartLine - b.StartLine
	})
	for i := 1; i < len(result.Edits); i++ {
		a, b := result.Edits[i-1], result.Edits[i]
		if a.Path == b.Path && (a.BeforeDigest != b.BeforeDigest || a.StartLine+len(a.Before) > b.StartLine) {
			return Preview{}, ErrInvalid
		}
	}
	return result, nil
}

// Apply replaces only the selected, reviewed ranges of a file. It verifies
// the complete original before editing, even when an unchanged range matches.
func Apply(original []byte, edits []Edit) ([]byte, error) {
	if len(edits) == 0 || len(edits) > maxTargets || len(original) > maxFileBytes ||
		!utf8.Valid(original) || strings.ContainsRune(string(original), '\r') {
		return nil, ErrInvalid
	}
	digest := sha256.Sum256(original)
	beforeDigest := "sha256:" + hex.EncodeToString(digest[:])
	lines := strings.Split(string(original), "\n")
	offset := 0
	result := make([]string, 0, len(lines))
	for _, edit := range edits {
		if !validEdit(edit) || edit.Path != edits[0].Path {
			return nil, ErrInvalid
		}
		start := edit.StartLine - 1
		end := start + len(edit.Before)
		if edit.BeforeDigest != beforeDigest || start < offset || end > len(lines) || !slices.Equal(lines[start:end], edit.Before) {
			return nil, ErrStale
		}
		result = append(result, lines[offset:start]...)
		result = append(result, edit.After...)
		offset = end
	}
	result = append(result, lines[offset:]...)
	content := strings.Join(result, "\n")
	if len(content) > maxFileBytes {
		return nil, ErrInvalid
	}
	return []byte(content), nil
}
