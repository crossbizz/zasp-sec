package githubdiscovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"

	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

// PinnedNPMAdvisories contains exact affected npm versions from one approved
// advisory snapshot. Package names stay inside the assessment worker.
type PinnedNPMAdvisories struct {
	digest  string
	rows    map[NPMIdentity][]NPMAdvisoryMatch
	patches map[npmPatchKey]fixplan.NPMResolutionPair
}

type npmPatchKey struct {
	name, version, advisory string
}

func (snapshot *PinnedNPMAdvisories) Digest() string {
	if snapshot == nil {
		return ""
	}
	return snapshot.digest
}

func LoadNPMAdvisorySnapshot(source io.Reader, expectedSHA256 string) (*PinnedNPMAdvisories, error) {
	const maximum = 16 << 20
	if source == nil || len(expectedSHA256) != 64 {
		return nil, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(source, maximum+1))
	if err != nil || len(raw) > maximum {
		return nil, ErrInvalid
	}
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != expectedSHA256 {
		return nil, ErrProvider
	}
	var snapshot struct {
		Format  string                      `json:"format"`
		Matches []NPMAdvisoryMatch          `json:"matches"`
		Patches []fixplan.NPMResolutionPair `json:"patches"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&snapshot) != nil || decoder.Decode(new(any)) != io.EOF || snapshot.Matches == nil || len(snapshot.Matches) > 200_000 ||
		snapshot.Format != "zasp-npm-advisories-1" && snapshot.Format != "zasp-npm-advisories-2" ||
		snapshot.Format == "zasp-npm-advisories-1" && snapshot.Patches != nil || len(snapshot.Patches) > 10_000 {
		return nil, ErrProvider
	}
	compiled := &PinnedNPMAdvisories{digest: "sha256:" + expectedSHA256, rows: make(map[NPMIdentity][]NPMAdvisoryMatch), patches: make(map[npmPatchKey]fixplan.NPMResolutionPair)}
	for _, row := range snapshot.Matches {
		if len(row.Name) > 214 || !npmPackageName.MatchString(row.Name) || !validNPMVersion(row.Version) || !validNPMAdvisoryMatch(row) {
			return nil, ErrProvider
		}
		compiled.rows[row.NPMIdentity] = append(compiled.rows[row.NPMIdentity], row)
	}
	for _, patch := range snapshot.Patches {
		key := npmPatchKey{patch.Package, patch.Current, patch.Advisory}
		if _, duplicate := compiled.patches[key]; duplicate || !patch.Valid() || !compiled.qualifiedPatch(patch) {
			return nil, ErrProvider
		}
		compiled.patches[key] = patch
	}
	return compiled, nil
}

func (snapshot *PinnedNPMAdvisories) qualifiedPatch(patch fixplan.NPMResolutionPair) bool {
	var sourceMatch bool
	for _, row := range snapshot.rows[NPMIdentity{patch.Package, patch.Current}] {
		if row.AdvisoryID == patch.Advisory {
			if row.FixedVersion != patch.Replacement {
				return false
			}
			sourceMatch = true
		}
	}
	// The same pinned feed must establish that the selected replacement has
	// no recorded advisory. Exact-version coverage is the feed's contract.
	return sourceMatch && len(snapshot.rows[NPMIdentity{patch.Package, patch.Replacement}]) == 0
}

func (snapshot *PinnedNPMAdvisories) MatchNPMVersions(ctx context.Context, identities []NPMIdentity) (string, []NPMAdvisoryMatch, error) {
	if snapshot == nil || ctx == nil || ctx.Err() != nil || len(identities) > maximumNPMPackages {
		return "", nil, ErrInvalid
	}
	var matches []NPMAdvisoryMatch
	for _, identity := range identities {
		entries := snapshot.rows[identity]
		if len(entries)+len(matches) > maximumNPMMatches {
			return "", nil, ErrProvider
		}
		matches = append(matches, entries...)
	}
	return snapshot.digest, matches, nil
}
