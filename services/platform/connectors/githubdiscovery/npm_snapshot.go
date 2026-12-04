package githubdiscovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
)

// PinnedNPMAdvisories contains exact affected npm versions from one approved
// advisory snapshot. Package names stay inside the assessment worker.
type PinnedNPMAdvisories struct {
	digest string
	rows   map[NPMIdentity][]NPMAdvisoryMatch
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
		Format  string             `json:"format"`
		Matches []NPMAdvisoryMatch `json:"matches"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&snapshot) != nil || decoder.Decode(new(any)) != io.EOF || snapshot.Format != "zasp-npm-advisories-1" || snapshot.Matches == nil || len(snapshot.Matches) > 200_000 {
		return nil, ErrProvider
	}
	compiled := &PinnedNPMAdvisories{digest: "sha256:" + expectedSHA256, rows: make(map[NPMIdentity][]NPMAdvisoryMatch)}
	for _, row := range snapshot.Matches {
		if len(row.Name) > 214 || !npmPackageName.MatchString(row.Name) || !validNPMVersion(row.Version) || !validNPMAdvisoryMatch(row) {
			return nil, ErrProvider
		}
		compiled.rows[row.NPMIdentity] = append(compiled.rows[row.NPMIdentity], row)
	}
	return compiled, nil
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
