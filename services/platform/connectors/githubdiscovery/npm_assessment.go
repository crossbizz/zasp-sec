package githubdiscovery

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

const (
	NPMLockScannerVersion = "zasp-npm-lock-v1"
	maximumNPMLockBytes   = 1 << 20
	maximumNPMPackages    = 10_000
	maximumNPMMatches     = 10_000
)

var (
	npmPackageName = regexp.MustCompile(`^(?:@[a-z0-9_][a-z0-9._-]*/)?[a-z0-9_][a-z0-9._-]*$`)
	npmVersion     = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
	npmAdvisoryID  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
)

type NPMIdentity struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type NPMLockedPackage struct {
	NPMIdentity
	InstallPath string `json:"installPath"`
}

type NPMAdvisoryMatch struct {
	NPMIdentity
	AdvisoryID   string `json:"advisoryId"`
	Severity     string `json:"severity"`
	FixedVersion string `json:"fixedVersion,omitempty"`
}

// NPMAdvisorySnapshot answers exact version queries against one pinned local
// advisory database. An absent result must mean the lookup completed; a feed
// failure or incomplete lookup returns an error.
type NPMAdvisorySnapshot interface {
	MatchNPMVersions(context.Context, []NPMIdentity) (snapshotID string, matches []NPMAdvisoryMatch, err error)
}

type NPMAssessmentSubject struct {
	Scope        domain.Scope
	RepositoryID int64
	Revision     string
	LockfilePath string
}

type NPMOccurrence struct {
	ID          string `json:"id"`
	InstallPath string `json:"installPath"`
	NPMAdvisoryMatch
}

type NPMAssessment struct {
	Subject          NPMAssessmentSubject
	ScannerVersion   string
	AdvisorySnapshot string
	LockfileDigest   string
	Coverage         string
	Reason           string
	Packages         []NPMLockedPackage
	Occurrences      []NPMOccurrence
	SecretAssessment *SecretAssessment
	SecretReason     string
	OwnerSuggestion  string
	QualifiedPatches map[string]fixplan.NPMPatch `json:"-"`
	NativeAssessment *NativeAssessment           `json:"-"`
}

func assessNPMLock(ctx context.Context, subject NPMAssessmentSubject, raw []byte, advisories NPMAdvisorySnapshot) NPMAssessment {
	result := NPMAssessment{Subject: subject, Coverage: "unknown", ScannerVersion: NPMLockScannerVersion}
	packages, reason := readNPMLock(raw)
	if reason != "" {
		result.Reason = reason
		return result
	}
	result.Packages = packages
	lockDigest := sha256.Sum256(raw)
	result.LockfileDigest = "sha256:" + hex.EncodeToString(lockDigest[:])
	result.Coverage = "partial"
	result.Reason = "advisory_lookup_unavailable"
	if ctx.Err() != nil || advisories == nil {
		return result
	}
	queries := make([]NPMIdentity, 0, len(packages))
	seen := make(map[NPMIdentity]bool, len(packages))
	for _, pkg := range packages {
		if !seen[pkg.NPMIdentity] {
			queries = append(queries, pkg.NPMIdentity)
			seen[pkg.NPMIdentity] = true
		}
	}
	snapshot, matches, err := advisories.MatchNPMVersions(ctx, queries)
	if err != nil || ctx.Err() != nil || !npmAdvisoryID.MatchString(snapshot) || len(matches) > maximumNPMMatches {
		return result
	}
	matchesByPackage := make(map[NPMIdentity]map[string]NPMAdvisoryMatch, len(matches))
	for _, match := range matches {
		if !seen[match.NPMIdentity] || !validNPMAdvisoryMatch(match) {
			return result
		}
		if matchesByPackage[match.NPMIdentity] == nil {
			matchesByPackage[match.NPMIdentity] = make(map[string]NPMAdvisoryMatch)
		}
		if prior, duplicate := matchesByPackage[match.NPMIdentity][match.AdvisoryID]; duplicate && prior != match {
			return result
		}
		matchesByPackage[match.NPMIdentity][match.AdvisoryID] = match
	}
	var occurrences []NPMOccurrence
	for _, pkg := range packages {
		for _, match := range matchesByPackage[pkg.NPMIdentity] {
			if len(occurrences) == maximumNPMMatches {
				return result
			}
			identity := npmOccurrenceID(subject, pkg, match.AdvisoryID)
			occurrences = append(occurrences, NPMOccurrence{ID: identity, InstallPath: pkg.InstallPath, NPMAdvisoryMatch: match})
		}
	}
	slices.SortFunc(occurrences, func(a, b NPMOccurrence) int { return strings.Compare(a.ID, b.ID) })
	result.AdvisorySnapshot = snapshot
	result.Coverage = "complete"
	result.Reason = ""
	result.Occurrences = occurrences
	return result
}

func validNPMAdvisoryMatch(match NPMAdvisoryMatch) bool {
	if !npmAdvisoryID.MatchString(match.AdvisoryID) || match.FixedVersion != "" && !validNPMVersion(match.FixedVersion) {
		return false
	}
	switch match.Severity {
	case "low", "medium", "high", "critical", "unknown":
		return true
	default:
		return false
	}
}

func npmOccurrenceID(subject NPMAssessmentSubject, pkg NPMLockedPackage, advisory string) string {
	// Include the revision and installation path so an assessment replay has
	// the same occurrence at the same source location.
	identity, _ := json.Marshal([]any{
		subject.Scope.OrganizationID().String(), subject.Scope.WorkspaceID().String(), subject.Scope.EnvironmentID().String(),
		subject.RepositoryID, subject.Revision, subject.LockfilePath, pkg.InstallPath, pkg.Name, pkg.Version, advisory,
	})
	digest := sha256.Sum256(identity)
	return "npm_" + hex.EncodeToString(digest[:])
}

func readNPMLock(raw []byte) ([]NPMLockedPackage, string) {
	if len(raw) == 0 {
		return nil, "missing_lockfile"
	}
	if len(raw) > maximumNPMLockBytes {
		return nil, "lockfile_too_large"
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if !uniqueJSONValue(decoder, 0) {
		return nil, "malformed_lockfile"
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, "malformed_lockfile"
	}
	var document struct {
		LockfileVersion int `json:"lockfileVersion"`
		Packages        map[string]*struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
			Resolve string `json:"resolved"`
		} `json:"packages"`
	}
	if json.Unmarshal(raw, &document) != nil {
		return nil, "malformed_lockfile"
	}
	if document.LockfileVersion != 2 && document.LockfileVersion != 3 || document.Packages == nil {
		return nil, "unsupported_lockfile"
	}
	if document.Packages[""] == nil {
		return nil, "incomplete_lockfile"
	}
	if len(document.Packages) > maximumNPMPackages+1 {
		return nil, "package_limit_exceeded"
	}
	packages := make([]NPMLockedPackage, 0, len(document.Packages)-1)
	for installed, pkg := range document.Packages {
		if installed == "" {
			continue
		}
		if pkg == nil || pkg.Link || !validNPMVersion(pkg.Version) || !validRepositoryPath(installed) || !knownNPMResolver(pkg.Resolve) {
			return nil, "unsupported_package_identity"
		}
		const dependencyDirectory = "/node_modules/"
		absolute := "/" + installed
		index := strings.LastIndex(absolute, dependencyDirectory)
		if index < 0 {
			return nil, "unsupported_package_identity"
		}
		installedName := absolute[index+len(dependencyDirectory):]
		if len(installedName) > 214 || !npmPackageName.MatchString(installedName) {
			return nil, "unsupported_package_identity"
		}
		name := pkg.Name
		if name == "" {
			name = installedName
		}
		if len(name) > 214 || !npmPackageName.MatchString(name) {
			return nil, "unsupported_package_identity"
		}
		packages = append(packages, NPMLockedPackage{NPMIdentity{Name: name, Version: pkg.Version}, installed})
	}
	slices.SortFunc(packages, func(a, b NPMLockedPackage) int { return strings.Compare(a.InstallPath, b.InstallPath) })
	return packages, ""
}

func validNPMVersion(value string) bool {
	if len(value) > 128 || !npmVersion.MatchString(value) {
		return false
	}
	version, _, _ := strings.Cut(value, "+")
	_, prerelease, _ := strings.Cut(version, "-")
	for _, identifier := range strings.Split(prerelease, ".") {
		if len(identifier) > 1 && identifier[0] == '0' && strings.Trim(identifier, "0123456789") == "" {
			return false
		}
	}
	return true
}

func knownNPMResolver(value string) bool {
	// npm omits resolved for bundled dependencies and lockfiles configured
	// to omit registry URLs. An explicit nonregistry source isn't qualified by
	// public npm advisories solely because its name and version match.
	if value == "" {
		return true
	}
	endpoint, err := url.Parse(value)
	return err == nil && endpoint.Scheme == "https" && endpoint.Host == "registry.npmjs.org" && endpoint.User == nil && endpoint.RawQuery == "" && endpoint.Fragment == ""
}

// Reject duplicate object members and bound nesting throughout the input.
func uniqueJSONValue(decoder *json.Decoder, depth int) bool {
	if depth > 64 {
		return false
	}
	token, err := decoder.Token()
	if err != nil {
		return false
	}
	switch token {
	case json.Delim('{'):
		keys := make(map[string]bool)
		for decoder.More() {
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || keys[key] || !uniqueJSONValue(decoder, depth+1) {
				return false
			}
			keys[key] = true
		}
		closeToken, err := decoder.Token()
		return err == nil && closeToken == json.Delim('}')
	case json.Delim('['):
		for decoder.More() {
			if !uniqueJSONValue(decoder, depth+1) {
				return false
			}
		}
		closeToken, err := decoder.Token()
		return err == nil && closeToken == json.Delim(']')
	default:
		_, isDelimiter := token.(json.Delim)
		return !isDelimiter
	}
}
