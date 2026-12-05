package githubchecks

import (
	"context"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const CheckName = "Zasp advisory"

var (
	ErrInvalid            = errors.New("invalid GitHub advisory check scope")
	ErrDenied             = errors.New("GitHub advisory check capability denied")
	ErrProvider           = errors.New("GitHub advisory check provider unavailable")
	ErrRevisionChanged    = errors.New("GitHub pull request revision changed")
	ErrPublicationPending = errors.New("GitHub check publication requires read-back")
	ErrIgnoredDelivery    = errors.New("GitHub advisory check event ignored")
	gitSHA                = regexp.MustCompile(`^[0-9a-f]{40}$`)
	sha256Digest          = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	githubName            = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,100}$`)
)

type Capability string

const (
	PullRead    Capability = "pull_read"
	ChecksWrite Capability = "checks_write"
	RulesRead   Capability = "rules_read"
)

// Binding comes from the server's current installation and repository grants.
// Repository names are locators. Immutable IDs and grant generation authorize access.
type Binding struct {
	Scope                domain.Scope
	RepositoryID         int64
	OwnerID              int64
	Owner, Repository    string
	DiscoveryAppID       int64
	FixAppID             int64
	ReadAppID            int64
	ReadInstallationID   int64
	ChecksAppID          int64
	ChecksInstallationID int64
	Generation           int64
	LockfilePath         string
}

func (b Binding) valid() bool {
	return b.Scope.Validate() == nil && validID(b.RepositoryID) && validID(b.OwnerID) && validName(b.Owner) && validName(b.Repository) &&
		validID(b.DiscoveryAppID) && (b.FixAppID == 0 || validID(b.FixAppID)) && validID(b.ReadAppID) && validID(b.ReadInstallationID) &&
		validID(b.ChecksAppID) && validID(b.ChecksInstallationID) && b.ReadAppID != b.DiscoveryAppID && b.ReadAppID != b.FixAppID &&
		b.ChecksAppID != b.DiscoveryAppID && b.ChecksAppID != b.FixAppID && b.Generation > 0 &&
		validLockfilePath(b.LockfilePath)
}

// Credential is an independently read-back, repository-restricted token.
// The broker must verify the provider's returned permissions and repository list.
type Credential struct {
	Token          []byte
	Scope          domain.Scope
	AppID          int64
	InstallationID int64
	RepositoryID   int64
	Generation     int64
	Permissions    map[string]string
	ExpiresAt      time.Time
}

func (b Binding) credentialMatches(credential Credential, capability Capability, now time.Time) bool {
	app, install, permissions := b.ReadAppID, b.ReadInstallationID, Permissions(capability)
	if capability == ChecksWrite {
		app, install = b.ChecksAppID, b.ChecksInstallationID
	}
	return permissions != nil && credential.Scope == b.Scope && credential.AppID == app && credential.InstallationID == install &&
		credential.RepositoryID == b.RepositoryID && credential.Generation == b.Generation && credential.ExpiresAt.After(now) &&
		!credential.ExpiresAt.After(now.Add(65*time.Minute)) && maps.Equal(credential.Permissions, permissions) && validBearer(credential.Token)
}

func Permissions(capability Capability) map[string]string {
	switch capability {
	case PullRead:
		return map[string]string{"metadata": "read", "contents": "read", "pull_requests": "read"}
	case ChecksWrite:
		return map[string]string{"metadata": "read", "checks": "write"}
	case RulesRead:
		return map[string]string{"metadata": "read", "administration": "read"}
	default:
		return nil
	}
}

type PullRequest struct {
	Number     int64
	BaseSHA    string
	HeadSHA    string
	BaseBranch string
}

func (pull PullRequest) valid() bool {
	return validID(pull.Number) && gitSHA.MatchString(pull.BaseSHA) && gitSHA.MatchString(pull.HeadSHA) && validBranch(pull.BaseBranch)
}

type Introduction struct {
	Package    string
	AdvisoryID string
}

type Comparison struct {
	Coverage string
	Reason   string
	New      []Introduction
}

// Compare excludes inherited package/advisory identities across the entire
// lockfile and requires the same pinned advisory input for both exact commits.
func Compare(binding Binding, pull PullRequest, base, head githubdiscovery.NPMAssessment) Comparison {
	incomplete := Comparison{Coverage: "partial", Reason: "comparison_unverified", New: []Introduction{}}
	if !binding.valid() || !pull.valid() || !assessmentMatches(base, binding, pull.BaseSHA) || !assessmentMatches(head, binding, pull.HeadSHA) ||
		base.AdvisorySnapshot != head.AdvisorySnapshot || !sha256Digest.MatchString(base.AdvisorySnapshot) || base.ScannerVersion != githubdiscovery.NPMLockScannerVersion || base.ScannerVersion != head.ScannerVersion {
		return incomplete
	}
	inherited, reported := make(map[Introduction]bool), make(map[Introduction]bool)
	for _, row := range base.Occurrences {
		inherited[Introduction{Package: row.Name, AdvisoryID: row.AdvisoryID}] = true
	}
	result := Comparison{Coverage: "complete", New: []Introduction{}}
	for _, row := range head.Occurrences {
		key := Introduction{Package: row.Name, AdvisoryID: row.AdvisoryID}
		if !inherited[key] && !reported[key] {
			reported[key] = true
			result.New = append(result.New, key)
		}
	}
	slices.SortFunc(result.New, func(a, b Introduction) int {
		if compared := strings.Compare(a.AdvisoryID, b.AdvisoryID); compared != 0 {
			return compared
		}
		return strings.Compare(a.Package, b.Package)
	})
	return result
}

func assessmentMatches(a githubdiscovery.NPMAssessment, b Binding, sha string) bool {
	return a.Coverage == "complete" && a.Reason == "" && sha256Digest.MatchString(a.LockfileDigest) && a.Subject.Scope == b.Scope &&
		a.Subject.RepositoryID == b.RepositoryID && a.Subject.Revision == sha && a.Subject.LockfilePath == b.LockfilePath
}

type Enforcement string

const (
	EnforcementAdvisory   Enforcement = "advisory"
	EnforcementRequired   Enforcement = "required"
	EnforcementDisabled   Enforcement = "disabled"
	EnforcementUnverified Enforcement = "unverified"
)

// CurrentAuthority checks a durable grant and worker lease before provider effects.
type CurrentAuthority func(context.Context, Binding, Capability) error

// PublicationJournal atomically claims the only create attempt for a
// repository and head. A lost acknowledgement is reconciled by read-back.
type PublicationJournal interface {
	BindCheckContext(context.Context, Binding, PullRequest, string, string) error
	ClaimCheckCreation(context.Context, Binding, PullRequest, string, string) (bool, error)
}

func validID(n int64) bool { return n > 0 && n <= 1<<53 }

func validName(v string) bool { return githubName.MatchString(v) && v != "." && v != ".." }

func validLockfilePath(value string) bool {
	if len(value) > 512 || strings.ContainsAny(value, "\\\x00\r\n") {
		return false
	}
	parts := strings.Split(value, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return parts[len(parts)-1] == "package-lock.json"
}

func validBranch(value string) bool {
	if len(value) == 0 || len(value) > 255 || strings.Contains(value, "..") || strings.Contains(value, "@{") || strings.HasSuffix(value, ".") || strings.HasPrefix(value, "-") || value == "@" {
		return false
	}
	for _, c := range value {
		if c <= ' ' || c == 127 || strings.ContainsRune("~^:?*[\\", c) {
			return false
		}
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.HasSuffix(part, ".lock") {
			return false
		}
	}
	return true
}

func validBearer(value []byte) bool {
	if len(value) < 16 || len(value) > 4096 {
		return false
	}
	for _, b := range value {
		if b <= 32 || b >= 127 {
			return false
		}
	}
	return true
}
