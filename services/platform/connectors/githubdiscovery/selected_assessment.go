package githubdiscovery

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/zasp-ai/zasp-sec/services/platform/agentsignals"
	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

var gitObjectSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)
var assessedCodeOwnerPattern = regexp.MustCompile(`^@[A-Za-z0-9][A-Za-z0-9_-]{0,99}(?:/[A-Za-z0-9][A-Za-z0-9_-]{0,99})?$`)

// SelectedRepositoryAssessment is constructed from the saved scan selection
// and immutable commit recorded when the run is queued.
type SelectedRepositoryAssessment struct {
	NPMAssessmentSubject
	InstallationID int64
	OwnerID        int64
	Owner          string
	Repository     string
}

type SelectedRepositoryChecks struct {
	Secrets        *BetterleaksScanner
	FingerprintKey []byte
	Native         *NativeScanner
}

// AssessSelectedNPMLock reads only the requested snapshot's lockfile. It never
// checks out source or executes repository code. Selection must re-read the
// run's current scoped authorization, including whether scanning is enabled.
// The caller must supply the credential resolved for the selected installation.
func (api *InstallationCollectionAPI) AssessSelectedNPMLock(ctx context.Context, credential []byte, run SelectedRepositoryAssessment, selection func(context.Context, SelectedRepositoryAssessment) error, advisories NPMAdvisorySnapshot) (NPMAssessment, error) {
	return api.assessSelectedRepository(ctx, credential, run, selection, advisories, SelectedRepositoryChecks{}, false)
}

// AssessSelectedNPMLockAndSecrets independently assesses credential patterns
// in a bounded archive of the same queued commit.
func (api *InstallationCollectionAPI) AssessSelectedNPMLockAndSecrets(ctx context.Context, credential []byte, run SelectedRepositoryAssessment, selection func(context.Context, SelectedRepositoryAssessment) error, advisories NPMAdvisorySnapshot, scanner *BetterleaksScanner, fingerprintKey []byte) (NPMAssessment, error) {
	return api.AssessSelectedRepository(ctx, credential, run, selection, advisories, SelectedRepositoryChecks{Secrets: scanner, FingerprintKey: fingerprintKey})
}

func (api *InstallationCollectionAPI) AssessSelectedRepository(ctx context.Context, credential []byte, run SelectedRepositoryAssessment, selection func(context.Context, SelectedRepositoryAssessment) error, advisories NPMAdvisorySnapshot, checks SelectedRepositoryChecks) (NPMAssessment, error) {
	return api.assessSelectedRepository(ctx, credential, run, selection, advisories, checks, true)
}

func (api *InstallationCollectionAPI) assessSelectedRepository(ctx context.Context, credential []byte, run SelectedRepositoryAssessment, selection func(context.Context, SelectedRepositoryAssessment) error, advisories NPMAdvisorySnapshot, checks SelectedRepositoryChecks, qualifyPatches bool) (NPMAssessment, error) {
	failed := NPMAssessment{Subject: run.NPMAssessmentSubject, ScannerVersion: NPMLockScannerVersion, Coverage: "unknown"}
	if checks.Native != nil {
		failed.NativeAssessment = UnavailableNativeAssessment()
	}
	if api == nil || api.client == nil || ctx == nil || ctx.Err() != nil || !validInstallationCredential(credential) || selection == nil || !run.valid() {
		failed.Reason = "invalid_scan_request"
		return failed, ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, api.timeout)
	defer cancel()
	if selection(bounded, run) != nil || bounded.Err() != nil {
		failed.Reason = "scan_selection_unavailable"
		return failed, ErrProvider
	}
	repositoryURL := githubCollectionEndpoint + "/repos/" + url.PathEscape(run.Owner) + "/" + url.PathEscape(run.Repository)
	verifyRepository := func() bool { return api.hasAssessmentRepository(bounded, credential, run) }
	if !verifyRepository() {
		failed.Reason = "repository_access_unverified"
		return failed, ErrProvider
	}
	var manifest checkedSourceBlob
	raw, owner, reason := api.readCommitLockfile(bounded, credential, repositoryURL, run, &manifest)
	defer clear(raw)
	if bounded.Err() != nil {
		failed.Reason = "assessment_deadline"
		return failed, ErrProvider
	}
	if bytes.Contains(raw, credential) {
		failed.Reason = "unexpected_credential_in_lockfile"
		return failed, ErrProvider
	}
	assessment := failed
	assessment.Reason = reason
	if reason == "" {
		assessment = assessNPMLock(bounded, run.NPMAssessmentSubject, raw, advisories)
		assessment.OwnerSuggestion = owner
		if feed, pinned := advisories.(*PinnedNPMAdvisories); qualifyPatches && pinned && feed != nil && manifest.sha != "" && assessment.Coverage == "complete" {
			assessment.QualifiedPatches = api.qualifyNPMPatches(bounded, credential, repositoryURL, manifest, raw, assessment, feed)
		}
	}
	if checks.Secrets != nil || checks.Native != nil {
		if selection(bounded, run) != nil || bounded.Err() != nil {
			failed.Reason = "scan_selection_unavailable"
			return failed, ErrProvider
		}
		secret, native, err := api.scanRepositorySnapshot(bounded, credential, run, checks)
		assessment.SecretAssessment = secret
		assessment.NativeAssessment = native
		if checks.Secrets != nil && (err != nil || secret == nil) {
			assessment.SecretReason = "secret_scan_incomplete"
		}
		if checks.Native != nil && native == nil {
			assessment.NativeAssessment = failed.NativeAssessment
		}
	}
	if selection(bounded, run) != nil || bounded.Err() != nil || !verifyRepository() {
		failed.Reason = "repository_access_unverified"
		return failed, ErrProvider
	}
	// The provider might take time to respond. Recheck local authorization
	// after the final external read, before returning any assessment evidence.
	if selection(bounded, run) != nil || bounded.Err() != nil {
		failed.Reason = "scan_selection_unavailable"
		return failed, ErrProvider
	}
	return assessment, nil
}

type checkedSourceBlob struct {
	sha  string
	size int
}

func (api *InstallationCollectionAPI) qualifyNPMPatches(ctx context.Context, credential []byte, repositoryURL string, manifest checkedSourceBlob, lock []byte, assessment NPMAssessment, feed *PinnedNPMAdvisories) map[string]fixplan.NPMPatch {
	const maxProposals = 32
	var raw []byte
	defer func() { clear(raw) }()
	result := make(map[string]fixplan.NPMPatch)
	for _, occurrence := range assessment.Occurrences {
		if ctx.Err() != nil {
			return nil
		}
		pair, qualified := feed.patches[npmPatchKey{occurrence.Name, occurrence.Version, occurrence.AdvisoryID}]
		if !qualified || occurrence.InstallPath != "node_modules/"+occurrence.Name || pair.Replacement != occurrence.FixedVersion {
			continue
		}
		if raw == nil {
			var reason string
			raw, reason = api.readAssessmentBlob(ctx, credential, repositoryURL, manifest.sha, manifest.size)
			if reason != "" || bytes.Contains(raw, credential) {
				return nil
			}
		}
		patch, err := fixplan.BuildPinnedNPMPatch(assessment.Subject.LockfilePath, raw, lock, pair)
		if err == nil {
			result[occurrence.ID] = patch
			if len(result) == maxProposals {
				break
			}
		}
	}
	return result
}

func (api *InstallationCollectionAPI) hasAssessmentRepository(ctx context.Context, credential []byte, run SelectedRepositoryAssessment) bool {
	const pageSize = 100
	total := -1
	for page := 1; page <= 100; page++ {
		var batch struct {
			Total        *int `json:"total_count"`
			Repositories []struct {
				ID       int64  `json:"id"`
				FullName string `json:"full_name"`
				Archived *bool  `json:"archived"`
				Owner    struct {
					ID int64 `json:"id"`
				} `json:"owner"`
			} `json:"repositories"`
		}
		endpoint := githubCollectionEndpoint + "/installation/repositories?per_page=100&page=" + strconv.Itoa(page)
		if !api.readAssessmentObject(ctx, credential, endpoint, 2<<20, &batch) || batch.Total == nil || *batch.Total < 0 || *batch.Total > 100*pageSize || total >= 0 && total != *batch.Total {
			return false
		}
		total = *batch.Total
		expected := min(pageSize, total-(page-1)*pageSize)
		if len(batch.Repositories) != expected || expected == 0 {
			return false
		}
		matched := false
		for _, repo := range batch.Repositories {
			if repo.ID == run.RepositoryID {
				if matched || repo.Owner.ID != run.OwnerID || !strings.EqualFold(repo.FullName, run.Owner+"/"+run.Repository) || repo.Archived == nil || *repo.Archived {
					return false
				}
				matched = true
			}
		}
		if matched || page*pageSize >= total {
			return matched
		}
	}
	return false
}

func (run SelectedRepositoryAssessment) valid() bool {
	return run.Scope.Validate() == nil && run.InstallationID > 0 && run.InstallationID <= 1<<53 && run.OwnerID > 0 && run.OwnerID <= 1<<53 && run.RepositoryID > 0 && run.RepositoryID <= 1<<53 &&
		validRepositoryName(run.Owner) && validRepositoryName(run.Repository) && gitObjectSHA.MatchString(run.Revision) &&
		validRepositoryPath(run.LockfilePath) && path.Base(run.LockfilePath) == "package-lock.json"
}

func validRepositoryName(value string) bool {
	return githubNamePattern.MatchString(value) && value != "." && value != ".."
}

func validRepositoryPath(value string) bool {
	if !validGitHubText(value, 512) || strings.ContainsAny(value, `\`) {
		return false
	}
	for _, part := range strings.Split(value, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func (api *InstallationCollectionAPI) readCommitLockfile(ctx context.Context, credential []byte, repositoryURL string, run SelectedRepositoryAssessment, manifest *checkedSourceBlob) ([]byte, string, string) {
	var commit struct {
		SHA  string `json:"sha"`
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if !api.readAssessmentObject(ctx, credential, repositoryURL+"/git/commits/"+run.Revision, 256<<10, &commit) || commit.SHA != run.Revision || !gitObjectSHA.MatchString(commit.Tree.SHA) {
		return nil, "", "revision_unverified"
	}
	var tree struct {
		SHA       string `json:"sha"`
		Truncated bool   `json:"truncated"`
		Entries   []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			Mode string `json:"mode"`
			SHA  string `json:"sha"`
			Size int    `json:"size"`
		} `json:"tree"`
	}
	if !api.readAssessmentObject(ctx, credential, repositoryURL+"/git/trees/"+commit.Tree.SHA+"?recursive=1", 2<<20, &tree) || tree.SHA != commit.Tree.SHA || tree.Truncated || tree.Entries == nil {
		return nil, "", "repository_tree_incomplete"
	}
	blobSHA := ""
	blobSize := 0
	manifestPath := path.Join(path.Dir(run.LockfilePath), "package.json")
	shrinkwrapPath := path.Join(path.Dir(run.LockfilePath), "npm-shrinkwrap.json")
	manifestMatches := 0
	shrinkwrap := false
	for _, entry := range tree.Entries {
		if entry.Path == shrinkwrapPath {
			shrinkwrap = true
		}
		if entry.Path == manifestPath {
			manifestMatches++
			if entry.Type == "blob" && (entry.Mode == "100644" || entry.Mode == "100755") && gitObjectSHA.MatchString(entry.SHA) && entry.Size > 0 && entry.Size <= maximumNPMLockBytes {
				*manifest = checkedSourceBlob{sha: entry.SHA, size: entry.Size}
			}
		}
		if entry.Path != run.LockfilePath {
			continue
		}
		if blobSHA != "" || entry.Type != "blob" || entry.Mode != "100644" && entry.Mode != "100755" || !gitObjectSHA.MatchString(entry.SHA) || entry.Size < 1 {
			return nil, "", "invalid_lockfile_entry"
		}
		if entry.Size > maximumNPMLockBytes {
			return nil, "", "lockfile_too_large"
		}
		blobSHA, blobSize = entry.SHA, entry.Size
	}
	if manifestMatches != 1 || shrinkwrap {
		*manifest = checkedSourceBlob{}
	}
	if blobSHA == "" {
		return nil, "", "missing_lockfile"
	}
	raw, reason := api.readAssessmentBlob(ctx, credential, repositoryURL, blobSHA, blobSize)
	if reason != "" {
		return nil, "", reason
	}
	for _, path := range agentsignals.CodeownersPaths {
		for _, entry := range tree.Entries {
			if entry.Path != path {
				continue
			}
			if entry.Type != "blob" || entry.Mode != "100644" && entry.Mode != "100755" || !gitObjectSHA.MatchString(entry.SHA) || entry.Size < 1 || entry.Size > 65536 {
				return raw, "", ""
			}
			owners, reason := api.readAssessmentBlob(ctx, credential, repositoryURL, entry.SHA, entry.Size)
			if reason != "" || bytes.Contains(owners, credential) {
				clear(owners)
				return raw, "", ""
			}
			suggestion := assessedDefaultOwner(owners)
			clear(owners)
			if assessedCodeOwnerPattern.MatchString(suggestion) {
				return raw, suggestion, ""
			}
			return raw, "", ""
		}
	}
	return raw, "", ""
}

func assessedDefaultOwner(raw []byte) string {
	single := false
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == "*" {
			single = len(fields) == 2
		}
	}
	if !single {
		return ""
	}
	return agentsignals.CodeownersDefaultOwner(raw)
}

func (api *InstallationCollectionAPI) readAssessmentBlob(ctx context.Context, credential []byte, repositoryURL, blobSHA string, blobSize int) ([]byte, string) {
	var blob struct {
		SHA      string `json:"sha"`
		Size     int    `json:"size"`
		Encoding string `json:"encoding"`
		Content  string `json:"content"`
	}
	if !api.readAssessmentObject(ctx, credential, repositoryURL+"/git/blobs/"+blobSHA, 2<<20, &blob) || blob.SHA != blobSHA || blob.Encoding != "base64" || blob.Size != blobSize {
		return nil, "lockfile_read_incomplete"
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Map(dropBase64Whitespace, blob.Content))
	if err != nil || len(raw) != blobSize || gitBlobIdentity(raw) != blobSHA {
		clear(raw)
		return nil, "lockfile_content_unverified"
	}
	return raw, ""
}

func (api *InstallationCollectionAPI) readAssessmentObject(ctx context.Context, credential []byte, target string, maximum int64, destination any) bool {
	status, raw, err := api.getAgentProjectResource(ctx, credential, target, maximum)
	defer clear(raw)
	return err == nil && status == http.StatusOK && !bytes.Contains(raw, credential) && decodeInstallationResponse(raw, destination)
}

func gitBlobIdentity(raw []byte) string {
	// GitHub's Git API addresses blobs by the Git object identity.
	digest := sha1.New()
	fmt.Fprintf(digest, "blob %d\x00", len(raw))
	digest.Write(raw)
	return hex.EncodeToString(digest.Sum(nil))
}
