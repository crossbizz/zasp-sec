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
)

var gitObjectSHA = regexp.MustCompile(`^[0-9a-f]{40}$`)

// SelectedRepositoryAssessment is constructed from the saved scan selection
// and immutable commit recorded when the run is queued.
type SelectedRepositoryAssessment struct {
	NPMAssessmentSubject
	InstallationID int64
	OwnerID        int64
	Owner          string
	Repository     string
}

// AssessSelectedNPMLock reads only the requested snapshot's lockfile. It never
// checks out source or executes repository code. Selection must re-read the
// run's current scoped authorization, including whether scanning is enabled.
func (api *InstallationCollectionAPI) AssessSelectedNPMLock(ctx context.Context, credential []byte, run SelectedRepositoryAssessment, selection func(context.Context, SelectedRepositoryAssessment) error, advisories NPMAdvisorySnapshot) (NPMAssessment, error) {
	failed := NPMAssessment{Subject: run.NPMAssessmentSubject, ScannerVersion: NPMLockScannerVersion, Coverage: "unknown"}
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
	verifyInstallation := func() bool {
		var installation installationResponse
		return api.readAssessmentObject(bounded, credential, githubCollectionEndpoint+"/installation", 64<<10, &installation) &&
			validGitHubInstallation(installation) && installation.ID == run.InstallationID && installation.Account.ID == run.OwnerID && strings.EqualFold(installation.Account.Login, run.Owner)
	}
	repositoryURL := githubCollectionEndpoint + "/repos/" + url.PathEscape(run.Owner) + "/" + url.PathEscape(run.Repository)
	verifyRepository := func() bool { return api.hasAssessmentRepository(bounded, credential, run) }
	if !verifyInstallation() || !verifyRepository() {
		failed.Reason = "repository_access_unverified"
		return failed, ErrProvider
	}
	raw, reason := api.readCommitLockfile(bounded, credential, repositoryURL, run)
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
	}
	if selection(bounded, run) != nil || bounded.Err() != nil || !verifyInstallation() || !verifyRepository() {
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

func (api *InstallationCollectionAPI) readCommitLockfile(ctx context.Context, credential []byte, repositoryURL string, run SelectedRepositoryAssessment) ([]byte, string) {
	var commit struct {
		SHA  string `json:"sha"`
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	}
	if !api.readAssessmentObject(ctx, credential, repositoryURL+"/git/commits/"+run.Revision, 256<<10, &commit) || commit.SHA != run.Revision || !gitObjectSHA.MatchString(commit.Tree.SHA) {
		return nil, "revision_unverified"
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
		return nil, "repository_tree_incomplete"
	}
	blobSHA := ""
	blobSize := 0
	for _, entry := range tree.Entries {
		if entry.Path != run.LockfilePath {
			continue
		}
		if blobSHA != "" || entry.Type != "blob" || entry.Mode != "100644" && entry.Mode != "100755" || !gitObjectSHA.MatchString(entry.SHA) || entry.Size < 1 {
			return nil, "invalid_lockfile_entry"
		}
		if entry.Size > maximumNPMLockBytes {
			return nil, "lockfile_too_large"
		}
		blobSHA, blobSize = entry.SHA, entry.Size
	}
	if blobSHA == "" {
		return nil, "missing_lockfile"
	}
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
