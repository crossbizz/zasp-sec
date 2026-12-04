// Package githubfix delivers reviewed changes with a separately provisioned
// GitHub App installation. It has no access to the discovery credential.
package githubfix

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

const maxResponse = 2 << 20

var (
	revisionPattern   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	fixBranchPattern  = regexp.MustCompile(`^zasp/fix/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}$`)
	baseBranchPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./-]{0,127}$`)
	tokenPattern      = regexp.MustCompile(`^[A-Za-z0-9_]{16,512}$`)
	occurrencePattern = regexp.MustCompile(`^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	candidatePattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	errResponse       = errors.New("GitHub Fix returned incomplete or inconsistent evidence")
)

// Credential must originate from current app installation read-back and be
// minted with repository_ids containing exactly the requested repository.
type Credential struct {
	Token                                           []byte
	AppID, InstallationID, RepositoryID, Generation int64
	ExpiresAt                                       time.Time
	ContentsWrite, PullRequestsWrite                bool
	ReadOnly                                        bool
}

type CredentialBroker interface {
	WithFixCredential(context.Context, fixplan.WriterGrant, func(Credential) error) error
}

type Config struct {
	Broker    CredentialBroker
	AppID     int64
	MarkerKey []byte
	Transport http.RoundTripper
	Now       func() time.Time
	ReadOnly  bool
}

type Provider struct {
	broker    CredentialBroker
	appID     int64
	markerKey []byte
	client    *http.Client
	now       func() time.Time
	readOnly  bool
}

func NewProvider(config Config) (*Provider, error) {
	if config.Broker == nil || config.AppID < 1 || len(config.MarkerKey) < 32 || len(config.MarkerKey) > 512 {
		return nil, fixplan.ErrWriterUnavailable
	}
	if config.Now == nil {
		config.Now = time.Now
	}
	return &Provider{broker: config.Broker, appID: config.AppID, markerKey: bytes.Clone(config.MarkerKey), now: config.Now, readOnly: config.ReadOnly,
		client: &http.Client{Transport: config.Transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

type repository struct {
	ID       int64  `json:"id"`
	Name     string `json:"full_name"`
	Branch   string `json:"default_branch"`
	Archived bool   `json:"archived"`
	Disabled bool   `json:"disabled"`
}

type ref struct {
	Name   string `json:"ref"`
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

type commit struct {
	SHA     string `json:"sha"`
	Message string `json:"message"`
	Tree    struct {
		SHA string `json:"sha"`
	} `json:"tree"`
}

type pull struct {
	ID         int64  `json:"id"`
	Number     int64  `json:"number"`
	State      string `json:"state"`
	Draft      bool   `json:"draft"`
	Head, Base struct {
		Ref  string      `json:"ref"`
		SHA  string      `json:"sha"`
		Repo *repository `json:"repo"`
	}
}

type session struct {
	provider   *Provider
	grant      fixplan.WriterGrant
	credential Credential
	repository repository
}

func (p *Provider) withRepository(ctx context.Context, grant fixplan.WriterGrant, work func(session) error) error {
	if p == nil || ctx == nil || ctx.Err() != nil || grant.Scope.Validate() != nil || grant.InstallationID < 1 || grant.GitHubRepositoryID < 1 || grant.Generation < 1 {
		return fixplan.ErrWriterUnavailable
	}
	called := false
	err := p.broker.WithFixCredential(ctx, grant, func(credential Credential) error {
		if called {
			return fixplan.ErrWriterUnavailable
		}
		called = true
		s := session{provider: p, grant: grant, credential: credential}
		if !s.credentialValid() {
			return fixplan.ErrWriterUnavailable
		}
		if err := s.request(ctx, http.MethodGet, "/repositories/"+strconv.FormatInt(grant.GitHubRepositoryID, 10), nil, nil, &s.repository, http.StatusOK); err != nil {
			return err
		}
		r := s.repository
		if r.ID != grant.GitHubRepositoryID || !repositoryPattern.MatchString(r.Name) || path.Clean(r.Name) != r.Name ||
			r.Archived || r.Disabled || !validBaseBranch(r.Branch) {
			return fixplan.ErrWriterUnavailable
		}
		return work(s)
	})
	if !called && err == nil {
		return fixplan.ErrWriterUnavailable
	}
	return err
}

func validBaseBranch(branch string) bool {
	return baseBranchPattern.MatchString(branch) && path.Clean(branch) == branch && !strings.Contains(branch, "..") &&
		!strings.HasSuffix(branch, ".lock") && !strings.HasPrefix(branch, "zasp/fix/")
}

func (s session) credentialValid() bool {
	c, g := s.credential, s.grant
	now := s.provider.now()
	permissionMatches := c.ContentsWrite && c.PullRequestsWrite && !c.ReadOnly
	if s.provider.readOnly {
		permissionMatches = c.ReadOnly && !c.ContentsWrite && !c.PullRequestsWrite
	}
	return c.AppID == s.provider.appID && c.InstallationID == g.InstallationID && c.RepositoryID == g.GitHubRepositoryID && c.Generation == g.Generation &&
		permissionMatches && tokenPattern.Match(c.Token) && c.ExpiresAt.After(now) && c.ExpiresAt.Before(now.Add(65*time.Minute))
}

func escapePath(value string) string {
	parts := strings.Split(value, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

type statusError struct{ status int }

func (err statusError) Error() string { return fmt.Sprintf("GitHub Fix status %d", err.status) }

func (s session) request(ctx context.Context, method, resource string, q url.Values, body, result any, expected int) error {
	if !s.credentialValid() || s.provider.readOnly && method != http.MethodGet {
		return fixplan.ErrWriterUnavailable
	}
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil || len(raw) > 4<<20 {
			return errResponse
		}
		payload = bytes.NewReader(raw)
	}
	endpoint := "https://api.github.com" + resource
	if len(q) > 0 {
		endpoint += "?" + q.Encode()
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, payload)
	if err != nil {
		return errResponse
	}
	request.Header.Set("Authorization", "Bearer "+string(s.credential.Token))
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	request.Header.Set("User-Agent", "Zasp-Fix")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := s.provider.client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != expected {
		if response.StatusCode == 401 || response.StatusCode == 403 {
			return fixplan.ErrWriterUnavailable
		}
		return statusError{response.StatusCode}
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(data) > maxResponse || json.Unmarshal(data, result) != nil {
		return errResponse
	}
	return nil
}

func (s session) requestRepo(ctx context.Context, method, resource string, q url.Values, body, result any, expected int) error {
	return s.request(ctx, method, "/repos/"+s.repository.Name+resource, q, body, result, expected)
}

func (s session) branch(ctx context.Context, name string) (string, error) {
	var value ref
	err := s.requestRepo(ctx, http.MethodGet, "/git/ref/heads/"+escapePath(name), nil, nil, &value, http.StatusOK)
	if err != nil {
		return "", err
	}
	if value.Name != "refs/heads/"+name || value.Object.Type != "commit" || !revisionPattern.MatchString(value.Object.SHA) {
		return "", errResponse
	}
	return value.Object.SHA, nil
}

func (p *Provider) CurrentRevision(ctx context.Context, grant fixplan.WriterGrant) (value string, err error) {
	err = p.withRepository(ctx, grant, func(s session) error { value, err = s.branch(ctx, s.repository.Branch); return err })
	return
}

func (p *Provider) Find(ctx context.Context, grant fixplan.WriterGrant, branch string) (value fixplan.DraftLookup, err error) {
	if !fixBranchPattern.MatchString(branch) {
		return value, fixplan.ErrDraftConflict
	}
	err = p.withRepository(ctx, grant, func(s session) error { value, err = s.find(ctx, branch); return err })
	return
}

func (p *Provider) ReadFile(ctx context.Context, grant fixplan.WriterGrant, revision, file string) (content []byte, err error) {
	if !revisionPattern.MatchString(revision) || file == "" || path.Clean(file) != file || strings.HasPrefix(file, "/") ||
		strings.HasPrefix(file, "../") || strings.ContainsAny(file, "\\:") {
		return nil, fixplan.ErrInvalid
	}
	err = p.withRepository(ctx, grant, func(s session) error {
		var value struct {
			Type     string `json:"type"`
			Path     string `json:"path"`
			Size     int    `json:"size"`
			Encoding string `json:"encoding"`
			Content  string `json:"content"`
		}
		if err := s.requestRepo(ctx, http.MethodGet, "/contents/"+escapePath(file), url.Values{"ref": {revision}}, nil, &value, http.StatusOK); err != nil {
			return err
		}
		if value.Type != "file" || value.Path != file || value.Size < 1 || value.Size > 1<<20 || value.Encoding != "base64" {
			return errResponse
		}
		decoded, err := base64.StdEncoding.DecodeString(value.Content)
		if err != nil || len(decoded) != value.Size || !utf8.Valid(decoded) {
			return errResponse
		}
		content = decoded
		return nil
	})
	return
}

type marker struct {
	Base        string   `json:"base"`
	Tree        string   `json:"tree"`
	Candidate   string   `json:"candidate,omitempty"`
	Occurrences []string `json:"occurrences"`
}

func (s session) markerMAC(branch, encoded string) []byte {
	h := hmac.New(sha256.New, s.provider.markerKey)
	scope := s.grant.Scope
	for _, part := range []string{scope.OrganizationID().String(), scope.WorkspaceID().String(), scope.EnvironmentID().String(),
		s.grant.RepositoryID, strconv.FormatInt(s.grant.GitHubRepositoryID, 10), branch, encoded} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return h.Sum(nil)
}

const markerLabel = "zasp-fix-v1 "

func (s session) createMarker(branch string, value marker) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", errResponse
	}
	encoded := base64.RawURLEncoding.EncodeToString(data)
	signature := base64.RawURLEncoding.EncodeToString(s.markerMAC(branch, encoded))
	return "Apply reviewed Zasp fix\n\n" + markerLabel + encoded + "." + signature, nil
}

func (s session) readMarker(branch string, head commit) (marker, error) {
	var result marker
	_, payload, ok := strings.Cut(head.Message, "\n\n"+markerLabel)
	if !ok || len(payload) > 3072 {
		return result, fixplan.ErrDraftConflict
	}
	encoded, signature, ok := strings.Cut(payload, ".")
	actual, err := base64.RawURLEncoding.DecodeString(signature)
	if !ok || err != nil || !hmac.Equal(actual, s.markerMAC(branch, encoded)) {
		return result, fixplan.ErrDraftConflict
	}
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || json.Unmarshal(data, &result) != nil || !revisionPattern.MatchString(result.Base) || result.Tree != head.Tree.SHA ||
		!validSelection(result.Occurrences, result.Candidate) {
		return marker{}, fixplan.ErrDraftConflict
	}
	return result, nil
}

func (s session) commit(ctx context.Context, sha string) (commit, error) {
	var value commit
	if !revisionPattern.MatchString(sha) {
		return value, fixplan.ErrDraftConflict
	}
	err := s.requestRepo(ctx, http.MethodGet, "/git/commits/"+sha, nil, nil, &value, http.StatusOK)
	if err != nil {
		return value, err
	}
	if value.SHA != sha || !revisionPattern.MatchString(value.Tree.SHA) {
		return commit{}, errResponse
	}
	return value, nil
}

func (s session) find(ctx context.Context, branch string) (fixplan.DraftLookup, error) {
	var pulls []pull
	owner, _, _ := strings.Cut(s.repository.Name, "/")
	// A default-branch change must not hide a prior PR on this fix branch.
	// Validate the base of every match before allowing a provider write.
	err := s.requestRepo(ctx, http.MethodGet, "/pulls", url.Values{"head": {owner + ":" + branch}, "state": {"all"}, "per_page": {"2"}}, nil, &pulls, http.StatusOK)
	if err != nil {
		return fixplan.DraftLookup{}, err
	}
	if pulls == nil || len(pulls) > 1 {
		return fixplan.DraftLookup{}, fixplan.ErrDraftConflict
	}
	head, branchErr := s.branch(ctx, branch)
	if branchErr != nil && !errors.Is(branchErr, statusError{http.StatusNotFound}) {
		return fixplan.DraftLookup{}, branchErr
	}
	result := fixplan.DraftLookup{}
	if len(pulls) == 1 {
		item := pulls[0]
		if !s.validPull(item, branch) {
			return result, fixplan.ErrDraftConflict
		}
		result.PullRequestID = item.Number
		result.PullRequestURL = s.pullURL(item.Number)
		result.Closed = item.State == "closed"
		if result.Closed && head == "" {
			head = item.Head.SHA
		}
		if head != item.Head.SHA {
			return result, fixplan.ErrDraftConflict
		}
	}
	if head != "" {
		c, err := s.commit(ctx, head)
		if err != nil {
			return result, err
		}
		m, err := s.readMarker(branch, c)
		if err != nil {
			return result, err
		}
		result.DraftHead, result.BaseRevision, result.AppliedOccurrences, result.CandidateID = head, m.Base, m.Occurrences, m.Candidate
	}
	return result, nil
}

func (s session) validPull(value pull, branch string) bool {
	return value.ID > 0 && value.Number > 0 && (value.State == "closed" || value.State == "open" && value.Draft) &&
		value.Head.Repo != nil && value.Head.Repo.ID == s.repository.ID && value.Head.Ref == branch && revisionPattern.MatchString(value.Head.SHA) &&
		value.Base.Repo != nil && value.Base.Repo.ID == s.repository.ID && value.Base.Ref == s.repository.Branch
}

func (s session) pullURL(number int64) string {
	return "https://github.com/" + s.repository.Name + "/pull/" + strconv.FormatInt(number, 10)
}

func (p *Provider) Reconcile(ctx context.Context, grant fixplan.WriterGrant, change fixplan.DraftChange) (value fixplan.DraftLookup, err error) {
	if p == nil || p.readOnly {
		return value, fixplan.ErrWriterUnavailable
	}
	if !fixBranchPattern.MatchString(change.Branch) || !revisionPattern.MatchString(change.BaseRevision) || len(change.Files) < 1 || len(change.Files) > 32 ||
		!validSelection(change.OccurrenceIDs, change.CandidateID) {
		return value, fixplan.ErrInvalid
	}
	err = p.withRepository(ctx, grant, func(s session) error { value, err = s.reconcile(ctx, change); return err })
	return
}

func validSelection(occurrences []string, candidate string) bool {
	if len(occurrences) < 1 || len(occurrences) > 32 || candidate != "" && !candidatePattern.MatchString(candidate) {
		return false
	}
	for i, occurrence := range occurrences {
		if !occurrencePattern.MatchString(occurrence) || i > 0 && occurrence <= occurrences[i-1] {
			return false
		}
	}
	return true
}

func (s session) reconcile(ctx context.Context, change fixplan.DraftChange) (fixplan.DraftLookup, error) {
	initial, err := s.find(ctx, change.Branch)
	if err != nil {
		return initial, err
	}
	if initial.DraftHead != change.ExpectedHead || initial.PullRequestID != change.ExistingPR || initial.Closed ||
		change.ExistingPRURL != "" && initial.PullRequestURL != change.ExistingPRURL {
		return initial, fixplan.ErrDraftConflict
	}
	checkBase := func() error {
		current, err := s.branch(ctx, s.repository.Branch)
		if err != nil {
			return err
		}
		if current != change.BaseRevision {
			return fixplan.ErrStale
		}
		return nil
	}
	if err := checkBase(); err != nil {
		return initial, err
	}
	head := initial.DraftHead
	if head == "" || !slices.Equal(initial.AppliedOccurrences, change.OccurrenceIDs) || initial.CandidateID != change.CandidateID {
		head, err = s.writeCommit(ctx, change)
		if err != nil {
			return initial, err
		}
		if err := checkBase(); err != nil {
			return initial, err
		}
		var updated ref
		if initial.DraftHead == "" {
			err = s.requestRepo(ctx, http.MethodPost, "/git/refs", nil, map[string]string{"ref": "refs/heads/" + change.Branch, "sha": head}, &updated, http.StatusCreated)
		} else {
			err = s.requestRepo(ctx, http.MethodPatch, "/git/refs/heads/"+escapePath(change.Branch), nil, struct {
				SHA   string `json:"sha"`
				Force bool   `json:"force"`
			}{SHA: head}, &updated, http.StatusOK)
		}
		if err != nil {
			return initial, err
		}
		if updated.Name != "refs/heads/"+change.Branch || updated.Object.SHA != head {
			return initial, errResponse
		}
	}
	number := initial.PullRequestID
	if number == 0 {
		if err := checkBase(); err != nil {
			return initial, err
		}
		var created pull
		input := struct {
			Title string `json:"title"`
			Body  string `json:"body"`
			Head  string `json:"head"`
			Base  string `json:"base"`
			Draft bool   `json:"draft"`
		}{"Review Zasp fix", "Review the selected changes. Production verification requires independent evidence.", change.Branch, s.repository.Branch, true}
		if err = s.requestRepo(ctx, http.MethodPost, "/pulls", nil, input, &created, http.StatusCreated); err != nil {
			return initial, err
		}
		if !s.validPull(created, change.Branch) || created.Head.SHA != head {
			return initial, errResponse
		}
		number = created.Number
	}
	return fixplan.DraftLookup{PullRequestID: number, PullRequestURL: s.pullURL(number), BaseRevision: change.BaseRevision, DraftHead: head, AppliedOccurrences: slices.Clone(change.OccurrenceIDs), CandidateID: change.CandidateID}, nil
}

func (s session) writeCommit(ctx context.Context, change fixplan.DraftChange) (string, error) {
	baseline, err := s.commit(ctx, change.BaseRevision)
	if err != nil {
		return "", err
	}
	var current struct {
		SHA       string `json:"sha"`
		Truncated bool   `json:"truncated"`
		Tree      []struct {
			Path string `json:"path"`
			Type string `json:"type"`
			Mode string `json:"mode"`
		} `json:"tree"`
	}
	if err = s.requestRepo(ctx, http.MethodGet, "/git/trees/"+baseline.Tree.SHA, url.Values{"recursive": {"1"}}, nil, &current, http.StatusOK); err != nil {
		return "", err
	}
	if current.SHA != baseline.Tree.SHA || current.Truncated || current.Tree == nil {
		return "", errResponse
	}
	modes := make(map[string]string, len(current.Tree))
	for _, entry := range current.Tree {
		if entry.Type == "blob" && (entry.Mode == "100644" || entry.Mode == "100755") {
			modes[entry.Path] = entry.Mode
		}
	}
	type treeEntry struct {
		Path    string `json:"path"`
		Mode    string `json:"mode"`
		Type    string `json:"type"`
		Content string `json:"content"`
	}
	entries := make([]treeEntry, 0, len(change.Files))
	seen := make(map[string]bool, len(change.Files))
	for _, file := range change.Files {
		mode, found := modes[file.Path]
		if !found || seen[file.Path] || len(file.Content) > 1<<20 || !utf8.Valid(file.Content) {
			return "", fixplan.ErrInvalid
		}
		seen[file.Path] = true
		entries = append(entries, treeEntry{file.Path, mode, "blob", string(file.Content)})
	}
	var tree struct {
		SHA string `json:"sha"`
	}
	input := struct {
		BaseTree string      `json:"base_tree"`
		Tree     []treeEntry `json:"tree"`
	}{baseline.Tree.SHA, entries}
	if err = s.requestRepo(ctx, http.MethodPost, "/git/trees", nil, input, &tree, http.StatusCreated); err != nil {
		return "", err
	}
	if !revisionPattern.MatchString(tree.SHA) {
		return "", errResponse
	}
	message, err := s.createMarker(change.Branch, marker{Base: change.BaseRevision, Tree: tree.SHA, Candidate: change.CandidateID, Occurrences: change.OccurrenceIDs})
	if err != nil {
		return "", err
	}
	parent := change.ExpectedHead
	if parent == "" {
		parent = change.BaseRevision
	}
	var next commit
	inputCommit := struct {
		Message string   `json:"message"`
		Tree    string   `json:"tree"`
		Parents []string `json:"parents"`
	}{message, tree.SHA, []string{parent}}
	if err = s.requestRepo(ctx, http.MethodPost, "/git/commits", nil, inputCommit, &next, http.StatusCreated); err != nil {
		return "", err
	}
	if !revisionPattern.MatchString(next.SHA) || next.Tree.SHA != tree.SHA {
		return "", errResponse
	}
	return next.SHA, nil
}
