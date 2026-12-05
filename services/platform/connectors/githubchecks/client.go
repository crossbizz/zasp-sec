package githubchecks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const gitHubAPI = "https://api.github.com"

var outputAdvisoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
var outputPackage = regexp.MustCompile(`^(?:@[a-z0-9_][a-z0-9._-]*/)?[a-z0-9_][a-z0-9._-]*$`)

type Client struct {
	http *http.Client
	now  func() time.Time
}

func NewClient(transport http.RoundTripper, timeout time.Duration, now func() time.Time) (*Client, error) {
	if transport == nil || timeout < 100*time.Millisecond || timeout > 30*time.Second || now == nil || now().IsZero() {
		return nil, ErrInvalid
	}
	return &Client{http: &http.Client{Transport: transport, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, now: now}, nil
}

type pullEndpoint struct {
	SHA        string `json:"sha"`
	Ref        string `json:"ref"`
	Repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
		Owner    struct {
			ID int64 `json:"id"`
		} `json:"owner"`
	} `json:"repo"`
}

func (client *Client) ReadPullRequest(ctx context.Context, binding Binding, credential Credential, number int64, current CurrentAuthority) (PullRequest, error) {
	if client == nil || !binding.valid() || !validID(number) {
		return PullRequest{}, ErrInvalid
	}
	if err := client.admit(ctx, binding, credential, PullRead, current); err != nil {
		return PullRequest{}, err
	}
	var response struct {
		Number int64        `json:"number"`
		State  string       `json:"state"`
		Base   pullEndpoint `json:"base"`
		Head   pullEndpoint `json:"head"`
	}
	if !client.request(ctx, http.MethodGet, repositoryURL(binding)+"/pulls/"+strconv.FormatInt(number, 10), credential.Token, nil, http.StatusOK, &response) {
		return PullRequest{}, ErrProvider
	}
	pull := PullRequest{Number: number, BaseSHA: response.Base.SHA, HeadSHA: response.Head.SHA, BaseBranch: response.Base.Ref}
	if response.Number != number || response.State != "open" || !pull.valid() || !validBranch(response.Head.Ref) ||
		!response.Base.matches(binding) || !response.Head.matches(binding) {
		return PullRequest{}, ErrDenied
	}
	return pull, nil
}

func (endpoint pullEndpoint) matches(binding Binding) bool {
	return endpoint.Repository.ID == binding.RepositoryID && endpoint.Repository.Owner.ID == binding.OwnerID &&
		strings.EqualFold(endpoint.Repository.FullName, binding.Owner+"/"+binding.Repository)
}

func (client *Client) ReadEnforcement(ctx context.Context, binding Binding, credential Credential, branch string, optedIn bool, current CurrentAuthority) Enforcement {
	if !optedIn {
		return EnforcementAdvisory
	}
	if client == nil || !binding.valid() || !validBranch(branch) || client.admit(ctx, binding, credential, RulesRead, current) != nil {
		return EnforcementUnverified
	}
	checkName := RequiredCheckName(branch)
	endpoint := repositoryURL(binding)
	branchPath := "/branches/" + url.PathEscape(branch)
	var identity struct {
		Name      string `json:"name"`
		Protected *bool  `json:"protected"`
	}
	if !client.request(ctx, http.MethodGet, endpoint+branchPath, credential.Token, nil, http.StatusOK, &identity) || identity.Name != branch || identity.Protected == nil ||
		client.admit(ctx, binding, credential, RulesRead, current) != nil {
		return EnforcementUnverified
	}
	var rules []struct {
		Type       string `json:"type"`
		Parameters struct {
			Checks []struct {
				Context string `json:"context"`
				AppID   int64  `json:"integration_id"`
			} `json:"required_status_checks"`
		} `json:"parameters"`
	}
	if !client.request(ctx, http.MethodGet, endpoint+"/rules"+branchPath, credential.Token, nil, http.StatusOK, &rules) || rules == nil ||
		client.admit(ctx, binding, credential, RulesRead, current) != nil {
		return EnforcementUnverified
	}
	// GitHub's effective-rules endpoint includes active applicable rules only.
	for _, rule := range rules {
		if rule.Type == "required_status_checks" {
			if rule.Parameters.Checks == nil {
				return EnforcementUnverified
			}
			for _, check := range rule.Parameters.Checks {
				if check.Context == checkName && check.AppID == binding.ChecksAppID {
					if !*identity.Protected {
						return EnforcementUnverified
					}
					return EnforcementRequired
				}
			}
		}
	}
	if !*identity.Protected {
		return EnforcementDisabled
	}
	var legacy struct {
		Checks []struct {
			Context string `json:"context"`
			AppID   int64  `json:"app_id"`
		} `json:"checks"`
	}
	if !client.request(ctx, http.MethodGet, endpoint+branchPath+"/protection/required_status_checks", credential.Token, nil, http.StatusOK, &legacy) || legacy.Checks == nil ||
		client.admit(ctx, binding, credential, RulesRead, current) != nil {
		return EnforcementUnverified
	}
	for _, check := range legacy.Checks {
		if check.Context == checkName && check.AppID == binding.ChecksAppID {
			return EnforcementRequired
		}
	}
	return EnforcementDisabled
}

type CheckReceipt struct {
	ID         int64
	HeadSHA    string
	ExternalID string
	Conclusion string
}

type providerCheck struct {
	ID         int64  `json:"id"`
	HeadSHA    string `json:"head_sha"`
	Name       string `json:"name"`
	ExternalID string `json:"external_id"`
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
	App        struct {
		ID int64 `json:"id"`
	} `json:"app"`
}

func (check providerCheck) matches(b Binding, pull PullRequest, name, externalID string) bool {
	return validID(check.ID) && check.HeadSHA == pull.HeadSHA && check.Name == name && check.ExternalID == externalID && check.App.ID == b.ChecksAppID
}

func (client *Client) publish(ctx context.Context, binding Binding, credential Credential, pull PullRequest, comparison Comparison, enforcement Enforcement, current CurrentAuthority, journal PublicationJournal) (CheckReceipt, error) {
	if client == nil || !binding.valid() || !pull.valid() || journal == nil {
		return CheckReceipt{}, ErrInvalid
	}
	output, conclusion, valid := checkOutput(comparison, enforcement)
	if !valid {
		return CheckReceipt{}, ErrInvalid
	}
	if err := client.admit(ctx, binding, credential, ChecksWrite, current); err != nil {
		return CheckReceipt{}, err
	}
	checkName := CheckName
	if enforcement == EnforcementRequired {
		checkName = RequiredCheckName(pull.BaseBranch)
	}
	repository := repositoryURL(binding)
	externalID := checkExternalID(binding, pull.HeadSHA, checkName)
	if err := journal.BindCheckContext(ctx, binding, pull, externalID, checkName); err != nil {
		return CheckReceipt{}, err
	}
	query := url.Values{"check_name": {checkName}, "app_id": {strconv.FormatInt(binding.ChecksAppID, 10)}, "filter": {"all"}, "per_page": {"100"}}
	var known struct {
		Total  *int            `json:"total_count"`
		Checks []providerCheck `json:"check_runs"`
	}
	if !client.request(ctx, http.MethodGet, repository+"/commits/"+pull.HeadSHA+"/check-runs?"+query.Encode(), credential.Token, nil, http.StatusOK, &known) ||
		known.Total == nil || known.Checks == nil || *known.Total != len(known.Checks) || len(known.Checks) > 1 {
		return CheckReceipt{}, ErrPublicationPending
	}
	method, endpoint, status := http.MethodPost, repository+"/check-runs", http.StatusCreated
	head, existing := pull.HeadSHA, int64(0)
	if len(known.Checks) == 1 {
		if !known.Checks[0].matches(binding, pull, checkName, externalID) {
			return CheckReceipt{}, ErrPublicationPending
		}
		existing = known.Checks[0].ID
		method, endpoint, status = http.MethodPatch, endpoint+"/"+strconv.FormatInt(existing, 10), http.StatusOK
		head = ""
	} else {
		if err := client.admit(ctx, binding, credential, ChecksWrite, current); err != nil {
			return CheckReceipt{}, err
		}
		admitted, err := journal.ClaimCheckCreation(ctx, binding, pull, externalID, checkName)
		if err != nil || !admitted {
			return CheckReceipt{}, ErrPublicationPending
		}
	}
	if err := client.admit(ctx, binding, credential, ChecksWrite, current); err != nil {
		return CheckReceipt{}, err
	}
	request := struct {
		Name        string    `json:"name"`
		HeadSHA     string    `json:"head_sha,omitempty"`
		ExternalID  string    `json:"external_id"`
		Status      string    `json:"status"`
		Conclusion  string    `json:"conclusion"`
		CompletedAt time.Time `json:"completed_at"`
		Output      outputDTO `json:"output"`
	}{checkName, head, externalID, "completed", conclusion, client.now().UTC(), output}
	var result providerCheck
	if !client.request(ctx, method, endpoint, credential.Token, request, status, &result) ||
		!result.matches(binding, pull, checkName, externalID) || existing != 0 && result.ID != existing || result.Status != "completed" || result.Conclusion != conclusion {
		return CheckReceipt{}, ErrPublicationPending
	}
	return CheckReceipt{ID: result.ID, HeadSHA: result.HeadSHA, ExternalID: result.ExternalID, Conclusion: result.Conclusion}, nil
}

type outputDTO struct {
	Title   string `json:"title"`
	Summary string `json:"summary"`
}

func checkOutput(comparison Comparison, enforcement Enforcement) (outputDTO, string, bool) {
	if enforcement != EnforcementAdvisory && enforcement != EnforcementRequired && enforcement != EnforcementDisabled && enforcement != EnforcementUnverified {
		return outputDTO{}, "", false
	}
	if comparison.Coverage != "complete" {
		if len(comparison.New) != 0 || comparison.Coverage != "partial" && comparison.Coverage != "timed_out" {
			return outputDTO{}, "", false
		}
		conclusion := "neutral"
		if enforcement == EnforcementRequired {
			conclusion = "action_required"
		}
		summary := "The base and head could not both be assessed. Advisory introductions remain unknown."
		if comparison.Coverage == "timed_out" {
			summary = "Assessment timed out before both exact revisions could be compared. Advisory introductions remain unknown."
		}
		return outputDTO{Title: "Incomplete dependency comparison", Summary: summary}, conclusion, true
	}
	if comparison.Reason != "" || len(comparison.New) > 10_000 {
		return outputDTO{}, "", false
	}
	if len(comparison.New) == 0 {
		return outputDTO{Title: "No new npm advisories", Summary: "Both exact revisions were assessed against the same pinned advisory snapshot."}, "success", true
	}
	var summary strings.Builder
	fmt.Fprintf(&summary, "%d new npm package advisory matches.\n", len(comparison.New))
	for index, row := range comparison.New {
		if len(row.Package) > 214 || !outputPackage.MatchString(row.Package) || !outputAdvisoryID.MatchString(row.AdvisoryID) {
			return outputDTO{}, "", false
		}
		if index < 50 {
			fmt.Fprintf(&summary, "\n- `%s` in `%s`", row.AdvisoryID, row.Package)
		}
	}
	if len(comparison.New) > 50 {
		fmt.Fprintf(&summary, "\n\n%d additional matches omitted.", len(comparison.New)-50)
	}
	conclusion := "neutral"
	if enforcement == EnforcementRequired {
		conclusion = "failure"
	}
	return outputDTO{Title: "New npm advisories", Summary: summary.String()}, conclusion, true
}

func checkExternalID(binding Binding, head, name string) string {
	identity := fmt.Sprintf("zasp-pr-advisory-v1\x00%s\x00%s\x00%s\x00%d\x00%s\x00%s", binding.Scope.OrganizationID().String(), binding.Scope.WorkspaceID().String(), binding.Scope.EnvironmentID().String(), binding.RepositoryID, head, name)
	digest := sha256.Sum256([]byte(identity))
	return "zasp-pr-advisory-v1:" + hex.EncodeToString(digest[:])
}

// RequiredCheckName separates a branch's gated result from advisory checks
// that can appear on the same commit in other pull requests.
func RequiredCheckName(branch string) string {
	if !validBranch(branch) {
		return ""
	}
	if len(branch) <= 70 {
		return "Zasp required / " + branch
	}
	digest := sha256.Sum256([]byte(branch))
	return "Zasp required SHA256 / " + hex.EncodeToString(digest[:16])
}

func repositoryURL(binding Binding) string {
	return gitHubAPI + "/repos/" + url.PathEscape(binding.Owner) + "/" + url.PathEscape(binding.Repository)
}

func (client *Client) admit(ctx context.Context, binding Binding, credential Credential, capability Capability, current CurrentAuthority) error {
	if ctx == nil || ctx.Err() != nil || current == nil || !binding.credentialMatches(credential, capability, client.now()) || current(ctx, binding, capability) != nil {
		return ErrDenied
	}
	return nil
}

func (client *Client) request(ctx context.Context, method, endpoint string, bearer []byte, payload any, status int, target any) bool {
	var body []byte
	if payload != nil {
		var err error
		body, err = json.Marshal(payload)
		if err != nil || len(body) > 32<<10 {
			return false
		}
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil || request.URL.Scheme != "https" || request.URL.Host != "api.github.com" || request.URL.User != nil || request.URL.Fragment != "" {
		return false
	}
	request.Header.Set("Authorization", "Bearer "+string(bearer))
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if len(body) != 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.http.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	contentType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != status || response.Header.Get("Location") != "" || err != nil || contentType != "application/json" {
		return false
	}
	const maximumResponse = 1 << 20
	data, err := io.ReadAll(io.LimitReader(response.Body, maximumResponse+1))
	defer clear(data)
	return err == nil && len(data) <= maximumResponse && json.Unmarshal(data, target) == nil && ctx.Err() == nil
}
