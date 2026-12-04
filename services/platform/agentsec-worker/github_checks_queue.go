//go:build !siteworker

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strconv"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubchecks"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubdiscovery"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

const (
	claimGitHubCheckSQL   = `SELECT zasp_code_cloud.github_claim_check($1::uuid)`
	currentGitHubCheckSQL = `SELECT zasp_code_cloud.github_current_check($1,$2,$3,$4,$5,$6,$7::uuid,$8)`
	journalGitHubCheckSQL = `SELECT zasp_code_cloud.github_journal_check($1,$2,$3,$4,$5,$6,$7::uuid,$8,$9,$10,$11,$12)`
	finishGitHubCheckSQL  = `SELECT zasp_code_cloud.github_finish_check($1,$2,$3,$4,$5,$6,$7::uuid,$8,$9,$10,$11,$12,$13,$14,$15)`
)

type githubChecksQueue struct {
	base     workerProcessor
	database apiserver.JSONDatabase
	provider *githubchecks.Client
	assessor *githubdiscovery.InstallationCollectionAPI
	feed     *githubdiscovery.PinnedNPMAdvisories
	secrets  discoverySecretReader
	keys     map[int64]string
	fixApp   int64
}

func checksWorkerConfigured(config workerRuntimeConfig) bool {
	return config.GitHubChecksReadAppID != "" || config.GitHubChecksReadKeyReference != "" || config.GitHubChecksWriteAppID != "" || config.GitHubChecksWriteKeyReference != ""
}

func validGitHubChecksWorkerConfig(config workerRuntimeConfig) bool {
	if !checksWorkerConfigured(config) {
		return true
	}
	read, readErr := strconv.ParseInt(config.GitHubChecksReadAppID, 10, 64)
	write, writeErr := strconv.ParseInt(config.GitHubChecksWriteAppID, 10, 64)
	readKey, writeKey := config.GitHubChecksReadKeyReference, config.GitHubChecksWriteKeyReference
	return config.Mode == workerModeDiscovery && config.GitHubAdvisorySnapshotFile != "" && config.GitHubAdvisorySnapshotSHA256 != "" &&
		readErr == nil && writeErr == nil && read > 0 && write > 0 && read < 1<<53 && write < 1<<53 &&
		strconv.FormatInt(read, 10) == config.GitHubChecksReadAppID && strconv.FormatInt(write, 10) == config.GitHubChecksWriteAppID &&
		config.GitHubChecksReadAppID != config.GitHubAppID && config.GitHubChecksWriteAppID != config.GitHubAppID &&
		config.GitHubChecksReadAppID != config.GitHubFixAppID && config.GitHubChecksWriteAppID != config.GitHubFixAppID &&
		validDiscoveryCredentialReference(readKey, "ref:github/checks/") && validDiscoveryCredentialReference(writeKey, "ref:github/checks/") &&
		readKey != config.GitHubPrivateKeyReference && writeKey != config.GitHubPrivateKeyReference && (read == write) == (readKey == writeKey)
}

func addGitHubChecksQueue(ctx context.Context, base workerProcessor, db apiserver.JSONDatabase, config workerRuntimeConfig) (workerProcessor, func(), error) {
	if !checksWorkerConfigured(config) {
		return base, func() {}, nil
	}
	baseline, ok := base.(*githubAssessmentQueue)
	if !ok || baseline.feed == nil || baseline.api == nil || baseline.resolver == nil || !validGitHubChecksWorkerConfig(config) {
		return nil, nil, errRuntimeUnavailable
	}
	if body, err := db.QueryJSON(ctx, `SELECT to_jsonb(pg_catalog.to_regprocedure('zasp_code_cloud.github_claim_check(uuid)') IS NOT NULL)`); err != nil || string(body) != "true" {
		return nil, nil, errRuntimeUnavailable
	}
	_, transport, err := newDiscoveryProviderHTTPClient(config.ProviderTimeout)
	if err != nil {
		return nil, nil, errRuntimeUnavailable
	}
	provider, err := githubchecks.NewClient(transport, config.ProviderTimeout, func() time.Time { return time.Now().UTC() })
	if err != nil {
		transport.CloseIdleConnections()
		return nil, nil, errRuntimeUnavailable
	}
	read, _ := strconv.ParseInt(config.GitHubChecksReadAppID, 10, 64)
	write, _ := strconv.ParseInt(config.GitHubChecksWriteAppID, 10, 64)
	fix, _ := strconv.ParseInt(config.GitHubFixAppID, 10, 64)
	return &githubChecksQueue{base: base, database: db, provider: provider, assessor: baseline.api, feed: baseline.feed, secrets: baseline.resolver.config.Secrets,
		keys: map[int64]string{read: config.GitHubChecksReadKeyReference, write: config.GitHubChecksWriteKeyReference}, fixApp: fix}, transport.CloseIdleConnections, nil
}

type queuedGitHubCheck struct {
	OrganizationID       string    `json:"organization_id"`
	WorkspaceID          string    `json:"workspace_id"`
	EnvironmentID        string    `json:"environment_id"`
	IntegrationID        string    `json:"integration_id"`
	RepositoryID         string    `json:"repository_id"`
	ProviderRepositoryID int64     `json:"provider_repository_id"`
	OwnerID              int64     `json:"owner_id"`
	Owner                string    `json:"owner"`
	Repository           string    `json:"repository"`
	DiscoveryAppID       int64     `json:"discovery_app_id"`
	ReadAppID            int64     `json:"read_app_id"`
	ReadInstallationID   int64     `json:"read_installation_id"`
	ChecksAppID          int64     `json:"checks_app_id"`
	ChecksInstallationID int64     `json:"checks_installation_id"`
	Generation           int64     `json:"generation"`
	LockfilePath         string    `json:"lockfile_path"`
	RequiredBranches     []string  `json:"required_branches"`
	PullNumber           int64     `json:"pull_number"`
	HeadSHA              string    `json:"head_sha"`
	BaseBranch           string    `json:"base_branch"`
	LeaseExpiresAt       time.Time `json:"lease_expires_at"`
}

func (queue *githubChecksQueue) RunOnce(ctx context.Context) error {
	return errors.Join(queue.checkOnce(ctx), queue.base.RunOnce(ctx))
}

func (queue *githubChecksQueue) checkOnce(ctx context.Context) error {
	token, err := newWorkerLeaseToken()
	if err != nil {
		return errWorkerExecution
	}
	raw, err := queue.database.QueryJSON(ctx, claimGitHubCheckSQL, token)
	if err != nil || string(raw) == "null" {
		return err
	}
	var job queuedGitHubCheck
	if json.Unmarshal(raw, &job) != nil || !job.LeaseExpiresAt.After(time.Now()) || job.RequiredBranches == nil {
		return errWorkerExecution
	}
	o, e1 := domain.ParseProductID(job.OrganizationID)
	w, e2 := domain.ParseProductID(job.WorkspaceID)
	e, e3 := domain.ParseProductID(job.EnvironmentID)
	_, e4 := domain.ParseProductID(job.IntegrationID)
	_, e5 := domain.ParseProductID(job.RepositoryID)
	scope, e6 := domain.NewScope(o, w, e)
	if errors.Join(e1, e2, e3, e4, e5, e6) != nil {
		return errWorkerExecution
	}
	binding := githubchecks.Binding{Scope: scope, RepositoryID: job.ProviderRepositoryID, OwnerID: job.OwnerID, Owner: job.Owner, Repository: job.Repository,
		DiscoveryAppID: job.DiscoveryAppID, FixAppID: queue.fixApp, ReadAppID: job.ReadAppID, ReadInstallationID: job.ReadInstallationID,
		ChecksAppID: job.ChecksAppID, ChecksInstallationID: job.ChecksInstallationID, Generation: job.Generation, LockfilePath: job.LockfilePath}
	lease := githubCheckLease{database: queue.database, binding: binding, scopeArgs: []any{job.OrganizationID, job.WorkspaceID, job.EnvironmentID, job.IntegrationID, job.RepositoryID, job.HeadSHA, token}}
	broker, err := githubchecks.NewAppBroker(queue.provider, queue.signApp, lease.current)
	if err != nil {
		return errWorkerExecution
	}
	service, err := githubchecks.NewService(githubchecks.ServiceConfig{Client: queue.provider, Assessor: queue.assessor, Advisories: queue.feed,
		Broker: broker, Current: lease.current, Journal: lease, AnalysisTimeout: 45 * time.Second})
	if err != nil {
		return errWorkerExecution
	}
	bounded, cancel := context.WithDeadline(ctx, job.LeaseExpiresAt.Add(-5*time.Second))
	result, failure := service.Run(bounded, githubchecks.Request{Binding: binding, Number: job.PullNumber, ExpectedHeadSHA: job.HeadSHA,
		ExpectedBaseBranch: job.BaseBranch, RequiredBranches: job.RequiredBranches})
	cancel()
	return lease.finish(ctx, result, failure)
}

func (queue *githubChecksQueue) signApp(ctx context.Context, id int64) (string, error) {
	reference := queue.keys[id]
	if reference == "" || id == queue.fixApp {
		return "", githubchecks.ErrDenied
	}
	key, err := queue.secrets.ResolveDiscoverySecret(ctx, reference)
	defer clear(key)
	if err != nil {
		return "", githubchecks.ErrDenied
	}
	return discoveryGitHubAppJWT(strconv.FormatInt(id, 10), key, time.Now().UTC())
}

type githubCheckLease struct {
	database  apiserver.JSONDatabase
	binding   githubchecks.Binding
	scopeArgs []any
}

func (lease githubCheckLease) current(ctx context.Context, binding githubchecks.Binding, capability githubchecks.Capability) error {
	if binding != lease.binding {
		return githubchecks.ErrDenied
	}
	args := append(append([]any(nil), lease.scopeArgs...), string(capability))
	body, err := lease.database.QueryJSON(ctx, currentGitHubCheckSQL, args...)
	if err != nil || string(body) != "true" {
		return githubchecks.ErrDenied
	}
	return nil
}

func (lease githubCheckLease) checkJournal(ctx context.Context, binding githubchecks.Binding, pull githubchecks.PullRequest, externalID, name string, claim bool) (bool, error) {
	if binding != lease.binding || pull.HeadSHA != lease.scopeArgs[5] {
		return false, githubchecks.ErrDenied
	}
	args := append(append([]any(nil), lease.scopeArgs...), pull.Number, pull.BaseBranch, externalID, name, claim)
	body, err := lease.database.QueryJSON(ctx, journalGitHubCheckSQL, args...)
	if err != nil || string(body) != "true" && string(body) != "false" {
		return false, errWorkerExecution
	}
	return string(body) == "true", nil
}

func (lease githubCheckLease) BindCheckContext(ctx context.Context, binding githubchecks.Binding, pull githubchecks.PullRequest, externalID, name string) error {
	if confirmed, err := lease.checkJournal(ctx, binding, pull, externalID, name, false); err != nil || !confirmed {
		return githubchecks.ErrPublicationPending
	}
	return nil
}

func (lease githubCheckLease) ClaimCheckCreation(ctx context.Context, binding githubchecks.Binding, pull githubchecks.PullRequest, externalID, name string) (bool, error) {
	return lease.checkJournal(ctx, binding, pull, externalID, name, true)
}

func (lease githubCheckLease) finish(ctx context.Context, result githubchecks.Result, failure error) error {
	var base, advisoryID, advisoryStatus, requiredID, requiredStatus, reason any
	if result.Pull.BaseSHA != "" {
		base = result.Pull.BaseSHA
	}
	if result.Receipt != nil {
		advisoryID, advisoryStatus = result.Receipt.ID, result.Receipt.Conclusion
	}
	if result.RequiredReceipt != nil {
		requiredID, requiredStatus = result.RequiredReceipt.ID, result.RequiredReceipt.Conclusion
	}
	retry := errors.Is(failure, githubchecks.ErrPublicationPending)
	switch {
	case retry:
		reason = "publication_pending"
	case failure != nil && result.Comparison.Coverage == "complete":
		reason = "checks_access_unverified"
	case result.Comparison.Reason != "":
		reason = result.Comparison.Reason
	}
	args := append(append([]any(nil), lease.scopeArgs...), base, string(result.Enforcement), advisoryID, advisoryStatus, requiredID, requiredStatus, reason, retry)
	body, err := lease.database.QueryJSON(ctx, finishGitHubCheckSQL, args...)
	if err != nil || string(body) != "true" && string(body) != "false" {
		return errWorkerExecution
	}
	return nil
}
