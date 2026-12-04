package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/nango"
)

var nangoGitHubState = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var githubLogin = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$`)

type githubNangoOAuth interface {
	StartGitHubDiscovery(context.Context, nango.GitHubDiscoveryAttempt, string, string) (nango.OAuthAuthorization, error)
	CompleteGitHubDiscoveryAttempt(context.Context, nango.GitHubDiscoveryAttempt, string, string) error
	WithGitHubDiscoveryUser(context.Context, nango.GitHubDiscoveryAttempt, func([]byte) error) error
}

type githubNangoProvider struct {
	*githubOAuthProvider
	managed              githubNangoOAuth
	http                 *http.Client
	attempt              nango.GitHubDiscoveryAttempt
	appSlug, callbackURL string
	appID                int64
}

func addGitHubNangoProvider(config RuntimeConfig, resources *nangoConnectorResources, httpClient *http.Client, providers map[string]apiserver.ConnectorOAuthProviderDefinition, checks map[string]apiserver.ConnectorCapabilityCheck) error {
	appID, idErr := strconv.ParseInt(config.GitHubAppID, 10, 64)
	callback := config.PublicOrigin + "/api/v1/integrations/oauth/callback"
	definition := providers["github"]
	native, ok := definition.Provider.(*githubOAuthProvider)
	check := checks["github"]
	if resources == nil || resources.connection == nil || httpClient == nil || !ok || check == nil || idErr != nil || appID < 1 || appID > 1<<53 || !githubLogin.MatchString(config.GitHubNangoAppSlug) ||
		strings.ToLower(config.GitHubNangoAppSlug) != config.GitHubNangoAppSlug || !nango.ValidPublicCallbackURL(callback) {
		return errRuntimeUnavailable
	}
	ready, err := newCachedNangoCapabilityCheck(func(ctx context.Context) error {
		return resources.connection.CheckReadiness(ctx, nango.ReadinessRequest{
			NangoBaseURL: config.NangoBaseURL, ServiceSecretReference: config.NangoServiceSecretReference, Environment: config.NangoEnvironment,
			ConnectorKey: nango.GitHubDiscoveryConnectorKey, Provider: nango.GitHubDiscoveryConnectorKey,
		})
	}, 30*time.Second, func() time.Time { return time.Now().UTC() })
	if err != nil {
		return err
	}
	definition.Provider = &githubNangoProvider{
		githubOAuthProvider: native, managed: resources.connection, http: httpClient, appID: appID, appSlug: config.GitHubNangoAppSlug, callbackURL: callback,
		attempt: nango.GitHubDiscoveryAttempt{NangoBaseURL: config.NangoBaseURL, ServiceSecretReference: config.NangoServiceSecretReference, Environment: config.NangoEnvironment},
	}
	providers["github"] = definition
	checks["github"] = func(ctx context.Context) error { return errors.Join(check(ctx), ready(ctx)) }
	return nil
}

func (*githubNangoProvider) AcceptsGitHubSetupCallback() {}

func (provider *githubNangoProvider) StartAuthorization(ctx context.Context, input apiserver.ConnectorAuthorizationStart) (apiserver.ConnectorAuthorizationTarget, error) {
	if provider == nil || input.Scope.Validate() != nil || input.ConnectorKey != "github" || input.AuthorityProvider != "github" {
		return apiserver.ConnectorAuthorizationTarget{}, errRuntimeUnavailable
	}
	attempt := provider.attempt
	attempt.Binding, attempt.PrincipalID = nangoConnectionBinding(input.Scope, input.IntegrationID, input.AttemptID), input.PrincipalID
	result, err := provider.managed.StartGitHubDiscovery(ctx, attempt, provider.appSlug, provider.callbackURL)
	if err != nil || !nangoGitHubState.MatchString(result.State) {
		return apiserver.ConnectorAuthorizationTarget{}, errRuntimeUnavailable
	}
	return apiserver.ConnectorAuthorizationTarget{URL: result.URL, State: result.State, ExpiresAt: result.ExpiresAt}, nil
}

func (provider *githubNangoProvider) CompleteAuthorization(ctx context.Context, input apiserver.ConnectorAuthorizationCompletion) (apiserver.ConnectorOAuthGrant, error) {
	if provider == nil || input.Scope.Validate() != nil || input.ConnectorKey != "github" || input.AuthorityProvider != "github" {
		return apiserver.ConnectorOAuthGrant{}, errRuntimeUnavailable
	}
	if !nangoGitHubState.MatchString(input.State) {
		if input.GitHubInstallationID != 0 || provider.githubOAuthProvider == nil {
			return apiserver.ConnectorOAuthGrant{}, errRuntimeUnavailable
		}
		return provider.githubOAuthProvider.Complete(ctx, input.EffectID, input.Code, input.Verifier)
	}
	attempt := provider.attempt
	attempt.Binding, attempt.PrincipalID = nangoConnectionBinding(input.Scope, input.IntegrationID, input.AttemptID), input.PrincipalID
	if err := provider.managed.CompleteGitHubDiscoveryAttempt(ctx, attempt, input.State, input.Code); err != nil {
		return apiserver.ConnectorOAuthGrant{}, errRuntimeUnavailable
	}
	grant, err := provider.verifiedGrant(ctx, attempt, input.GitHubInstallationID)
	if errors.Is(err, nango.ErrConnectionNotFound) && input.GitHubInstallationID == 0 {
		return apiserver.ConnectorOAuthGrant{}, apiserver.ErrConnectorOutcomeNotFound
	}
	if err != nil && input.GitHubInstallationID != 0 {
		return apiserver.ConnectorOAuthGrant{}, apiserver.ErrConnectorBindingMismatch
	}
	return grant, err
}

func (provider *githubNangoProvider) RecoverAuthorization(ctx context.Context, input apiserver.ConnectorAuthorizationRecovery) (apiserver.ConnectorOAuthGrant, error) {
	if provider == nil || input.Scope.Validate() != nil || input.ConnectorKey != "github" || input.AuthorityProvider != "github" {
		return apiserver.ConnectorOAuthGrant{}, errRuntimeUnavailable
	}
	attempt := provider.attempt
	attempt.Binding, attempt.PrincipalID = nangoConnectionBinding(input.Scope, input.IntegrationID, input.AttemptID), input.PrincipalID
	grant, err := provider.verifiedGrant(ctx, attempt, 0)
	if errors.Is(err, nango.ErrConnectionNotFound) {
		if provider.githubOAuthProvider != nil {
			if native, nativeErr := provider.githubOAuthProvider.Recover(ctx, input.EffectID); nativeErr == nil {
				return native, nil
			}
		}
		return apiserver.ConnectorOAuthGrant{}, apiserver.ErrConnectorOutcomeNotFound
	}
	return grant, err
}

func (provider *githubNangoProvider) verifiedGrant(ctx context.Context, attempt nango.GitHubDiscoveryAttempt, expectedID int64) (apiserver.ConnectorOAuthGrant, error) {
	var installation githubUserInstallation
	var installer githubUserIdentity
	err := provider.managed.WithGitHubDiscoveryUser(ctx, attempt, func(token []byte) error {
		if err := readGitHubUserJSON(ctx, provider.http, token, "/user", &installer); err != nil || !validGitHubActor(installer) {
			return errRuntimeUnavailable
		}
		selected, err := provider.selectInstallation(ctx, token, expectedID)
		installation = selected
		return err
	})
	if errors.Is(err, nango.ErrConnectionNotFound) || errors.Is(err, apiserver.ErrConnectorOutcomeNotFound) {
		return apiserver.ConnectorOAuthGrant{}, err
	}
	if err != nil || !provider.validInstallation(installation) || !validGitHubActor(installer) {
		return apiserver.ConnectorOAuthGrant{}, errRuntimeUnavailable
	}
	metadata, err := json.Marshal(map[string]any{
		"account_login": installation.Account.Login, "account_type": installation.Account.Type, "account_id": installation.Account.ID,
		"installer_id": installer.ID, "source": "nango", "installation_id": installation.ID, "app_id": provider.appID,
		"permissions": installation.Permissions, "repository_selection": installation.RepositorySelection,
	})
	id := strconv.FormatInt(installation.ID, 10)
	return apiserver.ConnectorOAuthGrant{ConnectionReference: "ref:github/installation/" + id, ProviderSubject: "installation:" + id, CredentialClass: "github_installation_reference", Metadata: metadata}, err
}

type githubUserIdentity struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Type  string `json:"type"`
}

type githubUserInstallation struct {
	ID                  int64              `json:"id"`
	AppID               int64              `json:"app_id"`
	Account             githubUserIdentity `json:"account"`
	RepositorySelection string             `json:"repository_selection"`
	Permissions         map[string]string  `json:"permissions"`
	SuspendedAt         *string            `json:"suspended_at"`
}

func validGitHubActor(value githubUserIdentity) bool {
	return value.ID > 0 && value.ID <= 1<<53 && value.Type == "User" && githubLogin.MatchString(value.Login)
}

func (provider *githubNangoProvider) validInstallation(value githubUserInstallation) bool {
	return value.ID > 0 && value.ID <= 1<<53 && value.AppID == provider.appID && value.Account.ID > 0 && value.Account.ID <= 1<<53 && githubLogin.MatchString(value.Account.Login) && value.SuspendedAt == nil &&
		validGitHubInstallationAuthority(value.Account.Type, value.RepositorySelection, value.Permissions)
}

func (provider *githubNangoProvider) selectInstallation(ctx context.Context, token []byte, expectedID int64) (githubUserInstallation, error) {
	// The user's authorized installation list is independent of the Nango
	// callback. A copied installation ID or an ambiguous approval is refused.
	var page struct {
		Total         *int                     `json:"total_count"`
		Installations []githubUserInstallation `json:"installations"`
	}
	if err := readGitHubUserJSON(ctx, provider.http, token, "/user/installations?per_page=100", &page); err != nil || page.Total == nil || *page.Total < 0 || *page.Total != len(page.Installations) || *page.Total > 100 {
		return githubUserInstallation{}, errRuntimeUnavailable
	}
	var selected githubUserInstallation
	for _, candidate := range page.Installations {
		if (expectedID == 0 || candidate.ID == expectedID) && provider.validInstallation(candidate) {
			if selected.ID != 0 {
				return githubUserInstallation{}, errRuntimeUnavailable
			}
			selected = candidate
		}
	}
	if selected.ID == 0 && expectedID == 0 {
		return githubUserInstallation{}, apiserver.ErrConnectorOutcomeNotFound
	}
	if selected.ID == 0 {
		return githubUserInstallation{}, errRuntimeUnavailable
	}
	return selected, nil
}

func readGitHubUserJSON(ctx context.Context, client *http.Client, token []byte, path string, output any) error {
	if ctx == nil || client == nil || len(token) < 16 || len(token) > 256 {
		return errRuntimeUnavailable
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com"+path, nil)
	if err != nil {
		return errRuntimeUnavailable
	}
	request.Header.Set("Authorization", "Bearer "+string(token))
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	response, err := client.Do(request)
	if err != nil || response == nil {
		return errRuntimeUnavailable
	}
	defer response.Body.Close()
	const maximum = 1 << 20
	payload, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	defer clear(payload)
	if err != nil || len(payload) > maximum || response.StatusCode != http.StatusOK || response.Header.Get("Location") != "" || !strings.HasPrefix(response.Header.Get("Content-Type"), "application/json") || json.Unmarshal(payload, output) != nil {
		return errRuntimeUnavailable
	}
	return nil
}
