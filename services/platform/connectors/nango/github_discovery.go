package nango

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

const GitHubDiscoveryConnectorKey = "github-app-oauth"

var githubAppSlug = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$`)

// GitHubDiscoveryAttempt identifies the already-authorized setup attempt. The
// caller must load it under the initiating principal and environment.
type GitHubDiscoveryAttempt struct {
	NangoBaseURL, ServiceSecretReference, Environment string
	Binding                                           ConnectionBinding
	PrincipalID                                       string
}

// StartGitHubDiscovery creates a discovery-only Nango session and returns the
// GitHub installation redirect. The Connect endpoint stays cluster-private in
// the auth/proxy deployment.
func (client *ProductionConnectionClient) StartGitHubDiscovery(ctx context.Context, attempt GitHubDiscoveryAttempt, appSlug, callbackURL string) (OAuthAuthorization, error) {
	if !attempt.valid() || !githubAppSlug.MatchString(appSlug) {
		return OAuthAuthorization{}, ErrInvalid
	}
	app := "/apps/" + appSlug
	return client.startOAuth(ctx, OAuthStartRequest{
		NangoBaseURL: attempt.NangoBaseURL, ServiceSecretReference: attempt.ServiceSecretReference, Environment: attempt.Environment,
		ConnectorKey: GitHubDiscoveryConnectorKey, Provider: GitHubDiscoveryConnectorKey, Binding: attempt.Binding,
		AuthorizationHost: "github.com", AuthorizationPath: app + "/installations/new", CallbackURL: callbackURL,
		ConnectionParams: map[string]string{"appPublicLink": "https://github.com" + app},
	}, attempt.tags())
}

// GitHubDiscoveryReadback proves only that Nango recorded the scoped attempt.
// It carries no grant or credentials. Activation also requires independent
// GitHub proof of installer identity, installation and repository permissions.
type GitHubDiscoveryReadback struct {
	ConnectionReference string
}

// ReadGitHubDiscoveryAttempt looks up the saved attempt by server-issued
// authority. The browser never supplies a Nango connection identifier.
func (client *ProductionConnectionClient) ReadGitHubDiscoveryAttempt(ctx context.Context, attempt GitHubDiscoveryAttempt) (GitHubDiscoveryReadback, error) {
	if client == nil || client.resolver == nil || client.client == nil || ctx == nil || ctx.Err() != nil || !attempt.valid() {
		return GitHubDiscoveryReadback{}, ErrInvalid
	}
	secret, err := client.resolver.Resolve(ctx, attempt.ServiceSecretReference)
	defer clear(secret)
	if err != nil || !validServiceSecret(secret) {
		return GitHubDiscoveryReadback{}, ErrConnection
	}
	endUserID := nangoEndUserID(attempt.Binding)
	query := url.Values{
		"endUserId": {endUserID}, "integrationId": {GitHubDiscoveryConnectorKey}, "limit": {"2"}, "page": {"0"},
	}
	var response struct {
		Connections []nangoPublicConnection `json:"connections"`
	}
	if err := client.doJSON(ctx, http.MethodGet, attempt.NangoBaseURL+"/connection?"+query.Encode(), secret, nil, http.StatusOK, &response); err != nil || response.Connections == nil {
		return GitHubDiscoveryReadback{}, ErrConnection
	}
	if len(response.Connections) == 0 {
		return GitHubDiscoveryReadback{}, ErrConnectionNotFound
	}
	if len(response.Connections) != 1 || !attempt.validReadback(response.Connections[0], endUserID) {
		return GitHubDiscoveryReadback{}, ErrConnection
	}
	return GitHubDiscoveryReadback{ConnectionReference: "ref:nango/connection/" + response.Connections[0].ConnectionID}, nil
}

func (attempt GitHubDiscoveryAttempt) valid() bool {
	return productIDPattern.MatchString(attempt.PrincipalID) && validNangoAuthority(attempt.NangoBaseURL, attempt.ServiceSecretReference, attempt.Environment, GitHubDiscoveryConnectorKey, GitHubDiscoveryConnectorKey, attempt.Binding)
}

func (attempt GitHubDiscoveryAttempt) tags() map[string]string {
	return map[string]string{
		"origin": "zasp", "zasp_actor": attempt.PrincipalID, "zasp_attempt": attempt.Binding.AttemptID,
		"zasp_environment": attempt.Binding.EnvironmentID, "zasp_integration": attempt.Binding.IntegrationID,
		"zasp_tenant": attempt.Binding.OrganizationID, "zasp_workspace": attempt.Binding.WorkspaceID,
	}
}

func (attempt GitHubDiscoveryAttempt) validReadback(connection nangoPublicConnection, endUserID string) bool {
	organizationID := nangoOrganizationID(attempt.Binding)
	created, err := time.Parse(time.RFC3339Nano, connection.Created)
	if err != nil || created.Location() != time.UTC || connection.ID < 1 || !ValidConnectionReference("ref:nango/connection/"+connection.ConnectionID) ||
		connection.Provider != GitHubDiscoveryConnectorKey || connection.ProviderConfigKey != GitHubDiscoveryConnectorKey || len(connection.Errors) != 0 ||
		connection.EndUser.ID != endUserID || connection.EndUser.DisplayName != nil || connection.EndUser.Email != nil || connection.EndUser.Organization.ID != organizationID || connection.EndUser.Organization.DisplayName != nil {
		return false
	}
	if string(connection.Metadata) != "null" {
		var metadata map[string]json.RawMessage
		if json.Unmarshal(connection.Metadata, &metadata) != nil || metadata == nil || len(metadata) != 0 {
			return false
		}
	}
	tags := attempt.tags()
	if !maps.Equal(connection.EndUser.Tags, tags) {
		return false
	}
	tags["end_user_id"] = endUserID
	tags["organization_id"] = organizationID
	return maps.Equal(connection.Tags, tags)
}
