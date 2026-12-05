package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"maps"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubfix"
	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

func validGitHubFixConfig(config RuntimeConfig) bool {
	if config.GitHubFixAppID == "" {
		return config.GitHubFixPrivateKeyReference == "" && config.GitHubFixMarkerKeyReference == "" && config.GitHubFixMode == ""
	}
	fixKey, markerKey := config.GitHubFixPrivateKeyReference, config.GitHubFixMarkerKeyReference
	return (config.GitHubFixMode == "" || config.GitHubFixMode == "write" || config.GitHubFixMode == "reconcile") &&
		githubAppIDPattern.MatchString(config.GitHubFixAppID) && config.GitHubFixAppID != config.GitHubAppID &&
		fixKey != markerKey && fixKey != config.GitHubPrivateKeyReference && markerKey != config.GitHubPrivateKeyReference &&
		fixKey != config.GitHubSecretReference && markerKey != config.GitHubSecretReference &&
		connectorReferencePattern.MatchString(fixKey) && connectorReferencePattern.MatchString(markerKey) &&
		strings.HasPrefix(fixKey, "ref:github/fix/") && strings.HasPrefix(markerKey, "ref:github/fix/") &&
		!strings.Contains(fixKey, "..") && !strings.Contains(markerKey, "..")
}

func newRuntimeGitHubFix(ctx context.Context, config RuntimeConfig, httpClient *http.Client, secrets *connectorProviderSecrets) (fixplan.DraftProvider, error) {
	appID, err := strconv.ParseInt(config.GitHubFixAppID, 10, 64)
	if err != nil || appID < 1 || !validGitHubFixConfig(config) || httpClient == nil || secrets == nil {
		return nil, errRuntimeUnavailable
	}
	if err := secrets.ready(ctx, config.GitHubFixPrivateKeyReference); err != nil {
		return nil, errRuntimeUnavailable
	}
	marker, err := secrets.resolve(ctx, config.GitHubFixMarkerKeyReference)
	if err != nil {
		return nil, errRuntimeUnavailable
	}
	defer clear(marker)
	tokenClient := *httpClient
	tokenClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	exchange := &githubExchangeClient{http: &tokenClient, secrets: secrets, appID: config.GitHubFixAppID, privateKeyReference: config.GitHubFixPrivateKeyReference}
	readOnly := config.GitHubFixMode == "reconcile"
	return githubfix.NewProvider(githubfix.Config{AppID: appID, MarkerKey: marker, Transport: httpClient.Transport,
		ReadOnly: readOnly, Broker: &githubFixCredentialBroker{exchange: exchange, appID: appID, readOnly: readOnly}})
}

type githubFixCredentialBroker struct {
	exchange *githubExchangeClient
	appID    int64
	readOnly bool
}

func (broker *githubFixCredentialBroker) WithFixCredential(ctx context.Context, grant fixplan.WriterGrant, use func(githubfix.Credential) error) error {
	if broker == nil || broker.exchange == nil || ctx == nil || ctx.Err() != nil || use == nil || grant.Scope.Validate() != nil ||
		grant.InstallationID < 1 || grant.GitHubRepositoryID < 1 || grant.Generation < 1 {
		return fixplan.ErrWriterUnavailable
	}
	jwt, err := broker.exchange.appJWT(ctx)
	if err != nil {
		return fixplan.ErrWriterUnavailable
	}
	path := "https://api.github.com/app/installations/" + strconv.FormatInt(grant.InstallationID, 10)
	read, err := githubFixRequest(ctx, http.MethodGet, path, jwt, nil)
	if err != nil {
		return fixplan.ErrWriterUnavailable
	}
	permissions := map[string]string{"contents": "write", "pull_requests": "write", "metadata": "read"}
	var installation struct {
		ID          int64             `json:"id"`
		AppID       int64             `json:"app_id"`
		Target      string            `json:"target_type"`
		SuspendedAt *time.Time        `json:"suspended_at"`
		Permissions map[string]string `json:"permissions"`
	}
	if readFixGitHubJSON(broker.exchange.http, read, http.StatusOK, 128<<10, &installation) != nil || installation.ID != grant.InstallationID ||
		installation.AppID != broker.appID || installation.Target != "Organization" || installation.SuspendedAt != nil ||
		!maps.Equal(installation.Permissions, permissions) {
		return fixplan.ErrWriterUnavailable
	}
	if broker.readOnly {
		permissions = map[string]string{"contents": "read", "pull_requests": "read", "metadata": "read"}
	}
	input := struct {
		RepositoryIDs []int64           `json:"repository_ids"`
		Permissions   map[string]string `json:"permissions"`
	}{
		RepositoryIDs: []int64{grant.GitHubRepositoryID},
		Permissions:   permissions,
	}
	body, _ := json.Marshal(input)
	mint, err := githubFixRequest(ctx, http.MethodPost, path+"/access_tokens", jwt, body)
	if err != nil {
		return fixplan.ErrWriterUnavailable
	}
	var token struct {
		Token        string            `json:"token"`
		Expires      time.Time         `json:"expires_at"`
		Permissions  map[string]string `json:"permissions"`
		Repositories []struct {
			ID int64 `json:"id"`
		} `json:"repositories"`
	}
	if readFixGitHubJSON(broker.exchange.http, mint, http.StatusCreated, 256<<10, &token) != nil || !maps.Equal(token.Permissions, permissions) ||
		len(token.Repositories) != 1 || token.Repositories[0].ID != grant.GitHubRepositoryID ||
		len(token.Token) < 20 || len(token.Token) > 4096 || !token.Expires.After(time.Now().Add(time.Minute)) || token.Expires.After(time.Now().Add(65*time.Minute)) {
		return fixplan.ErrWriterUnavailable
	}
	secret := []byte(token.Token)
	token.Token = ""
	defer clear(secret)
	return use(githubfix.Credential{Token: secret, AppID: broker.appID, InstallationID: installation.ID, RepositoryID: token.Repositories[0].ID,
		Generation: grant.Generation, ExpiresAt: token.Expires, ContentsWrite: !broker.readOnly, PullRequestsWrite: !broker.readOnly, ReadOnly: broker.readOnly})
}

func readFixGitHubJSON(client *http.Client, request *http.Request, status int, maximum int64, target any) error {
	response, err := client.Do(request)
	if err != nil {
		return errRuntimeUnavailable
	}
	defer response.Body.Close()
	mediaType, parameters, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != status || response.Header.Get("Location") != "" || err != nil || mediaType != "application/json" ||
		len(parameters) > 1 || len(parameters) == 1 && !strings.EqualFold(parameters["charset"], "utf-8") {
		return errRuntimeUnavailable
	}
	payload, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	defer clear(payload)
	if err != nil || int64(len(payload)) > maximum || json.Unmarshal(payload, target) != nil {
		return errRuntimeUnavailable
	}
	return nil
}

func githubFixRequest(ctx context.Context, method, path, bearer string, body []byte) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	return request, nil
}
