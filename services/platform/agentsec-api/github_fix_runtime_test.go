package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/connectors/githubfix"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/fixplan"
)

type githubFixFixtureSecrets struct {
	runtimeConnectorSecrets
	key []byte
}

func (secrets githubFixFixtureSecrets) Read(_ context.Context, name string) ([]byte, error) {
	if name != "fixture/github/fix/signing-key" {
		return nil, errRuntimeUnavailable
	}
	return slices.Clone(secrets.key), nil
}

func TestT_P13GitHubFixUsesOnlyDedicatedAppAndOneRepository(t *testing.T) {
	config := RuntimeConfig{GitHubAppID: "77", GitHubPrivateKeyReference: "ref:github/discovery-key", GitHubSecretReference: "ref:github/client-secret"}
	if !validGitHubFixConfig(config) {
		t.Fatal("optional writer must be disabled cleanly")
	}
	config.GitHubFixAppID = "77"
	config.GitHubFixPrivateKeyReference = "ref:github/fix/signing-key"
	config.GitHubFixMarkerKeyReference = "ref:github/fix/marker"
	if validGitHubFixConfig(config) {
		t.Fatal("writer reused discovery app")
	}
	config.GitHubFixAppID = "79"
	if !validGitHubFixConfig(config) {
		t.Fatal("dedicated writer configuration rejected")
	}
	config.GitHubFixMarkerKeyReference = ""
	if validGitHubFixConfig(config) {
		t.Fatal("partial writer configuration accepted")
	}
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	secrets := &connectorProviderSecrets{root: "fixture", driver: githubFixFixtureSecrets{key: key}}
	organization, _ := domain.ParseProductID("pid_01000000-0000-4000-8000-000000000001")
	workspace, _ := domain.ParseProductID("pid_01000000-0000-4000-8000-000000000002")
	environment, _ := domain.ParseProductID("pid_01000000-0000-4000-8000-000000000003")
	scope, err := domain.NewScope(organization, workspace, environment)
	if err != nil {
		t.Fatal(err)
	}
	const permissionJSON = `"contents":"write","pull_requests":"write","metadata":"read"`
	const readPermissionJSON = `"contents":"read","pull_requests":"read","metadata":"read"`
	for _, test := range []struct {
		name, appPermissions, tokenPermissions, repositories string
		calls                                                int
		allowed, readOnly                                    bool
	}{
		{"qualified", permissionJSON, permissionJSON, `[{"id":71,"full_name":"test/one"}]`, 2, true, false},
		{"broader app", permissionJSON + `,"actions":"write"`, permissionJSON, `[{"id":71}]`, 1, false, false},
		{"broader token", permissionJSON, permissionJSON + `,"actions":"write"`, `[{"id":71}]`, 2, false, false},
		{"extra repo", permissionJSON, permissionJSON, `[{"id":71},{"id":72}]`, 2, false, false},
		{"P06 read-only recovery", permissionJSON, readPermissionJSON, `[{"id":71}]`, 2, true, true},
		{"P06 refuses writer token during pause", permissionJSON, permissionJSON, `[{"id":71}]`, 2, false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			calls := 0
			client := &http.Client{Transport: githubGrantHTTPFixture(func(request *http.Request) (*http.Response, error) {
				calls++
				if request.URL.Scheme != "https" || request.URL.Host != "api.github.com" || !strings.HasPrefix(request.Header.Get("Authorization"), "Bearer ey") {
					t.Fatalf("unexpected provider request %s %s", request.Method, request.URL)
				}
				var body string
				status := http.StatusOK
				switch request.Method + " " + request.URL.Path {
				case "GET /app/installations/23":
					body = fmt.Sprintf(`{"id":23,"app_id":79,"target_type":"Organization","suspended_at":null,"permissions":{%s},"events":["pull_request"]}`, test.appPermissions)
				case "POST /app/installations/23/access_tokens":
					var input struct {
						RepositoryIDs []int64           `json:"repository_ids"`
						Permissions   map[string]string `json:"permissions"`
					}
					mode := "write"
					if test.readOnly {
						mode = "read"
					}
					if json.NewDecoder(request.Body).Decode(&input) != nil || !slices.Equal(input.RepositoryIDs, []int64{71}) ||
						!maps.Equal(input.Permissions, map[string]string{"contents": mode, "pull_requests": mode, "metadata": "read"}) {
						t.Fatalf("overbroad provider token request: %#v", input)
					}
					status = http.StatusCreated
					body = fmt.Sprintf(`{"token":"synthetic_qualified_fixture","expires_at":%q,"permissions":{%s},"repositories":%s,"repository_selection":"selected"}`, time.Now().Add(55*time.Minute).Format(time.RFC3339), test.tokenPermissions, test.repositories)
				default:
					t.Fatalf("unexpected provider path %s %s", request.Method, request.URL)
				}
				return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json; charset=utf-8"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			broker := githubFixCredentialBroker{appID: 79, readOnly: test.readOnly, exchange: &githubExchangeClient{http: client, secrets: secrets, appID: "79", privateKeyReference: config.GitHubFixPrivateKeyReference}}
			used := false
			err := broker.WithFixCredential(context.Background(), fixplan.WriterGrant{Scope: scope, InstallationID: 23, GitHubRepositoryID: 71, Generation: 2}, func(credential githubfix.Credential) error {
				used = true
				if credential.AppID != 79 || credential.InstallationID != 23 || credential.RepositoryID != 71 || credential.Generation != 2 ||
					credential.PullRequestsWrite == test.readOnly || credential.ContentsWrite == test.readOnly || credential.ReadOnly != test.readOnly ||
					string(credential.Token) != "synthetic_qualified_fixture" {
					t.Fatal("invalid scoped credential")
				}
				return nil
			})
			if calls != test.calls || used != test.allowed || test.allowed && err != nil || !test.allowed && !errors.Is(err, fixplan.ErrWriterUnavailable) {
				t.Fatalf("unexpected repository token result: calls %d, consumed %t, error %v", calls, used, err)
			}
		})
	}
}
