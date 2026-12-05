package main

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/apiserver"
	"github.com/zasp-ai/zasp-sec/services/platform/connectors/nango"
)

type githubNangoGrantFixture struct{ err error }

func (fixture githubNangoGrantFixture) StartGitHubDiscovery(context.Context, nango.GitHubDiscoveryAttempt, string, string) (nango.OAuthAuthorization, error) {
	return nango.OAuthAuthorization{}, fixture.err
}
func (fixture githubNangoGrantFixture) CompleteGitHubDiscoveryAttempt(context.Context, nango.GitHubDiscoveryAttempt, string, string) error {
	return fixture.err
}
func (fixture githubNangoGrantFixture) WithGitHubDiscoveryUser(_ context.Context, _ nango.GitHubDiscoveryAttempt, proof func([]byte) error) error {
	if fixture.err != nil {
		return fixture.err
	}
	return proof([]byte("synthetic-installer-fixture"))
}

type githubGrantHTTPFixture func(*http.Request) (*http.Response, error)

func (f githubGrantHTTPFixture) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestGitHubNangoTR02BindsInstallerAndRequestedInstallation(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		expected int64
		appID    int64
		count    int
		want     error
	}{
		{"authorized", 101, 77, 1, nil}, {"copied installation", 106, 77, 1, errRuntimeUnavailable},
		{"wrong app", 101, 88, 1, errRuntimeUnavailable}, {"awaiting administrator", 0, 77, 0, apiserver.ErrConnectorOutcomeNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls int
			client := &http.Client{Transport: githubGrantHTTPFixture(func(request *http.Request) (*http.Response, error) {
				calls++
				if request.Method != http.MethodGet || request.URL.Host != "api.github.com" || request.Header.Get("Authorization") != "Bearer synthetic-installer-fixture" {
					t.Fatalf("unexpected provider call %s %s", request.Method, request.URL)
				}
				var body string
				switch request.URL.Path {
				case "/user":
					body = `{"id":501,"login":"test-member","type":"User","provider_extra":true}`
				case "/user/installations":
					if test.count == 0 {
						body = `{"total_count":0,"installations":[]}`
					} else {
						body = `{"total_count":1,"installations":[{"id":101,"app_id":77,"account":{"id":17,"login":"acme","type":"Organization"},"repository_selection":"selected","permissions":{"metadata":"read","actions":"read","contents":"read"},"suspended_at":null}]}`
					}
				default:
					t.Fatal("unexpected provider route")
				}
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
			})}
			provider := &githubNangoProvider{managed: githubNangoGrantFixture{}, http: client, appID: test.appID}
			grant, err := provider.verifiedGrant(context.Background(), nango.GitHubDiscoveryAttempt{}, test.expected)
			if !errors.Is(err, test.want) || calls != 2 {
				t.Fatalf("expected %v, got %v with %d reads", test.want, err, calls)
			}
			if test.want == nil && (grant.ConnectionReference != "ref:github/installation/101" || !strings.Contains(string(grant.Metadata), `"installer_id":501`) || strings.Contains(string(grant.Metadata), "synthetic")) {
				t.Fatalf("invalid grant %#v", grant)
			}
		})
	}
}
