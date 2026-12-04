package nango

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const discoveryOAuthCallback = "https://app.example.test/api/v1/integrations/oauth/callback"

func githubNangoFixture() GitHubDiscoveryAttempt {
	return GitHubDiscoveryAttempt{
		NangoBaseURL: "https://nango.connector.svc.cluster.local:8443", ServiceSecretReference: "ref:nango/service-key-0001", Environment: "production",
		PrincipalID: "pid_66666666-6666-4666-8666-666666666666",
		Binding: ConnectionBinding{
			OrganizationID: "pid_11111111-1111-4111-8111-111111111111", WorkspaceID: "pid_22222222-2222-4222-8222-222222222222",
			EnvironmentID: "pid_33333333-3333-4333-8333-333333333333", IntegrationID: "pid_44444444-4444-4444-8444-444444444444", AttemptID: "pid_55555555-5555-4555-8555-555555555555",
		},
	}
}

func githubNangoTestClient(t *testing.T, transport roundTripperFunc) *ProductionConnectionClient {
	t.Helper()
	const fakeServiceKey = "00000000-0000-4000-8000-000000000001"
	secret := serviceSecretResolverFunc(func(_ context.Context, _ string) ([]byte, error) { return []byte(fakeServiceKey), nil })
	client, err := newProductionConnectionClientWithHTTP(secret, &http.Client{
		Transport: transport, Timeout: time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	return client
}

func TestGitHubDiscoveryTR01ScopeAndPrivateSession(t *testing.T) {
	t.Parallel()
	attempt := githubNangoFixture()
	const token = "nango_connect_session_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	calls := 0
	client := githubNangoTestClient(t, func(request *http.Request) (*http.Response, error) {
		calls++
		switch calls {
		case 1:
			if request.URL.String() != attempt.NangoBaseURL+"/connect/sessions" || request.Method != http.MethodPost || request.Header.Get("Authorization") == "" {
				t.Fatalf("invalid request target: %s", request.URL)
			}
			var body struct {
				EndUser struct {
					ID   string            `json:"id"`
					Tags map[string]string `json:"tags"`
				} `json:"end_user"`
				Organization struct {
					ID string `json:"id"`
				} `json:"organization"`
				Allowed []string `json:"allowed_integrations"`
			}
			if err := json.NewDecoder(request.Body).Decode(&body); err != nil || len(body.Allowed) != 1 || body.Allowed[0] != GitHubDiscoveryConnectorKey ||
				body.EndUser.ID != nangoEndUserID(attempt.Binding) || body.Organization.ID != nangoOrganizationID(attempt.Binding) || !maps.Equal(body.EndUser.Tags, attempt.tags()) {
				t.Fatalf("scope or allowed integration was not bound: %#v", body)
			}
			return jsonHTTPResponse(http.StatusCreated, `{"data":{"token":"`+token+`","connect_link":"`+attempt.NangoBaseURL+`/connect?session_token=`+token+`","expires_at":"2026-12-03T00:05:00Z"}}`), nil
		case 2:
			if request.URL.Path != "/oauth/connect/"+GitHubDiscoveryConnectorKey || request.Header.Get("Authorization") != "" || request.URL.Query().Get("connect_session_token") != token || request.URL.Query().Get("params[appPublicLink]") != "https://github.com/apps/zasp-discovery" {
				t.Fatalf("wrong private Connect request: %s", request.URL.Path)
			}
			query := url.Values{"state": {"nango_state_12345678"}, "redirect_uri": {discoveryOAuthCallback}}
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://github.com/apps/zasp-discovery/installations/new?" + query.Encode()}}, Body: io.NopCloser(strings.NewReader(""))}, nil
		default:
			t.Fatal("unexpected external request")
			return nil, nil
		}
	})
	unauthorized := attempt
	unauthorized.PrincipalID = ""
	if _, err := client.StartGitHubDiscovery(context.Background(), unauthorized, "zasp-discovery", discoveryOAuthCallback); !errors.Is(err, ErrInvalid) || calls != 0 {
		t.Fatal("invalid actor created a Connect session")
	}
	result, err := client.StartGitHubDiscovery(context.Background(), attempt, "zasp-discovery", discoveryOAuthCallback)
	if err != nil || !strings.HasPrefix(result.URL, "https://github.com/apps/zasp-discovery/installations/new?") || strings.Contains(result.URL, token) || calls != 2 || result.ExpiresAt != client.now().Add(5*time.Minute) {
		t.Fatalf("unexpected GitHub setup result: %#v / %v", result, err)
	}
}

func TestGitHubDiscoveryTR02RequiresBoundServerReadback(t *testing.T) {
	t.Parallel()
	attempt := githubNangoFixture()
	for _, name := range []string{"bound", "absent", "copied attempt", "foreign environment", "wrong actor", "multiple", "provider mismatch", "credentials in metadata"} {
		t.Run(name, func(t *testing.T) {
			endUserID, organizationID := nangoEndUserID(attempt.Binding), nangoOrganizationID(attempt.Binding)
			tags := attempt.tags()
			switch name {
			case "copied attempt":
				tags["zasp_attempt"] = "pid_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			case "foreign environment":
				tags["zasp_environment"] = "pid_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			case "wrong actor":
				tags["zasp_actor"] = "pid_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
			}
			connectionTags := maps.Clone(tags)
			connectionTags["end_user_id"], connectionTags["organization_id"] = endUserID, organizationID
			record := map[string]any{
				"id": 7, "connection_id": "11111111-1111-4111-8111-111111111111", "provider_config_key": GitHubDiscoveryConnectorKey, "provider": GitHubDiscoveryConnectorKey,
				"errors": []any{}, "metadata": nil, "created": "2026-12-03T00:00:00Z", "tags": connectionTags,
				"end_user": map[string]any{"id": endUserID, "tags": tags, "organization": map[string]any{"id": organizationID}},
			}
			records := []any{record}
			wantErr := ErrConnection
			switch name {
			case "bound":
				wantErr = nil
			case "absent":
				records, wantErr = []any{}, ErrConnectionNotFound
			case "multiple":
				records = append(records, record)
			case "provider mismatch":
				record["provider"] = "github"
			case "credentials in metadata":
				record["metadata"] = map[string]string{"access_token": "redacted fixture"}
			}
			client := githubNangoTestClient(t, func(request *http.Request) (*http.Response, error) {
				if request.URL.Path != "/connection" || request.Method != http.MethodGet || request.Header.Get("Authorization") == "" || request.URL.Query().Get("endUserId") != endUserID || request.URL.Query().Get("integrationId") != GitHubDiscoveryConnectorKey || request.URL.Query().Get("connectionId") != "" {
					t.Fatal("unbound Nango lookup")
				}
				body, _ := json.Marshal(map[string]any{"connections": records})
				return jsonHTTPResponse(http.StatusOK, string(body)), nil
			})
			result, err := client.ReadGitHubDiscoveryAttempt(context.Background(), attempt)
			if !errors.Is(err, wantErr) || (result.ConnectionReference != "") != (wantErr == nil) {
				t.Fatalf("readback = %#v / %v, want %v", result, err, wantErr)
			}
		})
	}
}
