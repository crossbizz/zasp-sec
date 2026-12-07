package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDiscoveryIdentityGoogleStartAndVerify(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	org := "organization-test-existing"
	member := "member-test-alex"
	var calls []string
	var callMu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callMu.Lock()
		calls = append(calls, r.URL.Path)
		callMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		var payload map[string]any
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&payload) != nil {
			t.Error("provider request must be a JSON POST")
		}
		switch r.URL.Path {
		case "/v1/b2b/oauth/discovery/authenticate":
			verifier, _ := payload["pkce_code_verifier"].(string)
			if payload["discovery_oauth_token"] != "fixture-code" || len(verifier) != 43 {
				t.Error("Discovery did not bind the provider exchange to the PKCE verifier")
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status_code": 200, "provider_type": "google", "email_address": "alex@example.test",
				"intermediate_session_token": "fixture-intermediate", "intermediate_session_token_expires_at": now.Add(8 * time.Minute),
				"discovered_organizations": []any{
					map[string]any{"member_authenticated": true, "organization": map[string]string{"organization_id": org}, "membership": map[string]any{
						"type": "active_member", "member": map[string]any{"member_id": member, "organization_id": org, "status": "active", "email_address": "alex@example.test", "email_address_verified": true}}},
					map[string]any{"member_authenticated": true, "organization": map[string]string{"organization_id": "organization-test-domain"}, "membership": map[string]string{"type": "eligible_to_join_by_email_domain"}},
					map[string]any{"member_authenticated": false, "organization": map[string]string{"organization_id": "organization-test-mfa"}, "membership": map[string]string{"type": "active_member"}},
				},
			})
		case "/v1/b2b/discovery/intermediate_sessions/exchange":
			if payload["intermediate_session_token"] != "fixture-intermediate" || payload["organization_id"] != org {
				t.Error("exchange did not name the selected provider organization")
			}
			discoveryTestSession(w, now, org, member, true)
		case "/v1/b2b/sessions/authenticate":
			if payload["session_jwt"] != "fixture.jwt.proof" {
				t.Error("full session was not independently checked")
			}
			discoveryTestSession(w, now, org, member, true)
		default:
			t.Error("unexpected provider operation")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	auth, err := NewStytchOAuthAuthenticator(server.URL, "project-test-fixture", "fixture-secret", time.Second, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewStytchDiscoveryProvider(auth, server.URL+"/v1/b2b/public/oauth/google/start", "public-token-test-fixture", "https://product.example.test")
	if err != nil {
		t.Fatal(err)
	}
	state, verifier := strings.Repeat("a", 42)+"A", strings.Repeat("v", 42)+"A"
	redirect, err := provider.StartURL(state, verifier)
	target, parseErr := url.Parse(redirect)
	if err != nil || parseErr != nil || target.Path != "/v1/b2b/public/oauth/google/discovery/start" {
		t.Fatal("wrong Discovery start operation")
	}
	if query := target.Query(); query.Get("discovery_redirect_url") != "https://product.example.test/auth/discovery/callback?state="+state ||
		len(query.Get("pkce_code_challenge")) != 43 || query.Get("organization_id") != "" || query.Get("pkce_code_verifier") != "" {
		t.Fatal("Discovery start has incorrect callback binding")
	}
	verified, err := provider.AuthenticateDiscovery(context.Background(), "fixture-code", verifier)
	if err != nil || verified.Email != "alex@example.test" || !slices.Equal(verified.Memberships, []discoveryProviderMembership{{Organization: org, Member: member}}) || !verified.ExpiresAt.Equal(now.Add(8*time.Minute)) {
		t.Fatal("Discovery did not isolate verified active memberships")
	}
	session, err := provider.ExchangeOrganization(context.Background(), verified.Intermediate, org, member, verified.Email)
	if err != nil || session.Principal.OrganizationReference() != org || session.Principal.MemberReference() != member {
		t.Fatal("exchange did not return the independently verified, selected member")
	}
	callMu.Lock()
	defer callMu.Unlock()
	if !slices.Equal(calls, []string{"/v1/b2b/oauth/discovery/authenticate", "/v1/b2b/discovery/intermediate_sessions/exchange", "/v1/b2b/sessions/authenticate"}) {
		t.Fatal("incorrect provider operation sequence")
	}
}

func TestDiscoveryIdentityRejectsIncompleteOrMismatchedSession(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	for _, tc := range []struct {
		name        string
		exchange    int
		verified    bool
		sessionOrg  string
		sessionCode int
		want        error
	}{
		{"mfa", 200, false, "organization-test-one", 200, errDiscoveryAuthentication},
		{"wrong org", 200, true, "organization-test-two", 200, errDiscoveryAuthentication},
		{"bad signature", 200, true, "organization-test-one", 401, errDiscoveryAuthentication},
		{"session provider unavailable", 200, true, "organization-test-one", 503, errDiscoveryUnavailable},
		{"rate limit", 429, false, "", 0, errDiscoveryUnavailable},
		{"provider unavailable", 503, false, "", 0, errDiscoveryUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/b2b/discovery/intermediate_sessions/exchange":
					if tc.exchange != 200 {
						w.WriteHeader(tc.exchange)
						return
					}
					discoveryTestSession(w, now, "organization-test-one", "member-test-alex", tc.verified)
				case "/v1/b2b/sessions/authenticate":
					if !tc.verified {
						t.Error("performed full-session verification without a completed exchange")
					}
					if tc.sessionCode != 200 {
						w.WriteHeader(tc.sessionCode)
						return
					}
					discoveryTestSession(w, now, tc.sessionOrg, "member-test-alex", true)
				default:
					t.Error("unexpected provider operation")
				}
			}))
			defer server.Close()
			auth, err := NewStytchOAuthAuthenticator(server.URL, "project-test-fixture", "fixture-secret", time.Second, func() time.Time { return now })
			if err != nil {
				t.Fatal(err)
			}
			provider, err := NewStytchDiscoveryProvider(auth, server.URL+"/v1/b2b/public/oauth/google/start", "public-token-test-fixture", "https://product.example.test")
			if err != nil {
				t.Fatal(err)
			}
			_, err = provider.ExchangeOrganization(context.Background(), "fixture-intermediate", "organization-test-one", "member-test-alex", "alex@example.test")
			if !errors.Is(err, tc.want) {
				t.Errorf("wrong error class: %v", err)
			}
		})
	}
}

func discoveryTestSession(w http.ResponseWriter, now time.Time, org, member string, authenticated bool) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status_code": 200, "member_authenticated": authenticated, "session_jwt": "fixture.jwt.proof", "member_id": member,
		"organization": map[string]string{"organization_id": org},
		"member":       map[string]any{"member_id": member, "organization_id": org, "status": "active", "email_address": "alex@example.test", "email_address_verified": true},
		"member_session": map[string]any{
			"member_session_id": "member-session-test-fixture", "member_id": member, "organization_id": org,
			"started_at": now.Add(-time.Second), "expires_at": now.Add(time.Hour),
			"authentication_factors": []any{map[string]string{"type": "oauth", "delivery_method": "oauth_google"}},
		},
	})
}

func TestDiscoveryIdentityRecoversOnlyTheExactProviderReservation(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Millisecond)
	reservation := discoveryReservation{
		OrganizationID: "pid_71000000-0000-4000-8000-000000000001",
		Name:           "Fixture Team", Kind: "team", Nonce: strings.Repeat("b", 64),
	}
	const providerOrganization = "organization-test-reserved"
	var mu sync.Mutex
	mismatched := false
	var creates, lookups int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/b2b/discovery/organizations/create":
			creates++
			var body map[string]any
			if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil ||
				body["organization_external_id"] != reservation.OrganizationID || body["organization_slug"] != reservation.slug() ||
				body["email_jit_provisioning"] != "NOT_ALLOWED" || body["oauth_tenant_jit_provisioning"] != "NOT_ALLOWED" ||
				body["sso_jit_provisioning"] != "NOT_ALLOWED" {
				t.Error("create did not use the reserved identity or closed JIT settings")
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/v1/b2b/organizations/" + reservation.OrganizationID:
			lookups++
			if r.Method != http.MethodGet {
				t.Error("reservation recovery must use the exact provider lookup")
			}
			nonce := reservation.Nonce
			if mismatched {
				nonce = strings.Repeat("c", 64)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status_code": 200, "organization": map[string]any{
				"organization_id": providerOrganization, "organization_external_id": reservation.OrganizationID, "organization_slug": reservation.slug(),
				"email_jit_provisioning": "NOT_ALLOWED", "oauth_tenant_jit_provisioning": "NOT_ALLOWED", "sso_jit_provisioning": "NOT_ALLOWED",
				"trusted_metadata": map[string]string{"zasp_signup_nonce": nonce},
			}})
		default:
			t.Error("unexpected provider operation")
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	auth, err := NewStytchOAuthAuthenticator(server.URL, "project-test-fixture", "fixture-secret", time.Second, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewStytchDiscoveryProvider(auth, server.URL+"/v1/b2b/public/oauth/google/start", "public-token-test-fixture", "https://product.example.test")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := provider.CreateOrganization(ctx, "fixture-intermediate", reservation, "alex@example.test"); !errors.Is(err, errDiscoveryUnavailable) {
		t.Fatal("unknown result did not produce a recoverable provider error")
	}
	if org, found, err := provider.FindReservedOrganization(ctx, reservation); err != nil || !found || org != providerOrganization {
		t.Fatal("the matching provider reservation was not recoverable")
	}
	mu.Lock()
	mismatched = true
	mu.Unlock()
	if _, found, err := provider.FindReservedOrganization(ctx, reservation); found || !errors.Is(err, errDiscoveryAuthentication) {
		t.Fatal("unrelated trusted metadata was accepted")
	}
	mu.Lock()
	defer mu.Unlock()
	if creates != 1 || lookups != 2 {
		t.Fatal("unexpected provider create or reconciliation count")
	}
}
