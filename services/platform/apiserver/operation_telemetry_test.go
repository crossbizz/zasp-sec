package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
	"github.com/zasp-ai/zasp-sec/services/platform/producttelemetry"
)

type operationTelemetryRecorder struct {
	operations     []producttelemetry.Operation
	workflows      []producttelemetry.Event
	requireConsent bool
}

func (r *operationTelemetryRecorder) TryTrack(_ domain.Scope, event producttelemetry.Event) {
	r.workflows = append(r.workflows, event)
}

func (r *operationTelemetryRecorder) RequiresBrowserAnalyticsConsent() bool { return r.requireConsent }

func (r *operationTelemetryRecorder) TryTrackOperation(_ domain.Scope, _ domain.ProductID, operation producttelemetry.Operation) {
	r.operations = append(r.operations, operation)
}

func TestProductRouterTracksAuthenticatedOperationOutcomes(t *testing.T) {
	recorder := &operationTelemetryRecorder{}
	deps := auditExportCompositionDependencies()
	deps.WorkflowTelemetry = recorder
	deps.Risk = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Has("panic") {
			panic("private exception")
		}
		w.Write([]byte("private response"))
	})
	router, err := NewComposition(deps)
	if err != nil {
		t.Fatal(err)
	}
	identity := fixtureRequestIdentity(t)
	server := newTestMiddleware(t, router, func(context.Context, Credential) (RequestIdentity, error) { return identity, nil })
	serve := func(method, path, credential string, scope, prefetch, nested bool, expectedStatus int) {
		t.Helper()
		r := httptest.NewRequest(method, "https://app.zasp.test"+path, nil)
		if credential == "web" {
			r.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: "private-session"})
		} else if credential == "api" {
			r.Header.Set("Authorization", "Bearer private-token")
		}
		if scope {
			r.Header.Set(expectedScopeHeader, expectedScopeValue(identity.Scope))
		}
		if prefetch {
			r.Header.Set("Purpose", "prefetch")
		}
		if nested {
			r = r.WithContext(context.WithValue(r.Context(), productRouterContextKey{}, router))
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		if w.Code != expectedStatus {
			t.Fatalf("status=%d, want %d: %s", w.Code, expectedStatus, w.Body.String())
		}
	}

	serve(http.MethodGet, "/api/v1/findings", "web", true, false, false, 200)
	serve(http.MethodGet, "/api/v1/findings?panic=public-test", "api", false, false, false, 500)
	serve(http.MethodGet, "/api/v1/findings", "web", false, false, false, 409)
	serve(http.MethodGet, "/api/v1/findings", "", false, false, false, 401)
	serve(http.MethodGet, "/api/v1/findings", "web", true, true, false, 200)
	serve(http.MethodGet, "/api/v1/findings", "web", true, false, true, 200)
	// The fixture lacks endpoint-machine permission, which is checked independently.
	serve(http.MethodPost, "/api/v1/device-enrollments/exchange", "api", false, false, false, 403)

	if len(recorder.operations) != 3 {
		t.Fatalf("unexpected operations: %#v", recorder.operations)
	}
	for index, want := range []struct {
		surface string
		status  int
	}{{"web", 200}, {"api", 500}, {"web", 409}} {
		got := recorder.operations[index]
		if got.Name != "listFindings" || got.Method != http.MethodGet || got.Surface != want.surface || got.Status != want.status || got.Duration < 0 {
			t.Fatalf("operation = %#v, wanted %v", got, want)
		}
	}
}

func TestBrowserAnalyticsConsentControlsWebOperationAndWorkflowEvents(t *testing.T) {
	recorder := &operationTelemetryRecorder{requireConsent: true}
	deps := auditExportCompositionDependencies()
	deps.WorkflowTelemetry = recorder
	deps.Risk = newRiskTestHandler(t, &riskRepositoryStub{finding: fixtureRiskFinding()})
	router, err := NewComposition(deps)
	if err != nil {
		t.Fatal(err)
	}
	identity := fixtureRequestIdentity(t)
	server := newTestMiddleware(t, router, func(context.Context, Credential) (RequestIdentity, error) { return identity, nil })
	for _, tc := range []struct {
		name       string
		cookies    []string
		api        bool
		operations int
		workflows  int
	}{
		{name: "undecided"},
		{name: "declined", cookies: []string{"declined"}},
		{name: "unrecognized", cookies: []string{"true"}},
		{name: "ambiguous", cookies: []string{"accepted", "declined"}},
		{name: "accepted", cookies: []string{"accepted"}, operations: 1, workflows: 1},
		{name: "API token", api: true, operations: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			recorder.operations, recorder.workflows = nil, nil
			r := httptest.NewRequest(http.MethodGet, "https://app.zasp.test/api/v1/findings/"+riskFindingID, nil)
			if tc.api {
				r.Header.Set("Authorization", "Bearer fixture-operator-token")
			} else {
				r.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: "fixture-session"})
				r.Header.Set(expectedScopeHeader, expectedScopeValue(identity.Scope))
			}
			for _, value := range tc.cookies {
				r.AddCookie(&http.Cookie{Name: "zasp_analytics_consent", Value: value})
			}
			w := httptest.NewRecorder()
			server.ServeHTTP(w, r)
			if w.Code != http.StatusOK || len(recorder.operations) != tc.operations || len(recorder.workflows) != tc.workflows {
				t.Fatalf("HTTP %d, tracked %d operations and %d workflows, want 200, %d and %d", w.Code, len(recorder.operations), len(recorder.workflows), tc.operations, tc.workflows)
			}
		})
	}
}

func TestProductRouterExcludesDiscoverySessionsFromAnalytics(t *testing.T) {
	recorder := &operationTelemetryRecorder{}
	deps := auditExportCompositionDependencies()
	deps.WorkflowTelemetry = recorder
	deps.Session = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	router, err := NewComposition(deps)
	if err != nil {
		t.Fatal(err)
	}
	identity := fixtureRequestIdentity(t)
	server := newTestMiddleware(t, router, func(context.Context, Credential) (RequestIdentity, error) { return identity, nil })
	for _, test := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/v1/session/discovery/start"},
		{http.MethodPost, "/api/v1/session/discovery/verify"},
		{http.MethodGet, "/api/v1/session/discovery"},
		{http.MethodPost, "/api/v1/session/discovery/complete"},
		{http.MethodPost, "/api/v1/session/organization-switch/start"},
	} {
		var body *strings.Reader
		if test.method == http.MethodPost {
			body = strings.NewReader(`{}`)
		} else {
			body = strings.NewReader("")
		}
		r := httptest.NewRequest(test.method, "https://app.zasp.test"+test.path, body)
		r.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: "fixture-session"})
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "https://app.zasp.test")
		r.Header.Set("X-CSRF-Token", identity.CSRFToken)
		r.Header.Set(expectedScopeHeader, expectedScopeValue(identity.Scope))
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent || w.Header().Get("X-Zasp-Analytics") != "" {
			t.Fatalf("%s %s returned status %d, wanted 204 without analytics configuration", test.method, test.path, w.Code)
		}
	}
	if len(recorder.operations) > 0 {
		t.Fatalf("tracked Discovery operation: %s", recorder.operations[0].Name)
	}
}

func TestSessionBootstrapReturnsBrowserAnalyticsOnlyAfterAuthentication(t *testing.T) {
	repository, err := NewPostgresRepository(newPersistentJSONDatabase(t))
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("private-signing-key", 2)
	for _, enabled := range []bool{false, true} {
		tracker, err := producttelemetry.NewPostHogWithOptions("https://analytics.example", "phc_fixture", producttelemetry.PostHogOptions{
			IdentityKey: []byte(key), BrowserEnabled: enabled, ReplaySampleRate: 0.15, FeatureFlags: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		// Test response wiring without contacting the configured analytics host.
		tracker.Close()
		cookie := fixtureCookiePolicy()
		cookie.WorkflowTelemetry = tracker
		provider := CallbackProviderFunc(func(context.Context, string, string) (SessionGrant, error) { return SessionGrant{}, nil })
		handlers, _, err := NewProductionHandlers(repository, provider, http.NotFoundHandler(), cookie)
		if err != nil {
			t.Fatal(err)
		}
		router, err := NewComposition(handlers)
		if err != nil {
			t.Fatal(err)
		}
		server := newTestMiddleware(t, router, repository.Authenticate)
		for _, authenticated := range []bool{false, true} {
			r := httptest.NewRequest(http.MethodGet, "https://app.zasp.test/api/v1/session/bootstrap", nil)
			if authenticated {
				r.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: "session-a"})
			}
			w := httptest.NewRecorder()
			server.ServeHTTP(w, r)
			header := w.Header().Get("X-Zasp-Analytics")
			if w.Header().Get("Cache-Control") != "no-store" || (authenticated && w.Code != 200) || (!authenticated && w.Code != 401) || strings.Contains(header, key) {
				t.Fatalf("unexpected bootstrap response: %d %s", w.Code, w.Body.String())
			}
			if enabled && authenticated {
				var config map[string]any
				if json.Unmarshal([]byte(header), &config) != nil || len(config) != 6 || config["distinctId"] == "" || config["token"] != "phc_fixture" ||
					config["host"] != "https://analytics.example" || config["replaySampleRate"] != 0.15 || config["errorTracking"] != false || config["featureFlags"] != true {
					t.Fatalf("browser configuration header = %q", header)
				}
			} else if header != "" {
				t.Fatal("exposed analytics configuration for a disabled or unauthorized request")
			}
		}
	}
}
