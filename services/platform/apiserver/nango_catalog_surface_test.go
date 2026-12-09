package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	platformintegration "github.com/zasp-ai/zasp-sec/services/platform/integration"
)

func TestNangoCatalogSurfaceUsesCurrentProviderBindings(t *testing.T) {
	var inventory map[string]string
	var sourceErr error
	reads := 0
	capabilities := NangoCatalogCapabilities{CombinedConnectorCapabilities: CombinedConnectorCapabilities{
		OAuth:     fixedConnectorCapabilities{"slack": {}, "github": {}},
		Reference: fixedConnectorCapabilities{"saas": {}, "aws": {}, "gcp": {}},
		ListNangoIntegrations: func(context.Context) (map[string]string, error) {
			reads++
			return inventory, sourceErr
		},
	}}
	workflow, err := newWorkflowHTTPHandler(&workflowRepositoryStub{}, bytes.Repeat([]byte{'x'}, 32), time.Now, capabilities)
	if err != nil {
		t.Fatal(err)
	}
	handler := capabilities.CatalogSurface(workflow)
	identity := fixtureRequestIdentity(t)
	read := func() *httptest.ResponseRecorder {
		t.Helper()
		r := workflowRequest(t, identity, testCorrelationID, "listIntegrationCatalog", nil, http.MethodGet, "/api/v1/integration-catalog", "")
		w := httptest.NewRecorder()
		before := reads
		handler.ServeHTTP(w, r)
		if reads != before+1 {
			t.Fatalf("read inventory %d times for one request", reads-before)
		}
		return w
	}
	expectKeys := func(want ...string) {
		t.Helper()
		w := read()
		var page struct {
			Items []platformintegration.PublicManifest `json:"items"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &page) != nil || page.Items == nil {
			t.Fatalf("invalid catalog response %d %s", w.Code, w.Body.String())
		}
		var keys []string
		for _, item := range page.Items {
			keys = append(keys, item.Key)
		}
		if !slices.Equal(keys, want) {
			t.Fatalf("got %v, want %v", keys, want)
		}
	}

	inventory = map[string]string{"slack": "different-template", "openai-admin": "openai-admin", "unknown": "unknown"}
	expectKeys("saas-openai")
	inventory = map[string]string{"slack": "slack"}
	expectKeys("saas-slack", "slack")
	inventory = map[string]string{}
	expectKeys()
	inventory = map[string]string{"aws": "aws", "google-service-account": "google"}
	expectKeys()
	inventory = map[string]string{"aws": "aws-multi-service", "google-service-account": "google-service-account"}
	expectKeys("aws", "gcp")
	inventory = map[string]string{"aws": "aws", "aws-multi-service": "aws-multi-service"}
	expectKeys("aws")
	sourceErr = errors.New("private upstream detail")
	w := read()
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "provider_unavailable") || strings.Contains(w.Body.String(), sourceErr.Error()) {
		t.Fatalf("unexpected upstream error response %d %s", w.Code, w.Body.String())
	}
	sourceErr = nil
	inventory = map[string]string{"gitlab": "gitlab"}
	expectKeys("saas-gitlab")
}

func TestNangoCatalogSurfaceOffersGitHubOnlyWhenManagedAndReady(t *testing.T) {
	ready := fixedConnectorCapabilities{"github": {}}
	matching := map[string]string{"github-app-oauth": "github-app-oauth"}
	for _, test := range []struct {
		name      string
		enabled   bool
		oauth     ConnectorCapabilities
		inventory map[string]string
		want      bool
	}{
		{"ready managed GitHub", true, ready, matching, true},
		{"legacy native GitHub", false, ready, matching, false},
		{"missing integration", true, ready, map[string]string{}, false},
		{"wrong integration key", true, ready, map[string]string{"github-fix": "github-app-oauth"}, false},
		{"wrong provider", true, ready, map[string]string{"github-app-oauth": "github-app"}, false},
		{"runtime unavailable", true, fixedConnectorCapabilities{}, matching, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			reads := 0
			capabilities := NangoCatalogCapabilities{
				GitHubNangoEnabled: test.enabled,
				CombinedConnectorCapabilities: CombinedConnectorCapabilities{
					OAuth: test.oauth,
					ListNangoIntegrations: func(context.Context) (map[string]string, error) {
						reads++
						return test.inventory, nil
					},
				},
			}
			workflow, err := newWorkflowHTTPHandler(&workflowRepositoryStub{}, bytes.Repeat([]byte{'x'}, 32), time.Now, capabilities)
			if err != nil {
				t.Fatal(err)
			}
			request := workflowRequest(t, fixtureRequestIdentity(t), testCorrelationID, "listIntegrationCatalog", nil, http.MethodGet, "/api/v1/integration-catalog", "")
			response := httptest.NewRecorder()
			capabilities.CatalogSurface(workflow).ServeHTTP(response, request)
			var page struct {
				Items []platformintegration.PublicManifest `json:"items"`
			}
			if reads != 1 || response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &page) != nil || page.Items == nil {
				t.Fatalf("invalid catalog response after %d inventory reads: %d %s", reads, response.Code, response.Body.String())
			}
			if !test.want && len(page.Items) != 0 {
				t.Fatalf("expected no GitHub source, got %+v", page.Items)
			}
			if test.want && (len(page.Items) != 1 || page.Items[0].Key != "github" || page.Items[0].AuthMode != "github_app_oauth") {
				t.Fatalf("expected one GitHub App source, got %+v", page.Items)
			}
		})
	}
}

func TestNewCloudIntegrationRequiresManagedConfiguration(t *testing.T) {
	inventory := map[string]string{"aws": "aws-multi-service", "google-service-account": "google-service-account"}
	capabilities := NangoCatalogCapabilities{CombinedConnectorCapabilities: CombinedConnectorCapabilities{
		Reference:             fixedConnectorCapabilities{"aws": {}, "gcp": {}},
		ListNangoIntegrations: func(context.Context) (map[string]string, error) { return inventory, nil },
	}}
	repository := &workflowRepositoryStub{}
	handler, err := newWorkflowHTTPHandler(repository, bytes.Repeat([]byte{'x'}, 32), time.Now, capabilities)
	if err != nil {
		t.Fatal(err)
	}
	identity := fixtureRequestIdentity(t)
	const nangoRef = "ref:nango/connection/12345678-1234-4000-8000-123456789012"
	for _, tc := range []struct{ key, configuration, reference string }{
		{"aws", `{"role_arn":"arn:aws:iam::123456789012:role/read","external_id_reference":"ref:aws/external-id/customer-0001","region":"us-east-1","connection_reference":"` + nangoRef + `"}`, nangoRef},
		{"aws", `{"role_arn":"arn:aws:iam::123456789012:role/read","external_id_reference":"ref:aws/external-id/customer-0001","region":"us-east-1"}`, ""},
		{"gcp", `{"scope":"projects/project-one","identity_reference":"` + nangoRef + `"}`, nangoRef},
		{"gcp", `{"scope":"projects/project-one","identity_reference":"ref:gcp/service-account-key/customer-0001"}`, ""},
	} {
		request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations", strings.NewReader(`{"connector_key":"`+tc.key+`","name":"Cloud inventory","configuration":`+tc.configuration+`}`))
		request.Header.Set("Content-Type", "application/json")
		_, _, err := handler.integrationBody(request, identity.Scope, "", "cloud-setup-test-key", true)
		if tc.reference == "" {
			if !errors.Is(err, ErrRepositoryOperation) {
				t.Fatalf("native %s setup returned %v", tc.key, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("managed %s setup returned %v", tc.key, err)
		}
		_, reference, valid := parseReferenceAuthorizationConfiguration(tc.key, json.RawMessage(tc.configuration))
		if !valid || reference != tc.reference {
			t.Fatalf("managed %s verification bound %q", tc.key, reference)
		}
	}
	const nativeAWS = `{"role_arn":"arn:aws:iam::123456789012:role/read","external_id_reference":"ref:aws/external-id/customer-0001","region":"us-east-1"}`
	const managedAWS = `{"connection_reference":"` + nangoRef + `","role_arn":"arn:aws:iam::123456789012:role/read","external_id_reference":"ref:aws/external-id/customer-0001","region":"us-east-1"}`
	for _, tc := range []struct {
		status, stored, requested string
		want                      error
	}{
		{"active", nativeAWS, nativeAWS, nil},
		{"active", nativeAWS, managedAWS, ErrRepositoryConflict},
		{"pending_authorization", nativeAWS, managedAWS, nil},
		{"pending_authorization", managedAWS, nativeAWS, ErrRepositoryConflict},
	} {
		repository.value.Body = json.RawMessage(`{"connector_key":"aws","status":"` + tc.status + `","configuration":` + tc.stored + `}`)
		request := httptest.NewRequest(http.MethodPatch, "/api/v1/integrations/item", strings.NewReader(`{"name":"Cloud inventory","configuration":`+tc.requested+`}`))
		request.Header.Set("Content-Type", "application/json")
		if _, _, err := handler.integrationBody(request, identity.Scope, "item", "cloud-update-test-key", false); !errors.Is(err, tc.want) {
			t.Fatalf("%s cloud update returned %v, want %v", tc.status, err, tc.want)
		}
	}
	capabilities.AllowEmulatedAWSSetup = true
	handler.capabilities = capabilities
	for _, tc := range []struct {
		roleARN string
		want    error
	}{
		{"arn:aws:iam::000000000000:role/zasp-reference/customer-read", nil},
		{"arn:aws:iam::123456789012:role/zasp-reference/customer-read", ErrRepositoryOperation},
	} {
		configuration := strings.Replace(nativeAWS, "arn:aws:iam::123456789012:role/read", tc.roleARN, 1)
		request := httptest.NewRequest(http.MethodPost, "/api/v1/integrations", strings.NewReader(`{"connector_key":"aws","name":"Cloud inventory","configuration":`+configuration+`}`))
		request.Header.Set("Content-Type", "application/json")
		if _, _, err := handler.integrationBody(request, identity.Scope, "", "cloud-setup-test-key", true); !errors.Is(err, tc.want) {
			t.Fatalf("emulated AWS setup with %s returned %v, want %v", tc.roleARN, err, tc.want)
		}
	}
}

func TestNangoCatalogSurfacePreservesRequestBoundary(t *testing.T) {
	capabilities := NangoCatalogCapabilities{CombinedConnectorCapabilities: CombinedConnectorCapabilities{
		ListNangoIntegrations: func(context.Context) (map[string]string, error) {
			t.Fatal("invalid or unrelated request contacted the inventory")
			return nil, nil
		},
	}}
	workflow, err := newWorkflowHTTPHandler(&workflowRepositoryStub{}, bytes.Repeat([]byte{'x'}, 32), time.Now, capabilities)
	if err != nil {
		t.Fatal(err)
	}
	handler := capabilities.CatalogSurface(workflow)
	identity := fixtureRequestIdentity(t)
	for _, tc := range []struct {
		identity  RequestIdentity
		operation string
		method    string
		path      string
		status    int
	}{
		{RequestIdentity{}, "listIntegrationCatalog", http.MethodGet, "/api/v1/integration-catalog", http.StatusUnauthorized},
		{identity, "listIntegrationCatalog", http.MethodGet, "/api/v1/integration-catalog?unknown=value", http.StatusBadRequest},
		{identity, "listIntegrationCatalog", http.MethodGet, "/api/v1/integration-catalog?q=a&q=b", http.StatusBadRequest},
		{identity, "unregistered", http.MethodGet, "/api/v1/other", http.StatusNotFound},
	} {
		r := workflowRequest(t, tc.identity, testCorrelationID, tc.operation, nil, tc.method, tc.path, "")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s %s returned %d, want %d", tc.method, tc.path, w.Code, tc.status)
		}
	}
}
