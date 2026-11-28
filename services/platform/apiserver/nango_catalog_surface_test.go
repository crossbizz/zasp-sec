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
	capabilities := NangoCatalogCapabilities{CombinedConnectorCapabilities{
		OAuth:     fixedConnectorCapabilities{"slack": {}, "github": {}},
		Reference: fixedConnectorCapabilities{"saas": {}, "aws": {}},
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
	sourceErr = errors.New("private upstream detail")
	w := read()
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "provider_unavailable") || strings.Contains(w.Body.String(), sourceErr.Error()) {
		t.Fatalf("unexpected upstream error response %d %s", w.Code, w.Body.String())
	}
	sourceErr = nil
	inventory = map[string]string{"gitlab": "gitlab"}
	expectKeys("saas-gitlab")
}

func TestNangoCatalogSurfacePreservesRequestBoundary(t *testing.T) {
	capabilities := NangoCatalogCapabilities{CombinedConnectorCapabilities{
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
