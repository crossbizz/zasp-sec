package apiserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

type githubAssessmentRouteFixture struct {
	discoveryPublicReadStub
	request                 *GitHubRepositoryAssessmentRequest
	repository, integration string
}

func (stub *githubAssessmentRouteFixture) ListGitHubRepositories(_ context.Context, _ domain.Scope, integration string) (json.RawMessage, error) {
	stub.integration = integration
	return json.RawMessage(`{"items":[]}`), nil
}

func (stub *githubAssessmentRouteFixture) RequestGitHubRepositoryAssessment(_ context.Context, _ RequestIdentity, integration, repository, _ string, request GitHubRepositoryAssessmentRequest) (json.RawMessage, error) {
	stub.request, stub.integration, stub.repository = &request, integration, repository
	return json.RawMessage(`{"status":"queued"}`), nil
}

func TestGitHubRepositoryAssessmentTR09ProductionRouteAndBounds(t *testing.T) {
	t.Parallel()
	identity := fixtureRequestIdentity(t)
	stub := &githubAssessmentRouteFixture{}
	handler, err := NewDiscoveryPublicHTTPHandler(stub, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	const integration = "pid_11111111-1111-4111-8111-111111111111"
	const repository = "pid_22222222-2222-4222-8222-222222222222"
	base := "/api/v1/integrations/" + integration + "/repositories"
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, discoveryPublicRequest(t, identity, http.MethodGet, base, "listGitHubRepositories", map[string]string{"id": integration}))
	if response.Code != http.StatusOK || stub.integration != integration {
		t.Fatalf("coverage HTTP %d", response.Code)
	}
	revision := strings.Repeat("a", 40)
	for _, test := range []struct {
		name, body string
		status     int
		lockfile   string
	}{
		{"unbound ref", `{"scan_enabled":true,"revision":"main","lockfile_path":"package-lock.json"}`, http.StatusBadRequest, ""},
		{"outside repository", `{"scan_enabled":true,"revision":"` + revision + `","lockfile_path":"../package-lock.json"}`, http.StatusBadRequest, ""},
		{"leading Unicode whitespace", `{"scan_enabled":true,"revision":"` + revision + `","lockfile_path":"\u00a0apps/api/package-lock.json"}`, http.StatusBadRequest, ""},
		{"immutable scoped request", `{"scan_enabled":true,"revision":"` + revision + `","lockfile_path":"apps/api/package-lock.json"}`, http.StatusOK, "apps/api/package-lock.json"},
		{"exact BOM at start of repository path", `{"scan_enabled":true,"revision":"` + revision + `","lockfile_path":"\ufeffapps/api/package-lock.json"}`, http.StatusOK, "\uFEFFapps/api/package-lock.json"},
	} {
		t.Run(test.name, func(t *testing.T) {
			stub.request = nil
			req := discoveryPublicRequest(t, identity, http.MethodPost, base+"/"+repository+"/assessments", "requestGitHubRepositoryAssessment", map[string]string{"id": integration, "repositoryId": repository})
			req.Body = io.NopCloser(strings.NewReader(test.body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "authorized-github-assessment-fixture")
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			if res.Code != test.status || (stub.request != nil) != (test.status == http.StatusOK) {
				t.Fatalf("status %d: %s", res.Code, res.Body)
			}
			if stub.request != nil && (stub.request.LockfilePath == nil || *stub.request.LockfilePath != test.lockfile) {
				t.Fatalf("assessment did not preserve exact lockfile %q", test.lockfile)
			}
		})
	}
}
