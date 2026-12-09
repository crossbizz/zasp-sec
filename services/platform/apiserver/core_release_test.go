package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func TestCoreReleaseRoutes(t *testing.T) {
	deps := Dependencies{CoreRelease: true, Session: handlerResponse("session"), Identity: handlerResponse("identity"),
		Inventory: handlerResponse("inventory"), Risk: handlerResponse("risk"), Workflow: handlerResponse("workflow"), Connector: handlerResponse("connector")}
	router, err := NewComposition(deps)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{"GET", "/api/v1/session/start", 200},
		{"GET", "/api/v1/admin/members", 401},
		{"POST", "/api/v1/admin/member-invitations", 401},
		{"GET", "/api/v1/integrations", 401},
		{"GET", "/api/v1/sensors", 401},
		{"GET", "/api/v1/findings", 401},
		{"GET", "/api/v1/guardrails/policy", 401},
		{"GET", "/api/v1/calibration/metrics", 401},
		{"GET", "/api/v1/gateway/policy", 404},
		{"GET", "/api/v1/gateway/activity", 404},
		{"GET", "/api/v1/gateway/mcp-servers", 404},
		{"PUT", "/api/v1/assessment-producer-grants/" + testCorrelationID, 401},
		{"POST", "/api/v1/assessment-reports", 401},
		{"POST", "/api/v1/build-attestations", 401},
		{"POST", "/api/v1/code-cloud/evidence-exports", 401},
		{"GET", "/api/v1/code-cloud/evidence-exports/" + testCorrelationID, 401},
		{"GET", "/api/v1/tests", 404},
		{"POST", "/api/v1/security-agents", 404},
		{"POST", "/api/v1/attack-lab/runs", 404},
		{"GET", "/api/v1/%74ests", 404},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != tc.want {
			t.Errorf("%s %s: got %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
	}
	if coreReleaseOperation("unknownFutureOperation") {
		t.Fatal("unexpected operation registered")
	}
}

func TestCoreReleaseBootstrapCapabilities(t *testing.T) {
	actor := fixtureRequestIdentity(t)
	actor.Permissions = []string{"view", "manage_workflows", "manage_identity", "run_tests"}
	grants := []string{"sensors.read", "identity.manage", "integrations.read", "red-team.read", "security-agents.write", "gateway.read", "unregistered"}
	grant := postLoginAuthorization{purpose: "bootstrapSession", identity: actor, permissions: actor.Permissions, capabilities: grants}
	for _, ctx := range []context.Context{context.Background(), context.WithValue(context.Background(), postLoginContextKey{}, grant)} {
		buf, err := postLoginBootstrap(ctx, json.RawMessage(`{}`), actor, bootstrapInstallation{coreRelease: true})
		if err != nil {
			t.Fatal(err)
		}
		var bootstrap struct {
			Capabilities []string `json:"capabilities"`
		}
		if err = json.Unmarshal(buf, &bootstrap); err != nil {
			t.Fatal(err)
		}
		for _, required := range grants[:3] {
			if !slices.Contains(bootstrap.Capabilities, required) {
				t.Errorf("missing %s", required)
			}
		}
		for _, excluded := range grants[3:] {
			if slices.Contains(bootstrap.Capabilities, excluded) {
				t.Errorf("unsupported %s", excluded)
			}
		}
	}
	if got := coreReleaseCapabilities([]string{"red-team.read"}); len(got) != 0 {
		t.Fatal("granted capability without authorization")
	}
}

// Core runs with current database reads and may also have compliance export
// storage. Bootstrap and route registration must agree for each installation.
func TestCoreReleaseComplianceSurfaces(t *testing.T) {
	actor := fixtureRequestIdentity(t)
	actor.Permissions = []string{"view", "view_audit", "view_compliance"}
	payload, err := json.Marshal(bootstrapJSON(actor))
	if err != nil {
		t.Fatal(err)
	}
	repo, err := NewPostgresRepository(&discoveryCallDatabase{schema: ReferenceSchemaVersion, responses: map[string]json.RawMessage{postgresBootstrapSQL: payload}})
	if err != nil {
		t.Fatal(err)
	}
	deps := auditExportCompositionDependencies()
	deps.CoreRelease = true
	deps.Session = &sessionHTTPHandler{repository: repo, installation: bootstrapInstallation{codeCloudPeriodExport: true}}
	_, reads, _ := complianceReadSurfaceFixture(t)
	full := &complianceProductionSurface{&complianceHTTPHandler{source: reads.handler.source, exports: &ComplianceExportsRepository{source: reads.handler.source}, reader: &complianceHTTPReader{}}}
	for _, tc := range []struct {
		name    string
		surface http.Handler
		exports bool
	}{{"database only", reads, false}, {"with export storage", full, true}} {
		t.Run(tc.name, func(t *testing.T) {
			router, err := NewCompositionWithCompliance(deps, nil, tc.surface)
			if err != nil {
				t.Fatal(err)
			}
			mounted := map[string]bool{}
			for _, op := range router.(*operationRouter).operations {
				if op.handler == tc.surface {
					mounted[op.operationID] = true
				}
			}
			for _, name := range []string{"listComplianceControls", "listComplianceEvidence", "getComplianceEvidence", "listComplianceEditions", "listComplianceCoverage", "listComplianceCoverageEvidence", "importComplianceEdition"} {
				if !mounted[name] {
					t.Errorf("missing %s", name)
				}
			}
			for _, name := range []string{"createComplianceExport", "getComplianceExport", "createComplianceDownloadGrant", "downloadComplianceExport"} {
				if mounted[name] != tc.exports {
					t.Errorf("%s: mounted=%t", name, mounted[name])
				}
			}
			for _, allowed := range []bool{true, false} {
				current := actor
				if !allowed {
					current.Permissions = []string{"view", "view_compliance"}
				}
				ctx := context.WithValue(context.Background(), identityContextKey{}, current)
				grant := postLoginAuthorization{identity: current, purpose: "bootstrapSession", permissions: current.Permissions, capabilities: []string{"compliance.read"}, environmentCompliance: allowed}
				for _, session := range []context.Context{ctx, context.WithValue(ctx, postLoginContextKey{}, grant)} {
					request := httptest.NewRequest(http.MethodGet, "/api/v1/session/bootstrap", nil).WithContext(session)
					response := httptest.NewRecorder()
					router.ServeHTTP(response, request)
					var result struct {
						Capabilities []string `json:"capabilities"`
					}
					if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &result) != nil {
						t.Fatalf("bootstrap returned %d: %s", response.Code, response.Body.String())
					}
					if slices.Contains(result.Capabilities, "compliance.exports") != (tc.exports && allowed) {
						t.Fatalf("allowed=%t capabilities=%v", allowed, result.Capabilities)
					}
					if slices.Contains(result.Capabilities, "compliance.code-cloud-period") != allowed {
						t.Fatalf("code-to-cloud period allowed=%t capabilities=%v", allowed, result.Capabilities)
					}
				}
			}
		})
	}
}
