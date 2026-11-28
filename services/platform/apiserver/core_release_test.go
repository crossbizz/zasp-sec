package apiserver

import (
	"context"
	"encoding/json"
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
	grants := []string{"sensors.read", "identity.manage", "integrations.read", "red-team.read", "security-agents.write", "unregistered"}
	grant := postLoginAuthorization{purpose: "bootstrapSession", identity: actor, permissions: actor.Permissions, capabilities: grants}
	for _, ctx := range []context.Context{context.Background(), context.WithValue(context.Background(), postLoginContextKey{}, grant)} {
		buf, err := postLoginBootstrap(ctx, json.RawMessage(`{}`), actor, false, true)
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
