package apiserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestOrganizationPlanRouteRequiresBrowserViewAndCurrentScope(t *testing.T) {
	router, err := NewComposition(Dependencies{
		Session: handlerResponse("session"), Identity: handlerResponse("plan"), Inventory: handlerResponse("inventory"),
		Risk: handlerResponse("risk"), Workflow: handlerResponse("workflow"), Connector: handlerResponse("connector"),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name       string
		credential CredentialKind
		permission string
		scope      bool
		status     int
	}{
		{"unauthenticated", 0, "", false, http.StatusUnauthorized},
		{"product token", CredentialBearerToken, "view", true, http.StatusUnauthorized},
		{"stale browser scope", CredentialBrowserSession, "view", false, http.StatusConflict},
		{"member without view", CredentialBrowserSession, "", true, http.StatusForbidden},
		{"authorized browser", CredentialBrowserSession, "view", true, http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, "/api/v1/organization/plan", nil)
			identity := fixtureRequestIdentity(t)
			identity.CredentialKind = test.credential
			identity.Permissions = nil
			if test.permission != "" {
				identity.Permissions = []string{test.permission}
			}
			if test.credential != 0 {
				request = request.WithContext(context.WithValue(request.Context(), identityContextKey{}, identity))
			}
			if test.scope {
				request.Header.Set(expectedScopeHeader, expectedScopeValue(identity.Scope))
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d (%s)", response.Code, test.status, response.Body)
			}
		})
	}
}

func TestOrganizationPlanInstalledTenantScope(t *testing.T) {
	if os.Getenv("ZASP_P7_MODEL_TEST") != "1" {
		t.Skip("requires the disposable OpenFGA fixture")
	}
	ctx, operator := startBaselineDatabase(t)
	t.Setenv("ZASP_BASELINE_RELEASE_TEST_DSN", operator.Config().ConnString())

	client, config := newAuthorizationProjectionFGA(t)
	checker, err := authorization.NewOpenFGA(client, config)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := authorization.NewOpenFGATupleWriter(client, config)
	if err != nil {
		t.Fatal(err)
	}
	outbox := operator.Config().Copy()
	outbox.User = "zasp_svc_outbox"
	poolConfig, err := pgxpool.ParseConfig(outbox.ConnString())
	if err != nil {
		t.Fatal(err)
	}
	poolConfig.ConnConfig.User = outbox.User
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	projection, err := authorization.NewPostgresProjectionRepository(pool)
	if err != nil {
		t.Fatal(err)
	}
	type tenant struct {
		base   *installedBaseline
		member installedPrincipal
	}
	setup := func(tier string) tenant {
		b := startInstalledV2Baseline(t)
		member := b.member("organization_admin", "view", "manage_identity")
		var revision int64
		if err := operator.QueryRow(ctx, `SELECT (zasp_org_plan.operator_show($1)->>'revision')::bigint`, b.o).Scan(&revision); err != nil {
			t.Fatal(err)
		}
		var starts, ends any
		if tier != "free" {
			starts, ends = time.Now().Add(-time.Hour), time.Now().Add(365*24*time.Hour)
		}
		b.exec(`SELECT zasp_org_plan.operator_set($1,$2,$3,$4,'order-fixture','Test term',$5,'{}',true,NULL)`, b.o, tier, starts, ends, revision)
		b.exec(`SELECT zasp_authorization79.configure($1,$2,$3)`, b.o, config.StoreID, config.ModelID)
		receipt, err := authorization.Reconcile(ctx, projection, writer, b.o, config.StoreID, config.ModelID)
		if err != nil || !receipt.Applied {
			t.Fatalf("authorization projection: applied=%t error=%v", receipt.Applied, err)
		}
		b.authorizer.Reader, b.authorizer.Checker = projection, checker
		b.authorizer.StoreID, b.authorizer.ModelID = config.StoreID, config.ModelID
		if err := b.product.RequireCurrentAuthorization(); err != nil {
			t.Fatal(err)
		}
		return tenant{b, member}
	}
	free, startup := setup("free"), setup("startup")
	for _, test := range []struct {
		current, other tenant
		tier           string
		capacity       int
	}{{free, startup, "free", 0}, {startup, free, "startup", 5}} {
		b := test.current.base
		repo, err := NewPostgresRepository(b.product)
		if err != nil {
			t.Fatal(err)
		}
		router, err := NewComposition(Dependencies{
			Authorizer: b.authorizer, Session: handlerResponse("session"),
			Identity: &identityHTTPHandler{administration: repo}, Inventory: handlerResponse("inventory"),
			Risk: handlerResponse("risk"), Workflow: handlerResponse("workflow"), Connector: handlerResponse("connector"),
		})
		if err != nil {
			t.Fatal(err)
		}
		call := func(path string) *httptest.ResponseRecorder {
			req := httptest.NewRequest(http.MethodGet, path, nil)
			i := test.current.member.identity
			req = req.WithContext(context.WithValue(ctx, identityContextKey{}, i))
			req.Header.Set(expectedScopeHeader, expectedScopeValue(i.Scope))
			result := httptest.NewRecorder()
			router.ServeHTTP(result, req)
			return result
		}
		response := call("/api/v1/organization/plan")
		var body struct {
			Organization string `json:"organization_id"`
			Tier         string `json:"tier"`
			Limits       struct {
				Connections int `json:"discovery_connections"`
			} `json:"limits"`
		}
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &body) != nil ||
			body.Organization != b.o || body.Tier != test.tier || body.Limits.Connections != test.capacity ||
			response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("plan=%s limit=%d HTTP %d", body.Tier, body.Limits.Connections, response.Code)
		}
		response = call("/api/v1/organization/plan?organization_id=" + test.other.base.o)
		if response.Code != http.StatusBadRequest || strings.Contains(response.Body.String(), test.other.base.o) {
			t.Fatalf("caller-supplied org selector: HTTP %d", response.Code)
		}
	}
}
