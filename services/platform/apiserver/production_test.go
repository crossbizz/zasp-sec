package apiserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

func TestAuditExportPostgresBootstrapGroupPermission(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	f := auditExportPGFixture(t, ctx)
	f.register(t, ctx)
	f.groupScope(t, ctx)
	// The sandbox fixture's placeholder references are not valid bootstrap
	// provider references. Set only this fresh fixture's membership row.
	if _, err := f.admin.Exec(ctx, `UPDATE zasp_identity_memberships SET organization_reference='organization-live',member_reference='member-live' WHERE organization_id=$1 AND principal_id=$2`, f.identity.Scope.OrganizationID().String(), f.identity.PrincipalID.String()); err != nil {
		t.Fatal(err)
	}
	database, err := NewPostgresJSONDatabase(&integrationPostgresDriver{connection: f.api})
	if err != nil {
		t.Fatal(err)
	}
	repository, err := NewPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	config, _ := auditExportProductionConfigFixture(t)
	// The factory fixture uses the same registered scope/policy shape; only SDK
	// network I/O is unused by bootstrap. SQL authentication is the real API role.
	exports, err := NewAuditExportProductionHandler(ctx, database, config)
	if err != nil {
		t.Fatal(err)
	}
	dependencies := auditExportCompositionDependencies()
	dependencies.Session = &sessionHTTPHandler{repository: repository}
	invoke := func(installed bool) []string {
		t.Helper()
		var router http.Handler
		var err error
		if installed {
			router, err = NewCompositionWithAuditExports(dependencies, exports)
		} else {
			router, err = NewComposition(dependencies)
		}
		if err != nil {
			t.Fatal(err)
		}
		secured, err := NewProductMiddleware(ProductSecurity{PublicOrigin: "https://audit-export.invalid", MaximumBodyBytes: 1024, Authenticate: repository.Authenticate, GenerateCorrelationID: func() string { return testCorrelationID }}, router)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, "https://audit-export.invalid/api/v1/session/bootstrap", nil).WithContext(ctx)
		request.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: "owned-audit-export-browser-fixture"})
		response := httptest.NewRecorder()
		secured.ServeHTTP(response, request)
		var bootstrap struct {
			Capabilities []string `json:"capabilities"`
			Principal    struct {
				Role string `json:"role"`
			} `json:"principal"`
		}
		if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &bootstrap) != nil || bootstrap.Principal.Role != "read_only_viewer" {
			t.Fatalf("real group bootstrap %d %s", response.Code, response.Body.String())
		}
		return bootstrap.Capabilities
	}
	if caps := invoke(true); !slices.Contains(caps, "audit.exports") || !slices.Contains(caps, "audit.read") {
		t.Fatalf("group-derived effective permission lost: %v", caps)
	}
	if slices.Contains(invoke(false), "audit.exports") {
		t.Fatal("disabled router advertised export")
	}
	if _, err := f.admin.Exec(ctx, `UPDATE zasp_group_mappings SET role='read_only_viewer' WHERE organization_id=$1 AND group_reference='scim-group-test-audit-export'`, f.identity.Scope.OrganizationID().String()); err != nil {
		t.Fatal(err)
	}
	if caps := invoke(true); slices.Contains(caps, "audit.exports") || slices.Contains(caps, "audit.read") {
		t.Fatalf("revoked group permission retained: %v", caps)
	}
}

func TestPostgresProductionSliceSurvivesRepositoryRestartAndIsolatesTenants(t *testing.T) {
	database := newPersistentJSONDatabase(t)
	serverA := newProductionTestServer(t, database)
	client := serverA.Client()

	for _, path := range []string{"/api/v1/home/summary", "/api/v1/agents"} {
		response := productRequest(t, client, http.MethodGet, serverA.URL+path, "session-a", expectedScopeValue(testScope(t, "1")), "", "")
		if response.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status = %d", path, response.StatusCode)
		}
		_ = response.Body.Close()
	}
	serverA.Close()

	serverB := newProductionTestServer(t, database)
	defer serverB.Close()
	persisted := productRequest(t, serverB.Client(), http.MethodGet, serverB.URL+"/api/v1/agents", "session-a", expectedScopeValue(testScope(t, "1")), "", "")
	defer persisted.Body.Close()
	var inventory map[string]any
	if err := json.NewDecoder(persisted.Body).Decode(&inventory); err != nil {
		t.Fatal(err)
	}
	if persisted.StatusCode != http.StatusOK || len(inventory["items"].([]any)) != 1 {
		t.Fatalf("persisted inventory = (%d, %#v)", persisted.StatusCode, inventory)
	}
	foreign := productRequest(t, serverB.Client(), http.MethodGet, serverB.URL+"/api/v1/agents/pid_20000001-0000-4000-8000-000000000001", "session-b", expectedScopeValue(testScope(t, "2")), "", "")
	defer foreign.Body.Close()
	if foreign.StatusCode != http.StatusNotFound {
		t.Fatalf("foreign tenant status = %d, want 404", foreign.StatusCode)
	}
}

func TestProductionHandlersIssueHostOnlySecureSessionCookie(t *testing.T) {
	database := newPersistentJSONDatabase(t)
	repository, err := NewPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	grant := sessionGrant(t, "3")
	handlers, _, err := NewProductionHandlers(repository, CallbackProviderFunc(func(context.Context, string, string) (SessionGrant, error) { return grant, nil }), http.NotFoundHandler(), fixtureCookiePolicy())
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "https://app.zasp.test/api/v1/session/callback", strings.NewReader(`{"provider_token":"provider-token","state":"ssssssssssssssssssssssssssssssss"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	handlers.Session.ServeHTTP(response, request)
	cookies := response.Result().Cookies()
	if response.Code != http.StatusOK || len(cookies) != 1 || response.Body.String() != "{\"return_to\":\"/\"}\n" {
		t.Fatalf("callback = (%d, %#v)", response.Code, cookies)
	}
	cookie := cookies[0]
	if cookie.Name != "__Host-zasp_session" || cookie.Value == "" || cookie.Value == "session-a" || !cookie.Secure || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.Domain != "" {
		t.Fatalf("cookie = %#v", cookie)
	}
	identity, err := repository.Authenticate(context.Background(), Credential{Kind: CredentialBrowserSession, Value: cookie.Value})
	if err != nil || identity.PrincipalID != grant.PrincipalID || len(database.sessions) != 3 {
		t.Fatalf("created session = (%#v, %v, count=%d)", identity, err, len(database.sessions))
	}
}

func TestPostgresRepositorySeparatesBrowserSessionsAndProductTokens(t *testing.T) {
	database := newPersistentJSONDatabase(t)
	database.productTokens["pat-a"] = database.sessions["session-a"]
	repository, err := NewPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repository.Authenticate(context.Background(), Credential{Kind: CredentialBearerToken, Value: "session-a"}); err == nil {
		t.Fatal("browser session authenticated as product token")
	}
	identity, err := repository.Authenticate(context.Background(), Credential{Kind: CredentialBearerToken, Value: "pat-a"})
	if err != nil || identity.CSRFToken != "" || identity.PrincipalID.IsZero() {
		t.Fatalf("product token identity = (%#v, %v)", identity, err)
	}
}

func TestProductTokenCanReadMeWithoutBrowserCSRF(t *testing.T) {
	database := newPersistentJSONDatabase(t)
	database.productTokens["pat-a"] = database.sessions["session-a"]
	server := newProductionTestServer(t, database)
	defer server.Close()
	request, err := http.NewRequest(http.MethodGet, server.URL+"/api/v1/me", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer pat-a")
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	var principal struct {
		ID     string `json:"id"`
		Role   string `json:"role"`
		Active bool   `json:"active"`
	}
	if json.NewDecoder(response.Body).Decode(&principal) != nil || response.StatusCode != http.StatusOK || principal.ID != "pid_10000004-0000-4000-8000-000000000004" || principal.Role != "security_admin" || !principal.Active {
		t.Fatalf("PAT /me = (%d, %#v)", response.StatusCode, principal)
	}
}

func TestProductionAdministrationUsesDurableOrganizationInsteadOfBootstrapPrincipal(t *testing.T) {
	server := newProductionTestServer(t, newPersistentJSONDatabase(t))
	defer server.Close()
	response := productRequest(t, server.Client(), http.MethodGet, server.URL+"/api/v1/organization", "session-a", expectedScopeValue(testScope(t, "1")), "", "")
	defer response.Body.Close()
	var organization struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Domain string `json:"domain"`
	}
	if err := json.NewDecoder(response.Body).Decode(&organization); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || organization.ID != testScope(t, "1").OrganizationID().String() || organization.Name != "Test organization" || organization.Domain != "test.invalid" {
		t.Fatalf("organization = (%d, %#v)", response.StatusCode, organization)
	}
}

func TestProductionBootstrapAdvertisesOnlyMountedDurableCapabilities(t *testing.T) {
	server := newProductionTestServer(t, newPersistentJSONDatabase(t))
	defer server.Close()
	response := productRequest(t, server.Client(), http.MethodGet, server.URL+"/api/v1/session/bootstrap", "session-a", "", "", "")
	defer response.Body.Close()
	var bootstrap struct {
		Capabilities []string `json:"capabilities"`
	}
	if err := json.NewDecoder(response.Body).Decode(&bootstrap); err != nil {
		t.Fatal(err)
	}
	want := []string{"inventory.read", "scope.switch", "policies.read", "integrations.read", "sensors.read", "security-agents.read", "findings.read", "attack-paths.read", "red-team.read", "recovery.read", "administration.read", "system.read", "gateway.read", "findings.write"}
	if response.StatusCode != http.StatusOK || !reflect.DeepEqual(bootstrap.Capabilities, want) {
		t.Fatalf("bootstrap = (%d, %#v)", response.StatusCode, bootstrap.Capabilities)
	}
}

func TestProductionSessionListsAndSwitchesOnlyDurableAuthorizedScopes(t *testing.T) {
	database := newPersistentJSONDatabase(t)
	server := newProductionTestServer(t, database)
	defer server.Close()
	scopeA := testScope(t, "1")
	response := productRequest(t, server.Client(), http.MethodGet, server.URL+"/api/v1/session/scopes", "session-a", expectedScopeValue(scopeA), "", "")
	defer response.Body.Close()
	var page struct {
		Items []struct {
			WorkspaceID   string `json:"workspace_id"`
			EnvironmentID string `json:"environment_id"`
		} `json:"items"`
	}
	if json.NewDecoder(response.Body).Decode(&page) != nil || response.StatusCode != http.StatusOK || len(page.Items) != 2 {
		t.Fatalf("scope page = (%d, %#v)", response.StatusCode, page)
	}
	body := fmt.Sprintf(`{"workspace_id":%q,"environment_id":%q}`, page.Items[1].WorkspaceID, page.Items[1].EnvironmentID)
	response = productRequest(t, server.Client(), http.MethodPut, server.URL+"/api/v1/session/scope", "session-a", expectedScopeValue(scopeA), server.URL, body)
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("switch status = %d", response.StatusCode)
	}
	identity, err := (&PostgresRepository{database: database}).Authenticate(context.Background(), Credential{Kind: CredentialBrowserSession, Value: "session-a"})
	if err != nil || identity.Scope.WorkspaceID().String() != page.Items[1].WorkspaceID {
		t.Fatalf("switched identity = (%#v, %v)", identity, err)
	}
	foreign := testScope(t, "2")
	body = fmt.Sprintf(`{"workspace_id":%q,"environment_id":%q}`, foreign.WorkspaceID(), foreign.EnvironmentID())
	response = productRequest(t, server.Client(), http.MethodPut, server.URL+"/api/v1/session/scope", "session-a", expectedScopeValue(alternateScope(t, scopeA.OrganizationID())), server.URL, body)
	defer response.Body.Close()
	if response.StatusCode != http.StatusNotFound {
		t.Fatalf("foreign switch status = %d", response.StatusCode)
	}
}

func TestBootstrapPayloadSourceContainsOnlyMountedDurableCapabilities(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	bootstrap := bootstrapJSON(identity)
	if !reflect.DeepEqual(bootstrap["permissions"], identity.Permissions) {
		t.Fatalf("permissions = %#v", bootstrap["permissions"])
	}
	if !reflect.DeepEqual(bootstrap["capabilities"], []string{"inventory.read", "scope.switch", "policies.read", "integrations.read", "sensors.read", "security-agents.read", "findings.read", "attack-paths.read", "red-team.read", "recovery.read", "administration.read", "system.read", "gateway.read", "findings.write"}) {
		t.Fatalf("capabilities = %#v", bootstrap["capabilities"])
	}
}

func TestBootstrapMapsWorkflowManagementWithoutProviderOnlyCapabilities(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.Permissions = []string{"view", "manage_workflows"}
	payload, err := authorizedBootstrap(json.RawMessage(`{"principal":{}}`), identity)
	if err != nil {
		t.Fatal(err)
	}
	var bootstrap struct {
		Capabilities []string `json:"capabilities"`
	}
	if json.Unmarshal(payload, &bootstrap) != nil {
		t.Fatal("bootstrap did not decode")
	}
	want := []string{"inventory.read", "scope.switch", "policies.read", "integrations.read", "sensors.read", "security-agents.read", "findings.read", "attack-paths.read", "red-team.read", "recovery.read", "administration.read", "system.read", "gateway.read", "inventory.write", "policies.write", "integrations.write", "sensors.write", "security-agents.write"}
	if !reflect.DeepEqual(bootstrap.Capabilities, want) || strings.Contains(string(payload), "authorize") || strings.Contains(string(payload), "sync") {
		t.Fatalf("workflow capabilities = %#v payload=%s", bootstrap.Capabilities, payload)
	}
}

func TestBootstrapMapsRedTeamExecutionWithoutWorkflowMutationAuthority(t *testing.T) {
	identity := fixtureRequestIdentity(t)
	identity.Permissions = []string{"view", "run_tests"}
	payload, err := authorizedBootstrap(json.RawMessage(`{"principal":{}}`), identity)
	if err != nil {
		t.Fatal(err)
	}
	var bootstrap struct {
		Capabilities []string `json:"capabilities"`
	}
	if json.Unmarshal(payload, &bootstrap) != nil {
		t.Fatal("bootstrap did not decode")
	}
	want := []string{"inventory.read", "scope.switch", "policies.read", "integrations.read", "sensors.read", "security-agents.read", "findings.read", "attack-paths.read", "red-team.read", "recovery.read", "administration.read", "system.read", "gateway.read", "red-team.write", "addon-scans.share"}
	if !reflect.DeepEqual(bootstrap.Capabilities, want) || strings.Contains(string(payload), "integrations.write") {
		t.Fatalf("red team capabilities = %#v payload=%s", bootstrap.Capabilities, payload)
	}
}

func TestProductionProviderFailureReturnsRetryableErrorWithoutFixtureFallback(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "https://app.zasp.test/api/v1/home/summary", nil)
	request = request.WithContext(context.WithValue(request.Context(), identityContextKey{}, fixtureRequestIdentity(t)))
	request = request.WithContext(context.WithValue(request.Context(), routedOperationContextKey{}, RoutedOperation{OperationID: "getHomeSummary", PathParameters: map[string]string{}}))
	response := httptest.NewRecorder()
	(&coreHTTPHandler{repository: unavailableCoreRepository{}, boundary: inventoryDependency}).ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	var envelope map[string]any
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope["code"] != "provider_unavailable" || envelope["retryable"] != true || strings.Contains(response.Body.String(), "items") {
		t.Fatalf("provider envelope = %#v", envelope)
	}
}

func TestProductionConflictUsesFixedNondisclosingEnvelope(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "https://app.zasp.test/api/v1/home/summary", nil)
	response := httptest.NewRecorder()
	writeProductionError(response, request, ErrRepositoryConflict)
	if response.Code != http.StatusConflict || decodeErrorCode(t, response) != "operation_conflict" {
		t.Fatalf("conflict = (%d, %s)", response.Code, response.Body.String())
	}
}

type unavailableCoreRepository struct{}

func (unavailableCoreRepository) Read(context.Context, domain.Scope, string) (json.RawMessage, error) {
	return nil, ErrRepositoryUnavailable
}
func (unavailableCoreRepository) Write(context.Context, domain.Scope, string, json.RawMessage) (json.RawMessage, error) {
	return nil, ErrRepositoryUnavailable
}

func newProductionTestServer(t *testing.T, database *persistentJSONDatabase) *httptest.Server {
	t.Helper()
	repository, err := NewPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	handlers, authenticate, err := NewProductionHandlers(repository, CallbackProviderFunc(func(context.Context, string, string) (SessionGrant, error) { return sessionGrant(t, "3"), nil }), http.NotFoundHandler(), fixtureCookiePolicy())
	if err != nil {
		t.Fatal(err)
	}
	composition, err := NewComposition(handlers)
	if err != nil {
		t.Fatal(err)
	}
	var origin string
	secured, err := NewProductMiddleware(ProductSecurity{
		PublicOrigin: "https://placeholder.invalid", MaximumBodyBytes: 16 * 1024, Authenticate: authenticate,
		GenerateCorrelationID: func() string { return "pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee" },
	}, composition)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if origin != "" && request.Header.Get("Origin") == origin {
			request.Header.Set("Origin", "https://placeholder.invalid")
		}
		secured.ServeHTTP(writer, request)
	}))
	origin = server.URL
	return server
}

func fixtureCookiePolicy() CookiePolicy {
	return CookiePolicy{Secure: true, WorkflowSigningKey: []byte("0123456789abcdef0123456789abcdef"), TokenRevealKey: []byte("0123456789abcdef0123456789abcdef"), Clock: func() time.Time { return time.Date(2026, 8, 18, 12, 0, 0, 0, time.UTC) }, DeploymentMode: "saas", DiscoveryParserVersion: "parser-v1", DiscoveryToolVersion: "tool-v1", FindingTickets: FindingTicketCreatorFunc(func(context.Context, FindingTicketCommand) (FindingTicket, error) {
		return FindingTicket{}, ErrRepositoryUnavailable
	})}
}

func TestProductionHandlersMountDiscoveryLifecycleAtV13(t *testing.T) {
	integrationID := "pid_82000001-0000-4000-8000-000000000001"
	now := "2026-08-19T00:00:00Z"
	database := &discoveryCallDatabase{schema: DiscoveryExecutionSchemaVersion, responses: map[string]json.RawMessage{
		postgresExecutionReadySQL:                json.RawMessage(`true`),
		postgresDiscoveryPrincipalReadySQL:       json.RawMessage(`true`),
		postgresExecutionPublicScheduleDetailSQL: json.RawMessage(`{"integration_id":"` + integrationID + `","cadence_seconds":3600,"state":"disabled","time_zone":"UTC","next_run_at":null,"version":2,"created_at":"` + now + `","updated_at":"` + now + `"}`),
	}}
	repository, err := NewPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	handlers, _, err := NewProductionHandlers(repository, CallbackProviderFunc(func(context.Context, string, string) (SessionGrant, error) { return SessionGrant{}, nil }), http.NotFoundHandler(), fixtureCookiePolicy())
	if err != nil {
		t.Fatal(err)
	}
	composition, err := NewComposition(handlers)
	if err != nil {
		t.Fatal(err)
	}
	identity := fixtureRequestIdentity(t)
	request := httptest.NewRequest(http.MethodGet, "https://app.zasp.test/api/v1/integrations/"+integrationID+"/schedule", nil)
	request = request.WithContext(context.WithValue(request.Context(), identityContextKey{}, identity))
	request.Header.Set(expectedScopeHeader, expectedScopeValue(identity.Scope))
	response := httptest.NewRecorder()
	composition.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("ETag") != `"2"` {
		t.Fatalf("status=%d headers=%#v body=%s", response.Code, response.Header(), response.Body.String())
	}

	policy := fixtureCookiePolicy()
	policy.DiscoveryParserVersion = ""
	if _, _, err := NewProductionHandlers(repository, CallbackProviderFunc(func(context.Context, string, string) (SessionGrant, error) { return SessionGrant{}, nil }), http.NotFoundHandler(), policy); !errors.Is(err, ErrRepositoryConfiguration) {
		t.Fatalf("missing parser version error=%v", err)
	}
}

func TestProductionHandlersUseTypedInventoryAtV14(t *testing.T) {
	database := &discoveryCallDatabase{schema: TypedInventorySchemaVersion, responses: map[string]json.RawMessage{
		postgresInventoryReadinessSQL:      json.RawMessage(`true`),
		postgresDiscoveryPrincipalReadySQL: json.RawMessage(`true`),
	}}
	repository, err := NewPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	handlers, _, err := NewProductionHandlers(repository, CallbackProviderFunc(func(context.Context, string, string) (SessionGrant, error) { return SessionGrant{}, nil }), http.NotFoundHandler(), fixtureCookiePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := handlers.Inventory.(*inventoryHTTPHandler); !ok {
		t.Fatalf("inventory handler = %T", handlers.Inventory)
	}
	definitions := map[string]dependencyKind{}
	for _, operation := range coreOperations {
		definitions[operation.OperationID] = operation.dependency
	}
	if definitions["getHomeSummary"] != inventoryDependency {
		t.Fatalf("home dependency = %v", definitions["getHomeSummary"])
	}
	database.responses[postgresInventoryReadinessSQL] = json.RawMessage(`false`)
	if _, _, err := NewProductionHandlers(repository, CallbackProviderFunc(func(context.Context, string, string) (SessionGrant, error) { return SessionGrant{}, nil }), http.NotFoundHandler(), fixtureCookiePolicy()); !errors.Is(err, ErrRepositoryConfiguration) {
		t.Fatalf("false inventory readiness error=%v", err)
	}
}

func TestProductionHandlersPreserveDiscoveryAndTypedInventoryAtV15(t *testing.T) {
	database := &discoveryCallDatabase{schema: RuntimeDataPlaneSchemaVersion, responses: map[string]json.RawMessage{
		postgresRuntimeDataPlaneReadinessSQL: json.RawMessage(`true`),
		postgresDiscoveryPrincipalReadySQL:   json.RawMessage(`true`),
	}}
	repository, err := NewPostgresRepository(database)
	if err != nil {
		t.Fatal(err)
	}
	handlers, _, err := NewProductionHandlers(repository, CallbackProviderFunc(func(context.Context, string, string) (SessionGrant, error) { return SessionGrant{}, nil }), http.NotFoundHandler(), fixtureCookiePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := handlers.Inventory.(*inventoryHTTPHandler); !ok {
		t.Fatalf("inventory handler = %T", handlers.Inventory)
	}
	sensorSurface, ok := handlers.Workflow.(*sensorWorkflowSurface)
	if !ok {
		t.Fatalf("workflow handler = %T", handlers.Workflow)
	}
	if _, ok := sensorSurface.workflow.(*discoveryWorkflowSurface); !ok {
		t.Fatalf("sensor workflow delegate = %T", sensorSurface.workflow)
	}
}

func TestProductionHandlersRequireAndRouteCurrentSecurityAgentAuthority(t *testing.T) {
	mainDatabase := &discoveryCallDatabase{schema: SecurityAgentExecutionSchemaVersion, responses: map[string]json.RawMessage{
		postgresSecurityAgentExecutionReadinessSQL: json.RawMessage(`true`),
		postgresDiscoveryPrincipalReadySQL:         json.RawMessage(`true`),
	}}
	mainRepository, err := NewPostgresRepository(mainDatabase)
	if err != nil {
		t.Fatal(err)
	}
	provider := CallbackProviderFunc(func(context.Context, string, string) (SessionGrant, error) { return SessionGrant{}, nil })
	if _, _, err := NewProductionHandlers(mainRepository, provider, http.NotFoundHandler(), fixtureCookiePolicy()); !errors.Is(err, ErrRepositoryConfiguration) {
		t.Fatalf("v18 handler without scoped security-agent authority error=%v", err)
	}

	securityDatabase := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresSecurityAgentAuthorityReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresSecurityAgentDefinitionPageSQL: json.RawMessage(`{"items":[{"id":"pid_78000001-0000-4000-8000-000000000001","name":"Contain compromised runtime","enabled":false}],"next_id":null}`),
	}}
	securityRepository, err := NewSecurityAgentPostgresRepository(securityDatabase)
	if err != nil {
		t.Fatal(err)
	}
	handlers, _, err := NewProductionHandlersWithSecurityAgent(mainRepository, securityRepository, provider, http.NotFoundHandler(), fixtureCookiePolicy())
	if err != nil {
		t.Fatal(err)
	}
	composition, err := NewComposition(handlers)
	if err != nil {
		t.Fatal(err)
	}
	identity := fixtureRequestIdentity(t)
	request := httptest.NewRequest(http.MethodGet, "https://app.zasp.test/api/v1/security-agents?limit=10", nil)
	request = request.WithContext(context.WithValue(request.Context(), identityContextKey{}, identity))
	request.Header.Set(expectedScopeHeader, expectedScopeValue(identity.Scope))
	response := httptest.NewRecorder()
	composition.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Contain compromised runtime") {
		t.Fatalf("security-agent list status=%d body=%s", response.Code, response.Body.String())
	}
	if len(securityDatabase.statements) != 11 || securityDatabase.statements[0] != postgresRecoverySecurityAgentReadySQL || securityDatabase.statements[1] != postgresAttackLabExecutionSecurityAgentReadySQL || securityDatabase.statements[2] != postgresRedTeamExecutionSecurityAgentReadySQL || securityDatabase.statements[10] != postgresSecurityAgentDefinitionPageSQL {
		t.Fatalf("security-agent statements=%#v", securityDatabase.statements)
	}
	for _, statement := range mainDatabase.queries {
		if statement == postgresSecurityAgentDefinitionPageSQL {
			t.Fatalf("general API database handled security-agent definition page")
		}
	}
}

func TestProductionHandlersMountMatchingV26AttackLabAuthority(t *testing.T) {
	mainDatabase := &discoveryCallDatabase{schema: AttackLabExecutionSchemaVersion, responses: map[string]json.RawMessage{
		postgresAttackLabExecutionReadinessSQL: json.RawMessage(`true`),
		postgresDiscoveryPrincipalReadySQL:     json.RawMessage(`true`),
	}}
	mainRepository, err := NewPostgresRepository(mainDatabase)
	if err != nil {
		t.Fatal(err)
	}
	securityDatabase := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresAttackLabExecutionSecurityAgentReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
	}}
	securityRepository, err := NewSecurityAgentPostgresRepository(securityDatabase)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewRepositoryIdentityProvider(fixedExternalAuthenticator{}, &fixedGrantResolver{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewProductionHandlersWithSecurityAgent(mainRepository, securityRepository, provider, http.NotFoundHandler(), fixtureCookiePolicy()); err != nil {
		t.Fatalf("v26 production handler error=%v", err)
	}
	if len(securityDatabase.statements) != 2 || securityDatabase.statements[0] != postgresRecoverySecurityAgentReadySQL || securityDatabase.statements[1] != postgresAttackLabExecutionSecurityAgentReadySQL {
		t.Fatalf("v26 readiness statements=%#v", securityDatabase.statements)
	}
}

func TestProductionHandlersMountRecoveryOnlyAtExactV27Authority(t *testing.T) {
	mainDatabase := &discoveryCallDatabase{schema: ProductionRecoverySchemaVersion, responses: map[string]json.RawMessage{
		postgresProductionRecoveryReadinessSQL: json.RawMessage(`true`),
		postgresDiscoveryPrincipalReadySQL:     json.RawMessage(`true`),
		postgresRecoveryGetBackupSQL:           json.RawMessage(`{"id":"` + testRecoveryBackupID + `","version":1,"state":"queued","retention_days":30,"attempt":0,"created_at":"2026-08-25T12:00:00Z"}`),
	}}
	mainRepository, err := NewPostgresRepository(mainDatabase)
	if err != nil {
		t.Fatal(err)
	}
	securityDatabase := &securityAgentRepositoryDatabase{responses: map[string]json.RawMessage{
		postgresRecoverySecurityAgentReadySQL: json.RawMessage(`{"release":true,"principal":true}`),
		postgresRedTeamListDefinitionsSQL:     json.RawMessage(`{"items":[],"next_cursor":null}`),
	}}
	securityRepository, err := NewSecurityAgentPostgresRepository(securityDatabase)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := NewRepositoryIdentityProvider(fixedExternalAuthenticator{}, &fixedGrantResolver{})
	if err != nil {
		t.Fatal(err)
	}
	handlers, _, err := NewProductionHandlersWithSecurityAgent(mainRepository, securityRepository, provider, http.NotFoundHandler(), fixtureCookiePolicy())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := handlers.Workflow.(*recoveryWorkflowSurface); !ok {
		t.Fatalf("workflow surface=%T", handlers.Workflow)
	}
	composition, err := NewComposition(handlers)
	if err != nil {
		t.Fatal(err)
	}
	identity := fixtureRequestIdentity(t)
	request := httptest.NewRequest(http.MethodGet, "https://app.zasp.test/api/v1/recovery/backups/"+testRecoveryBackupID, nil)
	request = request.WithContext(context.WithValue(request.Context(), identityContextKey{}, identity))
	request.Header.Set(expectedScopeHeader, expectedScopeValue(identity.Scope))
	response := httptest.NewRecorder()
	composition.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), testRecoveryBackupID) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	redTeamRequest := httptest.NewRequest(http.MethodGet, "https://app.zasp.test/api/v1/tests?limit=10", nil)
	redTeamRequest = redTeamRequest.WithContext(context.WithValue(redTeamRequest.Context(), identityContextKey{}, identity))
	redTeamRequest.Header.Set(expectedScopeHeader, expectedScopeValue(identity.Scope))
	redTeamResponse := httptest.NewRecorder()
	composition.ServeHTTP(redTeamResponse, redTeamRequest)
	if redTeamResponse.Code != http.StatusOK || strings.TrimSpace(redTeamResponse.Body.String()) != `{"items":[]}` {
		t.Fatalf("red-team status=%d body=%s", redTeamResponse.Code, redTeamResponse.Body.String())
	}
	if securityDatabase.statements[len(securityDatabase.statements)-1] != postgresRedTeamListDefinitionsSQL {
		t.Fatalf("red-team authority statements=%#v", securityDatabase.statements)
	}
	for _, statement := range mainDatabase.queries {
		if statement == postgresRedTeamListDefinitionsSQL {
			t.Fatal("general API database handled Red Team authority")
		}
	}
	if got := capabilitiesForPermissions([]string{"view", "manage_identity"}); !containsString(got, "recovery.read") || !containsString(got, "recovery.write") {
		t.Fatalf("capabilities=%v", got)
	}
}

func TestDeploymentAuthenticatorPinsSingleTenantOrganization(t *testing.T) {
	allowedScope := testScope(t, "8")
	disallowedScope := testScope(t, "9")
	allowed := allowedScope.OrganizationID()
	authenticate := func(context.Context, Credential) (RequestIdentity, error) {
		return RequestIdentity{PrincipalID: testScope(t, "1").OrganizationID(), Scope: disallowedScope, Permissions: []string{"view"}, CSRFToken: strings.Repeat("c", 32), CredentialKind: CredentialBrowserSession}, nil
	}
	wrapped, err := deploymentAuthenticator(authenticate, "single_tenant", allowed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped(context.Background(), Credential{Kind: CredentialBrowserSession, Value: "session"}); !errors.Is(err, ErrRepositoryAuthentication) {
		t.Fatalf("cross-tenant authentication error = %v", err)
	}

	authenticate = func(context.Context, Credential) (RequestIdentity, error) {
		return RequestIdentity{PrincipalID: testScope(t, "1").OrganizationID(), Scope: allowedScope, Permissions: []string{"view"}, CSRFToken: strings.Repeat("c", 32), CredentialKind: CredentialBrowserSession}, nil
	}
	wrapped, err = deploymentAuthenticator(authenticate, "single_tenant", allowed)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrapped(context.Background(), Credential{Kind: CredentialBrowserSession, Value: "session"}); err != nil {
		t.Fatalf("pinned authentication error = %v", err)
	}
	if _, err := deploymentAuthenticator(authenticate, "saas", allowed); err == nil {
		t.Fatal("saas accepted an organization pin")
	}
}

func productRequest(t *testing.T, client *http.Client, method, target, session, expectedScope, origin, body string) *http.Response {
	t.Helper()
	request, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(&http.Cookie{Name: "__Host-zasp_session", Value: session})
	if expectedScope != "" {
		request.Header.Set(expectedScopeHeader, expectedScope)
	}
	if origin != "" {
		request.Header.Set("Origin", origin)
		request.Header.Set("X-CSRF-Token", strings.Repeat("c", 32))
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

type persistentJSONDatabase struct {
	mu               sync.Mutex
	sessions         map[string]RequestIdentity
	productTokens    map[string]RequestIdentity
	records          map[string]map[string]json.RawMessage
	authorizedScopes map[string][]domain.Scope
}

func newPersistentJSONDatabase(t *testing.T) *persistentJSONDatabase {
	t.Helper()
	scopeA := testScope(t, "1")
	scopeB := testScope(t, "2")
	scopeA2 := alternateScope(t, scopeA.OrganizationID())
	principalA, _ := domain.ParseProductID("pid_10000004-0000-4000-8000-000000000004")
	principalB, _ := domain.ParseProductID("pid_20000004-0000-4000-8000-000000000004")
	return &persistentJSONDatabase{
		sessions: map[string]RequestIdentity{
			"session-a": {PrincipalID: principalA, Scope: scopeA, Permissions: []string{"view", "manage_findings"}, CSRFToken: strings.Repeat("c", 32)},
			"session-b": {PrincipalID: principalB, Scope: scopeB, Permissions: []string{"view"}, CSRFToken: strings.Repeat("d", 32)},
		},
		productTokens:    map[string]RequestIdentity{},
		authorizedScopes: map[string][]domain.Scope{principalA.String(): {scopeA, scopeA2}, principalB.String(): {scopeB}},
		records: map[string]map[string]json.RawMessage{
			scopeKey(scopeA): {
				"home":     json.RawMessage(`{"agent_count":1,"high_risk_paths":1,"verified_changes":0,"blocked_changes":0,"pending_approvals":0,"oldest_approval_age_seconds":0,"needs_human_runs":0,"failed_runs":0,"inconclusive_runs":0,"recent_contained":0,"recent_remediated":0,"healthy":true,"attention_required":false}`),
				"agents":   json.RawMessage(`{"items":[{"id":"pid_20000001-0000-4000-8000-000000000001","name":"Support agent","kind":"agent","owner":"security","team":"platform","tags":[],"evidence_id":"pid_20000006-0000-4000-8000-000000000006","first_seen":"2026-08-18T09:00:00Z","last_seen":"2026-08-18T10:00:00Z"}]}`),
				"findings": json.RawMessage(`{"items":[{"id":"pid_20000005-0000-4000-8000-000000000005","source":"posture","title":"Owner missing","severity":"high","status":"open","agent_id":"pid_20000001-0000-4000-8000-000000000001","evidence_ids":["pid_20000006-0000-4000-8000-000000000006"],"risk_factors":[]}]}`),
				"finding:pid_20000005-0000-4000-8000-000000000005": json.RawMessage(`{"id":"pid_20000005-0000-4000-8000-000000000005","source":"posture","title":"Owner missing","severity":"high","status":"open","agent_id":"pid_20000001-0000-4000-8000-000000000001","evidence_ids":["pid_20000006-0000-4000-8000-000000000006"],"risk_factors":[]}`),
				"attack_paths": json.RawMessage(`{"items":[{"id":"pid_20000007-0000-4000-8000-000000000007","entry_id":"pid_20000001-0000-4000-8000-000000000001","sink_id":"pid_20000003-0000-4000-8000-000000000003","node_ids":["pid_20000001-0000-4000-8000-000000000001","pid_20000003-0000-4000-8000-000000000003"],"state":"observed","evidence_ids":["pid_20000006-0000-4000-8000-000000000006"],"blocked_edge":-1}]}`),
			},
			scopeKey(scopeB):  {},
			scopeKey(scopeA2): {"agents": json.RawMessage(`{"items":[]}`), "home": json.RawMessage(`{"agent_count":0,"high_risk_paths":0,"verified_changes":0,"blocked_changes":0,"pending_approvals":0,"oldest_approval_age_seconds":0,"needs_human_runs":0,"failed_runs":0,"inconclusive_runs":0,"recent_contained":0,"recent_remediated":0,"healthy":true,"attention_required":false}`)},
		},
	}
}

func sessionGrant(t *testing.T, suffix string) SessionGrant {
	t.Helper()
	scope := testScope(t, suffix)
	principal, _ := domain.ParseProductID("pid_" + suffix + "0000004-0000-4000-8000-000000000004")
	return SessionGrant{PrincipalID: principal, Scope: scope, Permissions: []string{"view"}, ExpiresAt: time.Now().UTC().Add(time.Hour).Truncate(time.Second)}
}

func (database *persistentJSONDatabase) SchemaVersion(context.Context) (string, error) {
	return CoreSchemaVersion, nil
}
func (database *persistentJSONDatabase) QueryJSON(_ context.Context, statement string, arguments ...any) (json.RawMessage, error) {
	database.mu.Lock()
	defer database.mu.Unlock()
	switch statement {
	case postgresGetOrganizationSQL:
		for _, identity := range database.sessions {
			if identity.Scope.OrganizationID().String() == arguments[0].(string) {
				return json.Marshal(map[string]string{"id": arguments[0].(string), "name": "Test organization", "domain": "test.invalid"})
			}
		}
		return nil, ErrRepositoryNotFound
	case postgresAuthenticateSessionSQL:
		identity, ok := database.sessions[arguments[0].(string)]
		if !ok {
			return nil, ErrRepositoryAuthentication
		}
		return json.Marshal(identityJSON(identity))
	case postgresAuthenticatePATSQL:
		identity, ok := database.productTokens[arguments[0].(string)]
		if !ok {
			return nil, ErrRepositoryAuthentication
		}
		identity.CSRFToken = ""
		return json.Marshal(identityJSON(identity))
	case postgresCreateSessionSQL:
		token, csrf := arguments[0].(string), arguments[1].(string)
		principal, _ := domain.ParseProductID(arguments[2].(string))
		organization, _ := domain.ParseProductID(arguments[3].(string))
		workspace, _ := domain.ParseProductID(arguments[4].(string))
		environment, _ := domain.ParseProductID(arguments[5].(string))
		scope, _ := domain.NewScope(organization, workspace, environment)
		var permissions []string
		_ = json.Unmarshal(arguments[6].(json.RawMessage), &permissions)
		identity := RequestIdentity{PrincipalID: principal, Scope: scope, Permissions: permissions, CSRFToken: csrf}
		database.sessions[token] = identity
		return json.Marshal(identityJSON(identity))
	case postgresBootstrapSQL:
		principal := arguments[0].(string)
		for _, identity := range database.sessions {
			if identity.PrincipalID.String() == principal {
				return json.Marshal(bootstrapJSON(identity))
			}
		}
		return nil, ErrRepositoryNotFound
	case postgresCoreReadSQL:
		operation := arguments[0].(string)
		key := arguments[1].(string) + "/" + arguments[2].(string) + "/" + arguments[3].(string)
		value, ok := database.records[key][operation]
		if !ok {
			return nil, ErrRepositoryNotFound
		}
		return append(json.RawMessage(nil), value...), nil
	case postgresRiskHighPathCountSQL:
		return json.RawMessage(`0`), nil
	case postgresListScopesSQL:
		principal := arguments[0].(string)
		scopes := database.authorizedScopes[principal]
		items := make([]map[string]string, 0, len(scopes))
		for index, scope := range scopes {
			items = append(items, map[string]string{"organization_id": scope.OrganizationID().String(), "workspace_id": scope.WorkspaceID().String(), "environment_id": scope.EnvironmentID().String(), "label": fmt.Sprintf("Scope %d", index+1)})
		}
		return json.Marshal(map[string]any{"items": items})
	case postgresSwitchScopeSQL:
		token, csrf, principal := arguments[0].(string), arguments[1].(string), arguments[2].(string)
		identity, ok := database.sessions[token]
		if !ok || identity.PrincipalID.String() != principal {
			return nil, ErrRepositoryNotFound
		}
		workspace, _ := domain.ParseProductID(arguments[4].(string))
		environment, _ := domain.ParseProductID(arguments[5].(string))
		target, _ := domain.NewScope(identity.Scope.OrganizationID(), workspace, environment)
		authorized := false
		for _, scope := range database.authorizedScopes[principal] {
			if scope == target {
				authorized = true
			}
		}
		if !authorized {
			return nil, ErrRepositoryNotFound
		}
		identity.Scope = target
		identity.CSRFToken = csrf
		database.sessions[token] = identity
		return json.Marshal(identityJSON(identity))
	default:
		return nil, errors.New("unexpected SQL")
	}
}

func alternateScope(t *testing.T, organization domain.ProductID) domain.Scope {
	t.Helper()
	workspace, _ := domain.ParseProductID("pid_10000022-0000-4000-8000-000000000022")
	environment, _ := domain.ParseProductID("pid_10000023-0000-4000-8000-000000000023")
	scope, err := domain.NewScope(organization, workspace, environment)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}
func (database *persistentJSONDatabase) Exec(_ context.Context, statement string, arguments ...any) error {
	if statement != postgresRevokeSessionSQL {
		return errors.New("unexpected SQL")
	}
	database.mu.Lock()
	defer database.mu.Unlock()
	delete(database.sessions, arguments[0].(string))
	return nil
}

func testScope(t *testing.T, suffix string) domain.Scope {
	t.Helper()
	organization, _ := domain.ParseProductID("pid_" + suffix + "0000001-0000-4000-8000-000000000001")
	workspace, _ := domain.ParseProductID("pid_" + suffix + "0000002-0000-4000-8000-000000000002")
	environment, _ := domain.ParseProductID("pid_" + suffix + "0000003-0000-4000-8000-000000000003")
	scope, err := domain.NewScope(organization, workspace, environment)
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func TestAdministrationGroupReferenceRequiresStytchSCIMResourceID(t *testing.T) {
	for _, reference := range []string{
		"scim-group-test-018f85a0-2c17-7ba3-91d1-7f0382dd7c31",
		"scim-group-live-018f85a0-2c17-7ba3-91d1-7f0382dd7c32",
	} {
		if !validAdministrationGroupReference(reference) {
			t.Fatalf("valid Stytch SCIM group rejected: %q", reference)
		}
	}
	for _, reference := range []string{"idp-group-platform", "scim-group-stage-a", "scim-group-test-"} {
		if validAdministrationGroupReference(reference) {
			t.Fatalf("foreign group reference accepted: %q", reference)
		}
	}
}
