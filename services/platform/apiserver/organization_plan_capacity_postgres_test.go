package apiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestPlanCapacityOrganizationWidePostgres(t *testing.T) {
	ctx, operator := startBaselineDatabase(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := operator.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	organization := ws3ID("63", 1)
	other := ws3ID("63", 2)
	delivery := ws3ID("63", 21)
	workspace := ws3ID("63", 3)
	firstEnvironment := ws3ID("63", 4)
	secondEnvironment := ws3ID("63", 5)
	exec(`INSERT INTO public.zasp_organizations(id,name,domain)
	      VALUES($1,'Northstar','northstar.invalid'),($2,'Alex Personal','personal.invalid'),($3,'Field Team','field.invalid')`, organization, other, delivery)

	// The predecessor path has no grants. The assertions below still exercise
	// its real schema, which admits both last-slot requests.
	var hasPlans bool
	if err := operator.QueryRow(ctx, `SELECT to_regnamespace('zasp_org_plan') IS NOT NULL`).Scan(&hasPlans); err != nil {
		t.Fatal(err)
	}
	if hasPlans {
		exec(`SELECT zasp_org_plan.operator_set($1,'startup',clock_timestamp(),clock_timestamp()+interval '1 year',
		      'fixture-order','Fixture',0,'{}',false,NULL)`, organization)
		exec(`SELECT zasp_org_plan.initialize_free($1)`, other)
		exec(`SELECT zasp_org_plan.operator_set($1,'enterprise',clock_timestamp(),clock_timestamp()+interval '1 year',
		      'fixture-delivery-order','Fixture',0,'{"delivery_enabled":1}',false,NULL)`, delivery)
	}
	exec(`INSERT INTO public.zasp_workspaces(organization_id,id,name)
	      VALUES($1,$3,'Default'),($2,$3,'Default'),($4,$3,'Default')`, organization, other, workspace, delivery)
	exec(`INSERT INTO public.zasp_environments(organization_id,workspace_id,id,name,environment_class)
	      VALUES($1,$3,$4,'Development','development'),($1,$3,$5,'Production','production'),
	            ($2,$3,$4,'Development','development'),($6,$3,$4,'Development','development')`, organization, other, workspace, firstEnvironment, secondEnvironment, delivery)

	insert := `INSERT INTO public.zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,state)
	           VALUES($1,$2,$3,$4,$5,'1.0.0',$4,$6)`
	for n := 10; n < 14; n++ {
		exec(insert, organization, workspace, firstEnvironment, ws3ID("63", n), "github", "pending")
	}
	// Delivery destinations have a separate entitlement and use no source slot.
	exec(insert, delivery, workspace, firstEnvironment, ws3ID("63", 14), "generic-webhook", "active")

	assertPlanCapacityRace(t, ctx, operator.Config(), insert,
		[]any{organization, workspace, firstEnvironment, ws3ID("63", 15), "github", "pending"},
		[]any{organization, workspace, secondEnvironment, ws3ID("63", 16), "github", "pending"})
	var active, reserved int
	if err := operator.QueryRow(ctx, `SELECT active_connections,reserved_connections FROM zasp_org_plan.connection_usage($1)`, organization).Scan(&active, &reserved); err != nil || active != 0 || reserved != 5 {
		t.Fatalf("connection usage: active=%d reserved=%d err=%v", active, reserved, err)
	}
	if err := operator.QueryRow(ctx, `SELECT active_connections,reserved_connections FROM zasp_org_plan.connection_usage($1)`, delivery).Scan(&active, &reserved); err != nil || active != 0 || reserved != 0 {
		t.Fatalf("delivery usage: active=%d reserved=%d err=%v", active, reserved, err)
	}
	if _, err := operator.Exec(ctx, insert, other, workspace, firstEnvironment, ws3ID("63", 17), "github", "pending"); planCapacitySQLState(err) != "ZP001" {
		t.Fatalf("Free discovery admission: %v", err)
	}
	if _, err := operator.Exec(ctx, insert, organization, workspace, firstEnvironment, ws3ID("63", 22), "generic-webhook", "active"); planCapacitySQLState(err) != "ZP001" {
		t.Fatalf("unqualified delivery admission: %v", err)
	}
	if _, err := operator.Exec(ctx, `INSERT INTO public.zasp_workspaces(organization_id,id,name) VALUES($1,$2,'Another')`, organization, ws3ID("63", 18)); planCapacitySQLState(err) != "ZP002" {
		t.Fatalf("Startup workspace admission: %v", err)
	}
	exec(`INSERT INTO public.zasp_environments(organization_id,workspace_id,id,name,environment_class) VALUES($1,$2,$3,'Test','test')`, organization, workspace, ws3ID("63", 19))
	if _, err := operator.Exec(ctx, `INSERT INTO public.zasp_environments(organization_id,workspace_id,id,name,environment_class) VALUES($1,$2,$3,'Extra','test')`, organization, workspace, ws3ID("63", 20)); planCapacitySQLState(err) != "ZP002" {
		t.Fatalf("Startup environment admission: %v", err)
	}
	for _, resource := range []struct{ table, id string }{
		{"zasp_integrations", ws3ID("63", 17)},
		{"zasp_workspaces", ws3ID("63", 18)},
		{"zasp_environments", ws3ID("63", 20)},
	} {
		var exists bool
		if err := operator.QueryRow(ctx, fmt.Sprintf(`SELECT EXISTS(SELECT FROM public.%s WHERE id=$1)`, resource.table), resource.id).Scan(&exists); err != nil || exists {
			t.Fatalf("denied %s row persisted: exists=%t err=%v", resource.table, exists, err)
		}
	}

	// Reconnecting to the existing source uses the same slot. A staged
	// provider attempt keeps that slot until native PKCE cleanup settles.
	existing, cleanup := ws3ID("63", 10), ws3ID("63", 23)
	exec(`SELECT zasp_org_plan.require_source($1,$2,$3,$4,true)`, organization, workspace, firstEnvironment, existing)
	exec(`SELECT public.zasp_connector_stage_pkce_cleanup($1,$2,$3,$4,$5,'','github','ref:oauth/pkce/fixture',decode(repeat('a',64),'hex'),transaction_timestamp(),'oauth_attempt_expiry')`,
		organization, workspace, firstEnvironment, cleanup, existing)
	if err := operator.QueryRow(ctx, `SELECT reserved_connections FROM zasp_org_plan.connection_usage($1)`, organization).Scan(&reserved); err != nil || reserved != 5 {
		t.Fatalf("pending cleanup should retain the slot: reserved=%d err=%v", reserved, err)
	}
	exec(`SELECT public.zasp_connector_complete_pkce_cleanup($1,$2,$3,$4,'','')`, organization, workspace, firstEnvironment, cleanup)
	if err := operator.QueryRow(ctx, `SELECT reserved_connections FROM zasp_org_plan.connection_usage($1)`, organization).Scan(&reserved); err != nil || reserved != 4 {
		t.Fatalf("settled cleanup should release the slot: reserved=%d err=%v", reserved, err)
	}
	exec(insert, organization, workspace, firstEnvironment, ws3ID("63", 24), "github", "pending")
	if _, err := operator.Exec(ctx, `SELECT zasp_org_plan.require_source($1,$2,$3,$4,true)`, organization, workspace, firstEnvironment, existing); planCapacitySQLState(err) != "ZP002" {
		t.Fatalf("a released source must reserve another free slot: %v", err)
	}

	// Enterprise shares slots across workspaces, including the environment
	// created in the workspace onboarding transaction.
	addWorkspace := `WITH workspace AS (
	 INSERT INTO public.zasp_workspaces(organization_id,id,name) VALUES($1,$2,$2) RETURNING organization_id,id
	) INSERT INTO public.zasp_environments(organization_id,workspace_id,id,name,environment_class)
	 SELECT organization_id,id,$3,'Development','development' FROM workspace`
	secondWorkspace := ws3ID("63", 25)
	exec(addWorkspace, delivery, secondWorkspace, secondEnvironment)
	for n := 30; n < 49; n++ {
		exec(insert, delivery, workspace, firstEnvironment, ws3ID("63", n), "github", "pending")
	}
	assertPlanCapacityRace(t, ctx, operator.Config(), insert,
		[]any{delivery, workspace, firstEnvironment, ws3ID("63", 49), "github", "pending"},
		[]any{delivery, secondWorkspace, secondEnvironment, ws3ID("63", 50), "github", "pending"})
	for n := 51; n < 58; n++ {
		id := ws3ID("63", n)
		exec(`INSERT INTO public.zasp_environments(organization_id,workspace_id,id,name,environment_class) VALUES($1,$2,$3,$3,'test')`, delivery, secondWorkspace, id)
	}
	thirdWorkspace := ws3ID("63", 58)
	if _, err := operator.Exec(ctx, addWorkspace, delivery, thirdWorkspace, ws3ID("63", 59)); planCapacitySQLState(err) != "ZP002" {
		t.Fatalf("workspace with no room for its initial environment: %v", err)
	}
	var workspaceCount int
	if err := operator.QueryRow(ctx, `SELECT count(*) FROM public.zasp_workspaces WHERE organization_id=$1`, delivery).Scan(&workspaceCount); err != nil || workspaceCount != 2 {
		t.Fatalf("workspace and initial environment did not roll back together: count=%d err=%v", workspaceCount, err)
	}
	exec(`DELETE FROM public.zasp_environments WHERE (organization_id,workspace_id,id)=($1,$2,$3)`, delivery, secondWorkspace, ws3ID("63", 57))
	exec(addWorkspace, delivery, thirdWorkspace, ws3ID("63", 59))
}

func assertPlanCapacityRace(t *testing.T, ctx context.Context, config *pgx.ConnConfig, query string, inputs ...[]any) {
	t.Helper()
	connections := make([]*pgx.Conn, len(inputs))
	for index := range connections {
		conn, err := pgx.ConnectConfig(ctx, config.Copy())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		connections[index] = conn
	}
	gate := make(chan struct{})
	ready := make(chan struct{}, len(inputs))
	results := make(chan error, len(inputs))
	for index, conn := range connections {
		go func() {
			ready <- struct{}{}
			<-gate
			_, err := conn.Exec(ctx, query, inputs[index]...)
			results <- err
		}()
	}
	for range inputs {
		<-ready
	}
	close(gate)
	admitted, rejected := 0, 0
	for range inputs {
		err := <-results
		switch {
		case err == nil:
			admitted++
		case planCapacitySQLState(err) == "ZP002":
			rejected++
		default:
			t.Errorf("unexpected slot result: %v", err)
		}
	}
	if admitted != 1 || rejected != 1 {
		t.Fatalf("final slot: admitted=%d rejected=%d", admitted, rejected)
	}
}

func TestPlanCapacityOAuthDenialInstalledPostgres(t *testing.T) {
	var baseline *installedBaseline
	if os.Getenv("ZASP_BASELINE_RELEASE_TEST_DSN") != "" {
		baseline = startInstalledV2Baseline(t)
	} else {
		ctx, admin := startBaselineDatabase(t)
		baseline = newInstalledBaselineFixture(t, ctx, admin, false)
	}
	administrator := baseline.member("security_admin", "manage_workflows", "view")
	if err := baseline.product.RequireCurrentAuthorization(); err != nil {
		t.Fatal(err)
	}
	repository, err := NewPostgresRepository(baseline.product)
	if err != nil {
		t.Fatal(err)
	}
	connectors, err := NewConnectorRepository(baseline.product)
	if err != nil {
		t.Fatal(err)
	}
	provider := &installedManagedOAuthProvider{installedOAuthProvider: installedOAuthProvider{class: "github_installation_reference"}}
	secrets := &installedOAuthSecrets{material: map[string]OAuthSecretMaterial{}}
	providerChecks := 0
	registry, err := NewConnectorProviderRegistry(map[string]ConnectorOAuthProviderDefinition{
		"github": {Provider: provider, RequestedScopes: []string{"contents:read"}, CredentialClass: "github_installation_reference"},
	}, map[string]ConnectorCapabilityCheck{
		"github": func(context.Context) error {
			providerChecks++
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	connector, err := NewConnectorHTTPHandler(ConnectorHTTPConfig{Repository: connectors, Workflows: repository, Secrets: secrets, Clock: time.Now, Registry: registry})
	if err != nil {
		t.Fatal(err)
	}
	workflows, err := newWorkflowHTTPHandler(repository, bytes.Repeat([]byte{0x31}, 32), nil, connector.(*connectorHTTPHandler).registry)
	if err != nil {
		t.Fatal(err)
	}
	const createBody = `{"connector_key":"github","name":"Synthetic GitHub","configuration":{"authorization_mode":"github_app"}}`
	created := baseline.serve(workflows, administrator, "createIntegration", http.MethodPost, "/api/v1/integrations", nil, createBody, map[string]string{"Idempotency-Key": "capacity-oauth-seed-request"})
	var integration struct {
		ID string `json:"id"`
	}
	if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &integration) != nil || !validProductID(integration.ID) {
		t.Fatalf("paid fixture setup status=%d", created.Code)
	}
	operator := baseline.login("zasp_operator")
	if _, err := operator.Exec(baseline.ctx, `SELECT zasp_org_plan.operator_set($1,'free',NULL,NULL,'','Fixture downgrade',1,'{}',true,NULL)`, baseline.o); err != nil {
		t.Fatal(err)
	}
	ctx, err := baseline.checked(administrator, RoutedOperation{OperationID: "authorizeIntegration", PathParameters: map[string]string{"id": integration.ID}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/integrations/"+integration.ID+"/authorize", strings.NewReader("{}")).WithContext(ctx)
	req.Header.Set("Idempotency-Key", "capacity-oauth-denial-request")
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: browserSessionCookie, Value: "session-secret-" + administrator.identity.PrincipalID.String()})
	res := httptest.NewRecorder()
	providerChecksBeforeDenial := providerChecks
	connector.ServeHTTP(res, req)
	var problem struct {
		Code string `json:"code"`
	}
	if res.Code != http.StatusForbidden || json.Unmarshal(res.Body.Bytes(), &problem) != nil || problem.Code != "plan_required" {
		t.Fatalf("Free OAuth authorization status=%d code=%q", res.Code, problem.Code)
	}
	if provider.started.IntegrationID != "" || providerChecks != providerChecksBeforeDenial || len(secrets.material) != 0 {
		t.Fatal("denied OAuth invoked provider or secret store")
	}
	if count := baseline.text(`SELECT count(*)::text FROM public.zasp_connector_effects WHERE organization_id=$1`, baseline.o); count != "0" {
		t.Fatalf("denied OAuth staged %s effects", count)
	}
	denied := baseline.serve(workflows, administrator, "createIntegration", http.MethodPost, "/api/v1/integrations", nil, createBody, map[string]string{"Idempotency-Key": "capacity-oauth-create-rejected"})
	if denied.Code != http.StatusForbidden || json.Unmarshal(denied.Body.Bytes(), &problem) != nil || problem.Code != "plan_required" {
		t.Fatalf("Free integration create status=%d code=%q", denied.Code, problem.Code)
	}
	if providerChecks != providerChecksBeforeDenial {
		t.Fatal("denied integration creation reached the provider check")
	}
}

func planCapacitySQLState(err error) string {
	var native *pgconn.PgError
	if errors.As(err, &native) {
		return native.Code
	}
	return ""
}
