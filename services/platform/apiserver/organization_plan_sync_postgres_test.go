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
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zasp-ai/zasp-sec/services/platform/authorization"
)

func TestPlanSyncRollingWindowAndReplayOnInstalledPostgres(t *testing.T) {
	f, actor, handler, source := planSyncFixture(t)
	path := "/api/v1/integrations/" + source
	call := func(operation, method, suffix, key, version, body string) *httptest.ResponseRecorder {
		t.Helper()
		return f.serve(handler, actor, operation, method, path+suffix, map[string]string{"id": source}, body,
			map[string]string{"Idempotency-Key": key, "If-Match": version})
	}
	schedule := call("putIntegrationSchedule", http.MethodPut, "/schedule", "plan-cooldown-schedule-0001", `"0"`, `{"cadence_seconds":300,"state":"enabled"}`)
	if schedule.Code != http.StatusOK {
		t.Fatalf("schedule creation status=%d body=%s", schedule.Code, schedule.Body)
	}
	var scheduleID string
	var due time.Time
	f.seed(func() {
		f.exec(`UPDATE zasp_temporal72.schedules SET anchor=date_trunc('second',clock_timestamp())-interval '1 hour',next_run_at=date_trunc('second',clock_timestamp())-interval '1 hour' WHERE organization_id=$1 AND integration_id=$2`, f.o, source)
		// The captured schedule grant remains bound to the current native
		// schedule identity when this fixture moves the anchor.
		f.exec(`UPDATE zasp_authorization80_worker.discovery_schedule_grants g
		 SET identity=zasp_authorization80_worker.discovery72_schedule_identity(s)
		 FROM zasp_temporal72.schedules s WHERE (g.organization_id,g.workspace_id,g.environment_id,g.schedule_id,g.version)=(s.organization_id,s.workspace_id,s.environment_id,s.id,s.version) AND s.organization_id=$1`, f.o)
	})
	if err := f.admin.QueryRow(f.ctx, `SELECT id,next_run_at FROM zasp_temporal72.schedules WHERE organization_id=$1 AND integration_id=$2`, f.o, source).Scan(&scheduleID, &due); err != nil {
		t.Fatal(err)
	}

	manual := func(key string) *httptest.ResponseRecorder {
		t.Helper()
		return call("syncIntegration", http.MethodPost, "/sync", key, `"1"`, "{}")
	}
	first := manual("plan-sync-manual-replay-001")
	if first.Code != http.StatusAccepted {
		t.Fatalf("first manual sync status=%d body=%s", first.Code, first.Body)
	}
	if replay := manual("plan-sync-manual-replay-001"); replay.Code != http.StatusAccepted || replay.Body.String() != first.Body.String() {
		t.Fatalf("manual replay status=%d body=%s", replay.Code, replay.Body)
	}
	assertCooldown := func(response *httptest.ResponseRecorder) {
		t.Helper()
		var problem struct {
			Code           string    `json:"code"`
			NextEligibleAt time.Time `json:"next_eligible_at"`
		}
		delay, delayErr := strconv.Atoi(response.Header().Get("Retry-After"))
		if response.Code != http.StatusTooManyRequests || json.Unmarshal(response.Body.Bytes(), &problem) != nil ||
			problem.Code != "plan_sync_cooldown" || problem.NextEligibleAt.IsZero() || delayErr != nil || delay < 1 || delay > 86400 {
			t.Fatalf("cooldown status=%d retry=%q body=%s", response.Code, response.Header().Get("Retry-After"), response.Body)
		}
	}
	assertCooldown(manual("plan-sync-cooldown-new-001"))
	scheduler := f.login("zasp_svc_scheduler")
	scheduled := func() string {
		t.Helper()
		var outcome string
		if err := scheduler.QueryRow(f.ctx,
			`SELECT zasp_temporal72.scheduled_admit($1,$2,$3,$4,$5,1,$6)->>'outcome'`, f.o, f.w, f.e, scheduleID, source, due).Scan(&outcome); err != nil {
			t.Fatal(err)
		}
		return outcome
	}
	for range 2 {
		if outcome := scheduled(); outcome != "not_due" {
			t.Fatalf("same source's scheduled run during manual cooldown=%s", outcome)
		}
	}
	assertPlanSyncCounts(t, f, 1)

	// A database-time fixture controls the same persisted admission record
	// that ordinary manual and scheduled admission use.
	f.exec(`UPDATE zasp_temporal72.source_plan_windows SET admitted_at=clock_timestamp()-interval '86399 seconds' WHERE organization_id=$1`, f.o)
	assertCooldown(manual("plan-sync-window-before-boundary"))
	f.seed(func() {
		f.exec(`UPDATE zasp_temporal72.source_plan_windows SET admitted_at=clock_timestamp()-interval '86400 seconds' WHERE organization_id=$1`, f.o)
		f.exec(`UPDATE zasp_temporal72.schedules SET next_run_at=anchor WHERE organization_id=$1`, f.o)
	})
	transaction, err := scheduler.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var provisional string
	err = transaction.QueryRow(f.ctx, `SELECT zasp_temporal72.scheduled_admit($1,$2,$3,$4,$5,1,$6)->>'outcome'`,
		f.o, f.w, f.e, scheduleID, source, due).Scan(&provisional)
	rollback := transaction.Rollback(f.ctx)
	if err != nil || provisional != "admitted" || rollback != nil {
		t.Fatalf("rolled-back scheduler outcome=%s error=%v rollback=%v", provisional, err, rollback)
	}
	assertPlanSyncCounts(t, f, 1)
	// Release the two service transactions against the same eligible database
	// window. The registered scheduler and checked HTTP route must share it.
	gate := make(chan struct{})
	type scheduledResult struct {
		outcome string
		err     error
	}
	done := make(chan scheduledResult, 1)
	go func() {
		<-gate
		var result scheduledResult
		result.err = scheduler.QueryRow(f.ctx,
			`SELECT zasp_temporal72.scheduled_admit($1,$2,$3,$4,$5,1,$6)->>'outcome'`, f.o, f.w, f.e, scheduleID, source, due).Scan(&result.outcome)
		done <- result
	}()
	const raceKey = "plan-sync-window-at-boundary"
	tryManual := func() (*httptest.ResponseRecorder, error) {
		request := httptest.NewRequest(http.MethodPost, path+"/sync", strings.NewReader("{}"))
		ctx, err := f.checked(actor, RoutedOperation{OperationID: "syncIntegration", PathParameters: map[string]string{"id": source}})
		if err != nil {
			return nil, err
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Idempotency-Key", raceKey)
		request.Header.Set("If-Match", `"1"`)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request.WithContext(ctx))
		return response, nil
	}
	close(gate)
	raced, authErr := tryManual()
	scheduledRace := <-done
	if scheduledRace.outcome == "admitted" && (errors.Is(authErr, authorization.ErrConflict) || errors.Is(authErr, authorization.ErrPending) ||
		(authErr == nil && raced.Code == http.StatusConflict)) {
		// The scheduler's commit may advance the observed authorization revision.
		// Reauthorize through the same request path with the same mutation key.
		raced, authErr = tryManual()
	}
	if authErr != nil {
		t.Fatalf("manual authorization after the scheduled race: %v", authErr)
	}
	if scheduledRace.err != nil || raced.Code != http.StatusAccepted && raced.Code != http.StatusTooManyRequests ||
		(raced.Code == http.StatusAccepted && scheduledRace.outcome != "not_due") ||
		(raced.Code == http.StatusTooManyRequests && scheduledRace.outcome != "admitted") {
		t.Fatalf("boundary race manual=%d body=%s scheduled=%s err=%v", raced.Code, raced.Body, scheduledRace.outcome, scheduledRace.err)
	}
	assertPlanSyncCounts(t, f, 2)
	if scheduledRace.outcome == "admitted" {
		if replay := scheduled(); replay != "admitted" {
			t.Fatalf("scheduled replay outcome=%s", replay)
		}
	}
	if changed := call("syncIntegration", http.MethodPost, "/sync", "plan-sync-manual-replay-001", `"2"`, "{}"); changed.Code != http.StatusConflict {
		t.Fatalf("same-key changed payload status=%d body=%s", changed.Code, changed.Body)
	}
	assertPlanSyncCounts(t, f, 2)
}

func TestPlanHistoryCutoffAndFreshnessOnInstalledPostgres(t *testing.T) {
	f, actor, handler, source := planSyncFixture(t)
	service := f.login("zasp_svc_api")
	ids := []string{f.id(), f.id(), f.id(), f.id()}
	for index, age := range []int{29, 30, 89, 90} {
		// Leave a minute for the fixture to seed and cross the service boundary.
		seconds := age * 86400
		if index%2 == 0 {
			seconds += 86340
		} else {
			seconds += 60
		}
		f.seed(func() {
			f.exec(`INSERT INTO zasp_discovery_syncs(organization_id,workspace_id,environment_id,id,integration_id,idempotency_key,request_digest,trigger_kind,principal_id,parser_version,tool_version,requested_at)
				VALUES($1,$2,$3,$4,$5,$4,digest($4,'sha256'),'manual',$6,'parser_v1','tool_v1',clock_timestamp()-make_interval(secs=>$7))`,
				f.o, f.w, f.e, ids[index], source, actor.identity.PrincipalID.String(), seconds)
		})
	}
	read := func(suffix string, sync string) *httptest.ResponseRecorder {
		t.Helper()
		op := "listIntegrationSyncs"
		parameters := map[string]string{"id": source}
		if sync != "" {
			op = "getIntegrationSync"
			parameters["syncId"] = sync
		}
		return f.serve(handler, actor, op, http.MethodGet, "/api/v1/integrations/"+source+suffix, parameters, "", nil)
	}
	var payload json.RawMessage
	if err := service.QueryRow(f.ctx, `SELECT zasp_temporal72.sync_history($1,$2,$3,$4,NULL,NULL,1)`, f.o, f.w, f.e, source).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var page integrationSyncPageEnvelope
	if err := json.Unmarshal(payload, &page); err != nil || len(page.Items) != 1 || page.Items[0].ID != ids[0] || page.NextRequestedAt != nil {
		t.Fatalf("Startup cutoff page: %s", payload)
	}
	if older := read("/syncs/"+ids[1], ids[1]); older.Code != http.StatusNotFound {
		t.Fatalf("Startup old detail status=%d body=%s", older.Code, older.Body)
	}
	if good := read("/syncs/"+ids[0], ids[0]); good.Code != http.StatusOK {
		t.Fatalf("Startup visible detail status=%d body=%s", good.Code, good.Body)
	}
	planSyncSetPlan(t, f, "enterprise", 1)
	var before time.Time
	if err := f.admin.QueryRow(f.ctx, `SELECT requested_at FROM zasp_discovery_syncs WHERE organization_id=$1 AND id=$2`, f.o, ids[1]).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := service.QueryRow(f.ctx, `SELECT zasp_temporal72.sync_history($1,$2,$3,$4,$5,$6,1)`, f.o, f.w, f.e, source, before, ids[1]).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	page = integrationSyncPageEnvelope{}
	if err := json.Unmarshal(payload, &page); err != nil || len(page.Items) != 1 || page.Items[0].ID != ids[2] || page.NextRequestedAt != nil {
		t.Fatalf("Enterprise next history page: %s", payload)
	}
	if older := read("/syncs/"+ids[3], ids[3]); older.Code != http.StatusNotFound {
		t.Fatalf("Enterprise old detail status=%d body=%s", older.Code, older.Body)
	}
	snapshot := f.id()
	f.seed(func() {
		f.exec(`INSERT INTO zasp_discovery_snapshots(organization_id,workspace_id,environment_id,id,integration_id,sync_id,generation,source,
		 manifest_reference,manifest_checksum,candidate_digest,state,apply_result,complete,is_last_good,collected_at,committed_at)
		 SELECT ds.organization_id,ds.workspace_id,ds.environment_id,$3,ds.integration_id,ds.id,1,'aws','s3://zasp-evidence/fixture/manifest.json',
		 ds.request_digest,ds.request_digest,'complete','{"discovered_count":1,"changed_count":1,"removed_count":0}',true,true,ds.requested_at,ds.requested_at
		 FROM zasp_discovery_syncs ds WHERE (ds.organization_id,ds.id)=($1,$2)`, f.o, ids[3], snapshot)
		f.exec(`UPDATE zasp_discovery_syncs SET state='succeeded',attempt=1,started_at=requested_at,completed_at=requested_at,
		 discovered_count=1,changed_count=1,snapshot_id=$3 WHERE (organization_id,id)=($1,$2)`, f.o, ids[3], snapshot)
	})
	var freshness IntegrationFreshness
	response := f.serve(handler, actor, "getIntegrationFreshness", http.MethodGet, "/api/v1/integrations/"+source+"/freshness", map[string]string{"id": source}, "", nil)
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &freshness) != nil || freshness.LastGood == nil || freshness.LastGood.SnapshotID != snapshot {
		t.Fatalf("freshness lost the last successful snapshot: %d %s", response.Code, response.Body)
	}
}

func TestPlanSyncQueuedDowngradeBlocksProviderOnInstalledPostgres(t *testing.T) {
	if os.Getenv("ZASP_P7_MODEL_TEST") != "1" || os.Getenv("ZASP_P6_NATIVE_OPENFGA_URL") == "" {
		t.Skip("requires owned native OpenFGA and its fixture token file")
	}
	// The child validates the database is loopback-only and opens the exact
	// discovery, compensation, and projector service roles itself.
	t.Setenv("ZASP_BASELINE_RELEASE_TEST_DSN", "")
	f, actor, handler, source := planSyncFixture(t)
	client, pins := newAuthorizationProjectionFGA(t)
	checker, err := authorization.NewOpenFGA(client, pins)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := authorization.NewOpenFGATupleWriter(client, pins)
	if err != nil {
		t.Fatal(err)
	}
	dsn := f.admin.Config().ConnString()
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.User = "zasp_svc_outbox"
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	projection, err := authorization.NewPostgresProjectionRepository(pool)
	if err != nil {
		t.Fatal(err)
	}
	f.exec(`SELECT zasp_authorization79.configure($1,$2,$3)`, f.o, pins.StoreID, pins.ModelID)
	for purpose, seed := range map[authorization.WorkerPurpose]byte{authorization.WorkerForward: 41, authorization.CapturedCompensation: 73} {
		key, err := authorization.NewWorkerKey(purpose, bytes.Repeat([]byte{seed}, 32))
		if err != nil {
			t.Fatal(err)
		}
		f.exec(`SELECT zasp_authorization80_worker.register_verifier($1,$2,$3)`, string(purpose), key.Version(), key.Verifier())
	}
	if result, err := authorization.Reconcile(f.ctx, projection, writer, f.o, pins.StoreID, pins.ModelID); err != nil || !result.Applied {
		t.Fatalf("initial projection applied=%t: %v", result.Applied, err)
	}
	f.authorizer.Reader, f.authorizer.Checker, f.authorizer.StoreID, f.authorizer.ModelID = projection, checker, pins.StoreID, pins.ModelID
	queued := f.serve(handler, actor, "syncIntegration", http.MethodPost, "/api/v1/integrations/"+source+"/sync", map[string]string{"id": source}, "{}",
		map[string]string{"Idempotency-Key": "plan-queued-downgrade-0001", "If-Match": `"1"`})
	if queued.Code != http.StatusAccepted {
		t.Fatalf("paid queue status=%d body=%s", queued.Code, queued.Body)
	}
	assertPlanSyncCounts(t, f, 1)
	var request json.RawMessage
	if err := f.admin.QueryRow(f.ctx, `SELECT jsonb_build_object('organization_id',r.organization_id,'workspace_id',r.workspace_id,
	 'environment_id',r.environment_id,'job_id',r.job_id,'integration_id',r.integration_id,'input_digest',encode(r.request_digest,'hex'),
	 'deadline',r.deadline,'grantor_id',a.grantor_id) FROM zasp_temporal72.runs r
	 JOIN zasp_authorization80_worker.discovery_associations a USING(organization_id,workspace_id,environment_id,job_id)
	 WHERE r.organization_id=$1`, f.o).Scan(&request); err != nil {
		t.Fatal(err)
	}
	planSyncSetPlan(t, f, "free", 1)
	rawPins, _ := json.Marshal(pins)
	// The worker's first build may be cold, so it gets its own test deadline.
	workerContext, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	f.ctx = workerContext
	child := exec.CommandContext(workerContext, "go", "test", "./agentsec-worker", "-run", "^TestPlanSyncNativeWorkerRefusesDowngradedRun$", "-count=1", "-v", "-timeout=3m")
	child.Dir = ".."
	child.Env = append(os.Environ(), "ZASP_P7_DISCOVERY_OWNER_DSN="+dsn, "ZASP_P7_DISCOVERY_FGA_CONFIG="+string(rawPins), "ZASP_P7_DISCOVERY_REQUEST="+string(request))
	output, err := child.CombinedOutput()
	if err != nil || !strings.Contains(string(output), "--- PASS: TestPlanSyncNativeWorkerRefusesDowngradedRun") {
		t.Fatalf("native downgrade consumer: %v\n%s", err, output)
	}
	assertPlanSyncCounts(t, f, 1)
}

func planSyncFixture(t *testing.T) (*installedBaseline, installedPrincipal, http.Handler, string) {
	t.Helper()
	if os.Getenv("ZASP_BASELINE_RELEASE_TEST_DSN") == "" {
		_, operator := startBaselineDatabase(t)
		t.Setenv("ZASP_BASELINE_RELEASE_TEST_DSN", operator.Config().ConnString())
	}
	f := startInstalledV2Baseline(t)
	// The shared fixture emulates pre-V10 organizations for older tests. Here
	// the fixture starts with an explicit paid assignment and no earlier grant.
	f.exec(`DELETE FROM zasp_org_plan.grants WHERE organization_id=$1 AND source='compatibility'`, f.o)
	planSyncSetPlan(t, f, "startup", 0)
	actor := f.member("security_admin", "manage_workflows", "view")
	source, connection := f.id(), f.id()
	f.seed(func() {
		f.exec(`INSERT INTO zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,configuration,credential_reference,state)
			VALUES($1,$2,$3,$4,'aws','connector_v1','Fixture AWS','{"role_arn":"arn:aws:iam::123456789012:role/zasp-discovery","external_id_reference":"ref:aws/external-id/fixture","region":"us-east-1"}','ref:aws/external-id/fixture','active')`, f.o, f.w, f.e, source)
		f.exec(`INSERT INTO zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at)
			VALUES($1,$2,$3,$4,$5,'aws','ref:aws/external-id/fixture','verified',clock_timestamp())`, f.o, f.w, f.e, source, connection)
		f.exec(`INSERT INTO zasp_discovery_connection_subjects(organization_id,workspace_id,environment_id,integration_id,connection_id,provider,subject_kind,subject_id,connection_version,configuration_digest,source)
			SELECT organization_id,workspace_id,environment_id,id,$5,'aws','aws_account','123456789012',1,digest(convert_to(configuration::text,'UTF8'),'sha256'),'reference'
			FROM zasp_integrations WHERE (organization_id,workspace_id,environment_id,id)=($1,$2,$3,$4)`, f.o, f.w, f.e, source, connection)
		f.exec(`INSERT INTO zasp_connector_credentials(organization_id,workspace_id,environment_id,id,integration_id,provider,credential_class,credential_reference,version,expires_at)
			VALUES($1,$2,$3,$4,$5,'aws','aws_external_id','ref:aws/external-id/fixture',1,clock_timestamp()+interval '1 hour')`, f.o, f.w, f.e, f.id(), source)
	})
	repo, err := NewDiscoveryRepositoryForAuthority(f.product, DiscoveryDatabaseAuthorityAPI)
	if err != nil {
		t.Fatalf("installed discovery API authority: %v", err)
	}
	handler, err := NewDiscoveryPublicHTTPHandler(repo, []byte(strings.Repeat("s", 32)))
	if err != nil {
		t.Fatal(err)
	}
	return f, actor, handler, source
}

func planSyncSetPlan(t *testing.T, f *installedBaseline, tier string, previousRevision int64) {
	t.Helper()
	operator := f.login("zasp_operator")
	if _, err := operator.Exec(f.ctx, `SELECT zasp_org_plan.operator_set($1,$2,clock_timestamp()-interval '1 minute',
	 CASE WHEN $2='free' THEN NULL ELSE clock_timestamp()+interval '1 year' END,
	 'invoice-2026-fixture','Discovery sync fixture',$3::bigint,'{}',$3::bigint>0,NULL)`, f.o, tier, previousRevision); err != nil {
		t.Fatalf("set fixture plan: %v", err)
	}
}

func assertPlanSyncCounts(t *testing.T, f *installedBaseline, want int) {
	t.Helper()
	for _, table := range []string{"public.zasp_discovery_syncs", "zasp_temporal72.runs", "public.zasp_discovery_outbox"} {
		var count int
		if err := f.admin.QueryRow(f.ctx, fmt.Sprintf("SELECT count(*) FROM %s WHERE organization_id=$1", table), f.o).Scan(&count); err != nil || count != want {
			t.Fatalf("%s count=%d want=%d err=%v", table, count, want, err)
		}
	}
}
