package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	v10PlanOrg       = "pid_a1000000-0000-4000-8000-000000000001"
	v10MissingOrg    = "pid_a1000000-0000-4000-8000-000000000002"
	v10ExpiredOrg    = "pid_a1000000-0000-4000-8000-000000000003"
	v10TransitionOrg = "pid_a1000000-0000-4000-8000-000000000004"
)

func planFixture(t *testing.T, name string) (context.Context, *pgx.Conn) {
	t.Helper()
	dsn := os.Getenv(name)
	if dsn == "" {
		t.Skip("disposable PostgreSQL fixture is required")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	t.Cleanup(cancel)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("connect to the disposable PostgreSQL fixture")
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return ctx, conn
}

func TestOrganizationPlanUpgrade(t *testing.T) {
	ctx, conn := planFixture(t, "ZASP_V10_PLAN_PREDECESSOR_DSN")
	if _, err := conn.Exec(ctx, `INSERT INTO public.zasp_organizations(id,name,domain) VALUES($1,'Legacy fixture','legacy-fixture.invalid')`, v10PlanOrg); err != nil {
		t.Fatal(err)
	}
	before, err := Verify(ctx, conn)
	if err != nil || !before.Sealed || !before.Intact || before.Current || before.Artifact != precedingV9Artifact {
		t.Fatalf("expected the sealed predecessor, got %+v, %v", before, err)
	}
	failed := Check{Name: "injected v10 readiness failure", SQL: "SELECT false"}
	var stage *StageError
	if err := Ensure(ctx, conn, failed); !errors.As(err, &stage) || stage.Stage != StageVerification || stage.Reason != failed.Name {
		t.Fatalf("expected rollback at final verification, got %v", err)
	}
	if after, err := Verify(ctx, conn); err != nil || before != after {
		t.Fatalf("rollback changed seal: %+v, %v", after, err)
	}
	for range 2 {
		if err := Ensure(ctx, conn); err != nil {
			t.Fatal(err)
		}
		if after, err := Verify(ctx, conn); err != nil || !after.Current || !after.Intact {
			t.Fatalf("upgrade seal is not current and intact: %+v, %v", after, err)
		}
	}
	var status string
	var legacyRevision int
	if err := conn.QueryRow(ctx, `SELECT e.status,g.revision
		FROM zasp_org_plan.effective($1) e JOIN zasp_org_plan.grants g ON g.organization_id=$1`, v10PlanOrg).Scan(&status, &legacyRevision); err != nil || status != "legacy" || legacyRevision != 1 {
		t.Fatalf("expected an explicit legacy grant, got %s rev %d: %v", status, legacyRevision, err)
	}
}

func TestOrganizationPlanInstalledLifecycle(t *testing.T) {
	ctx, conn := planFixture(t, "ZASP_V10_PLAN_FRESH_DSN")
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, `INSERT INTO public.zasp_organizations(id,name,domain) VALUES
		($1,'Plan fixture','plan-fixture.invalid'),($2,'Missing plan fixture','missing-fixture.invalid'),
		($3,'Expired plan fixture','expired-fixture.invalid'),($4,'Transition plan fixture','transition-fixture.invalid')`,
		v10PlanOrg, v10MissingOrg, v10ExpiredOrg, v10TransitionOrg); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT zasp_org_plan.initialize_free($1)", v10PlanOrg); err != nil {
		t.Fatal(err)
	}
	check := func(o, tier, status string, limits []int, hasDiscovery bool) {
		t.Helper()
		var gotTier, gotStatus string
		var gotDiscovery bool
		gotLimits := make([]int, 5)
		err := tx.QueryRow(ctx, `SELECT coalesce(tier,''),status,discovery_enabled,discovery_connections,
				workspaces,environments,sync_interval_seconds,sync_history_days
			FROM zasp_org_plan.effective($1)`, o).Scan(&gotTier, &gotStatus, &gotDiscovery,
			&gotLimits[0], &gotLimits[1], &gotLimits[2], &gotLimits[3], &gotLimits[4])
		if err != nil || gotTier != tier || gotStatus != status || gotDiscovery != hasDiscovery || !reflect.DeepEqual(gotLimits, limits) {
			t.Fatalf("effective plan got %s %s %t %v: %v", gotTier, gotStatus, gotDiscovery, gotLimits, err)
		}
	}
	check(v10PlanOrg, "free", "active", []int{0, 1, 3, 0, 0}, false)
	check(v10MissingOrg, "", "missing", []int{0, 1, 3, 0, 0}, false)
	set := func(o, tier string, starts, ends time.Time, revision int, overrides string, replace bool) []byte {
		t.Helper()
		var result []byte
		if err := tx.QueryRow(ctx, `SELECT zasp_org_plan.operator_set($1,$2,$3,$4,
			'invoice-fixture','test contract',$5,$6::jsonb,$7,NULL)`, o, tier, starts, ends, revision, overrides, replace).Scan(&result); err != nil {
			t.Fatal(err)
		}
		if !json.Valid(result) {
			t.Fatal("operator result must be valid JSON")
		}
		return result
	}
	var now time.Time
	if err := tx.QueryRow(ctx, "SELECT transaction_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	startup := set(v10PlanOrg, "startup", now, now.Add(time.Hour), 1, "{}", false)
	if replay := set(v10PlanOrg, "startup", now, now.Add(time.Hour), 1, "{}", false); string(replay) != string(startup) {
		t.Fatal("exact submission replay changed the result")
	}
	check(v10PlanOrg, "startup", "active", []int{5, 1, 3, 86400, 30}, true)
	set(v10PlanOrg, "enterprise", now.Add(time.Hour), now.Add(24*time.Hour), 2, "{}", false)
	check(v10PlanOrg, "startup", "active", []int{5, 1, 3, 86400, 30}, true)
	set(v10MissingOrg, "enterprise", now.Add(-time.Hour), now.Add(time.Hour), 0, "{}", false)
	check(v10MissingOrg, "enterprise", "active", []int{20, 3, 9, 86400, 90}, true)
	set(v10ExpiredOrg, "startup", now.Add(-2*time.Hour), now.Add(-time.Hour), 0, "{}", false)
	check(v10ExpiredOrg, "free", "expired", []int{0, 1, 3, 0, 0}, false)
	var history bool
	var days int
	if err := tx.QueryRow(ctx, `SELECT historical_discovery_enabled,historical_sync_history_days
		FROM zasp_org_plan.effective($1)`, v10ExpiredOrg).Scan(&history, &days); err != nil || !history || days != 30 {
		t.Fatalf("expired contract lost independent history access: %t, %d, %v", history, days, err)
	}
	if _, err := tx.Exec(ctx, `SELECT zasp_org_plan.operator_set($1,'enterprise',$2,$3,
		'invoice-fixture','test transition',0,'{"discovery_connections":25,"delivery_enabled":1}',false,$4)`,
		v10TransitionOrg, now.Add(-2*time.Hour), now.Add(-time.Hour), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	check(v10TransitionOrg, "enterprise", "expired", []int{25, 3, 9, 86400, 90}, true)

	for _, rejected := range []struct {
		state     string
		tier      string
		revision  int
		overrides string
	}{
		{"ZP003", "startup", 1, "{}"},
		{"ZP003", "startup", 3, "{}"},
		{"22023", "enterprise", 3, `{"arbitrary_override":1}`},
		{"22023", "enterprise", 3, `{"sync_interval_seconds":299}`},
		{"22023", "enterprise", 3, `{"workspaces":3.0}`},
	} {
		savepoint, err := tx.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = savepoint.Exec(ctx, `SELECT zasp_org_plan.operator_set($1,$2,$3,$4,
			'invoice-rejected','fixture grant',$5,$6::jsonb,false,NULL)`, v10PlanOrg, rejected.tier,
			now.Add(30*time.Minute), now.Add(90*time.Minute), rejected.revision, rejected.overrides)
		if pgerr := new(pgconn.PgError); !errors.As(err, &pgerr) || pgerr.Code != rejected.state {
			t.Errorf("operator outcome must be %s: %v", rejected.state, err)
		}
		if err := savepoint.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(ctx, `SELECT zasp_org_plan.operator_set($1,'free',NULL,NULL,
		'invoice-revoked','stop renewing contract',3,'{}'::jsonb,true,NULL)`, v10PlanOrg); err != nil {
		t.Fatal(err)
	}
	check(v10PlanOrg, "free", "active", []int{0, 1, 3, 0, 0}, false)
	if err := tx.QueryRow(ctx, `SELECT historical_discovery_enabled,historical_sync_history_days
		FROM zasp_org_plan.effective($1)`, v10PlanOrg).Scan(&history, &days); err != nil || !history || days != 30 {
		t.Fatalf("downgrade lost the Startup history window: %t, %d, %v", history, days, err)
	}
}

func TestOrganizationPlanAppAuthority(t *testing.T) {
	ctx, conn := planFixture(t, "ZASP_V10_PLAN_APP_DSN")
	for _, query := range []string{
		"SELECT * FROM zasp_org_plan.grants",
		"SELECT * FROM zasp_org_plan.effective('unknown')",
		"SELECT zasp_org_plan.initialize_free('unknown')",
		"SELECT zasp_org_plan.operator_show('unknown')",
		"SELECT zasp_org_plan.operator_set('unknown','free',NULL,NULL,'','fixture',0,'{}',false,NULL)",
		"SELECT zasp_org_plan.read_authorized('unknown','unknown','unknown')",
		"SET ROLE zasp_operator",
	} {
		if _, err := conn.Exec(ctx, query); err == nil {
			t.Errorf("unauthorized query succeeded: %s", query)
		} else if pgerr := new(pgconn.PgError); !errors.As(err, &pgerr) || pgerr.Code != "42501" {
			t.Errorf("expected insufficient privilege for %s: %v", query, err)
		}
	}
}

func TestOrganizationPlanSchedulerAuthority(t *testing.T) {
	ctx, conn := planFixture(t, "ZASP_V10_PLAN_SCHEDULER_DSN")
	for _, query := range []string{
		"SELECT * FROM zasp_org_plan.grants",
		"SELECT * FROM zasp_org_plan.effective('unknown')",
		"SELECT zasp_org_plan.operator_show('unknown')",
		"SET ROLE zasp_operator",
	} {
		if _, err := conn.Exec(ctx, query); err == nil {
			t.Errorf("unauthorized scheduler query succeeded: %s", query)
		} else if pgerr := new(pgconn.PgError); !errors.As(err, &pgerr) || pgerr.Code != "42501" {
			t.Errorf("expected insufficient privilege for %s: %v", query, err)
		}
	}
}

func TestOrganizationPlanConcurrentOperatorRevision(t *testing.T) {
	ctx, first := planFixture(t, "ZASP_V10_PLAN_FRESH_DSN")
	_, second := planFixture(t, "ZASP_V10_PLAN_FRESH_DSN")
	const organization = "pid_a1000000-0000-4000-8000-000000000005"
	if _, err := first.Exec(ctx, `INSERT INTO public.zasp_organizations(id,name,domain)
		VALUES($1,'Grant race fixture','race-fixture.invalid')`, organization); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = first.Exec(context.Background(), "DELETE FROM public.zasp_organizations WHERE id=$1", organization)
	})
	if _, err := first.Exec(ctx, "SELECT zasp_org_plan.initialize_free($1)", organization); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{}, 2)
	start := make(chan struct{})
	result := make(chan error, 2)
	for connection, tier := range map[*pgx.Conn]string{first: "startup", second: "enterprise"} {
		go func() {
			started <- struct{}{}
			<-start
			_, err := connection.Exec(ctx, `SELECT zasp_org_plan.operator_set($1,$2,transaction_timestamp(),
				transaction_timestamp()+interval '1 year','race-invoice','fixture grant',1,'{}'::jsonb,false,NULL)`, organization, tier)
			result <- err
		}()
	}
	<-started
	<-started
	close(start)
	var succeeded, conflicted int
	for range 2 {
		err := <-result
		var pgerr *pgconn.PgError
		switch {
		case err == nil:
			succeeded++
		case errors.As(err, &pgerr) && pgerr.Code == "ZP003":
			conflicted++
		default:
			t.Fatalf("unexpected operator outcome: %v", err)
		}
	}
	var revisions int
	if err := first.QueryRow(ctx, "SELECT count(*) FROM zasp_org_plan.grants WHERE organization_id=$1", organization).Scan(&revisions); err != nil {
		t.Fatal(err)
	}
	if succeeded != 1 || conflicted != 1 || revisions != 2 {
		t.Fatalf("concurrent submissions succeeded=%d conflicted=%d persisted=%d", succeeded, conflicted, revisions)
	}
}

func TestOrganizationPlanWorkloadTermsRequireReleaseQualification(t *testing.T) {
	ctx, database := planFixture(t, "ZASP_V10_PLAN_FRESH_DSN")
	tx, err := database.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	const organization = "pid_a1000000-0000-4000-8000-000000000006"
	if _, err := tx.Exec(ctx, `INSERT INTO public.zasp_organizations(id,name,domain)
		VALUES($1,'Workload terms fixture','workload-terms.invalid')`, organization); err != nil {
		t.Fatal(err)
	}
	set := func(revision int, overrides string, replace bool) []byte {
		t.Helper()
		var grant []byte
		if err := tx.QueryRow(ctx, `SELECT zasp_org_plan.operator_set($1,'enterprise',transaction_timestamp(),
			transaction_timestamp()+interval '1 year','workload-terms-fixture','record contracted allowances',
			$2,$3::jsonb,$4,NULL)`, organization, revision, overrides, replace).Scan(&grant); err != nil {
			t.Fatal(err)
		}
		return grant
	}
	capabilities := []string{"managed_endpoints", "hosted_runtime", "scheduled_testing", "hosted_code_assessment"}
	check := func(reason string) {
		t.Helper()
		for _, capability := range capabilities {
			var enabled bool
			var gotReason *string
			err := tx.QueryRow(ctx, `SELECT (e.capabilities->$2::text->>'enabled')::boolean,
				e.capabilities->$2::text->>'reason' FROM zasp_org_plan.effective($1) e`,
				organization, capability).Scan(&enabled, &gotReason)
			if err != nil || enabled || gotReason == nil || *gotReason != reason {
				t.Errorf("%s must be unavailable with reason %q (enabled=%t, reason=%v, error=%v)",
					capability, reason, enabled, gotReason, err)
			}
			savepoint, err := tx.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			_, err = savepoint.Exec(ctx, "SELECT zasp_org_plan.require_capability($1,$2)", organization, capability)
			var pgerr *pgconn.PgError
			if !errors.As(err, &pgerr) || pgerr.Code != "ZP001" || pgerr.Detail != reason {
				t.Errorf("%s admission must fail with %q, got %v", capability, reason, err)
			}
			if err := savepoint.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	set(0, "{}", false)
	check("scope_not_configured")
	grant := set(1, `{"managed_endpoints_capacity":1,"hosted_runtime_capacity":1,
		"scheduled_testing_capacity":1,"hosted_code_assessment_capacity":1}`, true)
	var recorded struct {
		Overrides map[string]int `json:"overrides"`
	}
	if err := json.Unmarshal(grant, &recorded); err != nil {
		t.Fatal(err)
	}
	for _, capability := range capabilities {
		if recorded.Overrides[capability+"_capacity"] != 1 {
			t.Errorf("%s contract allowance was not recorded", capability)
		}
	}
	check("release_unavailable")
}
