package baseline

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestOrganizationPlanScheduledAdmissionInstalled(t *testing.T) {
	ctx, owner := planFixture(t, "ZASP_V10_PLAN_FRESH_DSN")
	_, scheduler := planFixture(t, "ZASP_V10_PLAN_SCHEDULER_DSN")
	const (
		organization = "pid_a1000000-0000-4000-8000-000000000031"
		workspace    = "pid_a1000000-0000-4000-8000-000000000032"
		environment  = "pid_a1000000-0000-4000-8000-000000000033"
		definition   = "pid_a1000000-0000-4000-8000-000000000034"
	)
	for _, row := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO public.zasp_organizations(id,name,domain) VALUES($1,'Schedule plan fixture','schedule-plan.invalid')`, []any{organization}},
		{`INSERT INTO zasp_org_plan.grants(organization_id,revision,source,effective_at,contract_reference,actor,reason)
			VALUES($1,1,'compatibility','-infinity','','zasp_operator','Predecessor schedule fixture')`, []any{organization}},
		{`INSERT INTO public.zasp_workspaces(id,organization_id,name) VALUES($1,$2,'Schedule fixture')`, []any{workspace, organization}},
		{`INSERT INTO public.zasp_environments(id,organization_id,workspace_id,name,environment_class) VALUES($1,$2,$3,'Schedule fixture','production')`, []any{environment, organization, workspace}},
		{`INSERT INTO public.zasp_red_team_definitions(organization_id,workspace_id,environment_id,definition_id,name,target_id,target_kind,categories,safety,enabled,created_by)
			VALUES($1,$2,$3,$4,'Disabled fixture',$4,'agent_endpoint','["fixture"]','{"environment":"production","credential_class":"fixture","expected_side_effects":false}',false,$4)`, []any{organization, workspace, environment, definition}},
		{`INSERT INTO public.zasp_red_team_schedules(organization_id,workspace_id,environment_id,definition_id,enabled,cadence_seconds,on_target_change,next_run_at,updated_by)
			VALUES($1,$2,$3,$4,true,3600,false,clock_timestamp()-interval '1 minute',$4)`, []any{organization, workspace, environment, definition}},
	} {
		if _, err := owner.Exec(ctx, row.sql, row.args...); err != nil {
			t.Fatal("seed scheduled admission fixture", err)
		}
	}
	fire := func(wantExamined int) {
		t.Helper()
		var body []byte
		if err := scheduler.QueryRow(ctx, "SELECT public.zasp_red_team_fire_due_schedules('plan-fixture',1)").Scan(&body); err != nil {
			t.Fatal("call installed scheduler", err)
		}
		var result struct {
			Examined int `json:"examined"`
			Queued   int `json:"queued"`
		}
		if err := json.Unmarshal(body, &result); err != nil || result.Examined != wantExamined || result.Queued != 0 {
			t.Fatalf("scheduler examined=%d queued=%d; want examined=%d queued=0; decode=%v", result.Examined, result.Queued, wantExamined, err)
		}
	}
	// On the compatibility grant the existing safety check examines and rejects the
	// disabled fixture. It never has an executable target.
	fire(1)
	if _, err := owner.Exec(ctx, `UPDATE public.zasp_red_team_schedules SET next_run_at=clock_timestamp()-interval '1 minute' WHERE organization_id=$1`, organization); err != nil {
		t.Fatal("set fixture due", err)
	}
	if _, err := owner.Exec(ctx, `SELECT zasp_org_plan.operator_set($1,'enterprise',clock_timestamp()-interval '1 hour',
		clock_timestamp()-interval '1 minute','expired-fixture-invoice','expired fixture',1,'{"scheduled_testing_capacity":1}',true,NULL)`, organization); err != nil {
		t.Fatal("expire fixture", err)
	}
	fire(0)
	if _, err := owner.Exec(ctx, `SELECT zasp_org_plan.operator_set($1,'free',NULL,NULL,'','fixture downgrade',2,'{}',true,NULL)`, organization); err != nil {
		t.Fatal("downgrade fixture", err)
	}
	fire(0)
	var retained bool
	if err := owner.QueryRow(ctx, `SELECT enabled AND next_run_at<clock_timestamp() FROM public.zasp_red_team_schedules WHERE organization_id=$1`, organization).Scan(&retained); err != nil || !retained {
		t.Fatalf("downgrade changed the existing schedule: retained=%t error=%v", retained, err)
	}

	t.Run("standalone worker", func(t *testing.T) {
		workerCtx, worker := planFixture(t, "ZASP_V10_PLAN_RED_TEAM_WORKER_DSN")
		const (
			queued    = "pid_a1000000-0000-4000-8000-000000000035"
			leased    = "pid_a1000000-0000-4000-8000-000000000036"
			cancelled = "pid_a1000000-0000-4000-8000-000000000037"
			workerID  = "plan-fixture-worker"
		)
		token := bytes.Repeat([]byte{'x'}, 32)
		if _, err := owner.Exec(ctx, `
			INSERT INTO public.zasp_red_team_runs(organization_id,workspace_id,environment_id,definition_id,definition_version,requested_by,
				run_id,input_digest,state,worker_id,lease_token,lease_expires_at,cancel_requested) VALUES
				($1,$2,$3,$4,1,$4,$5,decode(repeat('00',32),'hex'),'queued',NULL,NULL,NULL,false),
				($1,$2,$3,$4,1,$4,$6,decode(repeat('00',32),'hex'),'leased',$8,$9,clock_timestamp()+interval '1 minute',false),
				($1,$2,$3,$4,1,$4,$7,decode(repeat('00',32),'hex'),'queued',NULL,NULL,NULL,true)`,
			organization, workspace, environment, definition, queued, leased, cancelled, workerID, token); err != nil {
			t.Fatal("seed standalone claim fixture", err)
		}
		claim := func(id, want string) {
			t.Helper()
			var disposition string
			err := worker.QueryRow(workerCtx, `
				SELECT public.zasp_red_team_claim_run($1,$2,$3,$4,$5,$6,30)->>'disposition'`,
				organization, workspace, environment, id, workerID, token).Scan(&disposition)
			if err != nil || disposition != want {
				t.Fatalf("standalone disposition=%q want %q: %v", disposition, want, err)
			}
		}
		claim(queued, "retry_later")
		claim(leased, "retry_later")
		claim(cancelled, "ack_terminal")
		claim(cancelled, "ack_terminal")
		var unchanged bool
		if err := owner.QueryRow(ctx, `
			SELECT state='queued' AND version=1 AND attempt=0 AND lease_token IS NULL FROM public.zasp_red_team_runs WHERE run_id=$1`,
			queued).Scan(&unchanged); err != nil || !unchanged {
			t.Fatalf("denied claim changed queued work: unchanged=%t error=%v", unchanged, err)
		}
		var renewed bool
		if err := worker.QueryRow(workerCtx, `
			SELECT (public.zasp_red_team_heartbeat_run($1,$2,$3,$4,$5,$6,30)->>'renewed')::boolean`,
			organization, workspace, environment, leased, workerID, token).Scan(&renewed); err != nil || !renewed {
			t.Fatalf("existing lease heartbeat refused: renewed=%t error=%v", renewed, err)
		}
	})
}
