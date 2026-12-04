package baseline

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/zasp-ai/zasp-sec/services/platform/domain"
)

// T-P02. This fixture uses a disposable installed database and rolls back its
// rows. The webhook destination is inert and the fixture sends no delivery.
func TestV8TP02GitHubSourceRetentionOnInstalledBaseline(t *testing.T) {
	dsn := os.Getenv("ZASP_BASELINE_RELEASE_TEST_DSN")
	if dsn == "" {
		t.Skip("ZASP_BASELINE_RELEASE_TEST_DSN is not set")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(context.Background())
	tx, err := c.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	id := func() string {
		t.Helper()
		value, err := domain.NewProductID()
		if err != nil {
			t.Fatal(err)
		}
		return value.String()
	}
	exec := func(statement string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	assert := func(statement string, args ...any) {
		t.Helper()
		var passed bool
		if err := tx.QueryRow(ctx, statement, args...).Scan(&passed); err != nil || !passed {
			t.Fatalf("retention assertion = %v, %v\n%s", passed, err, statement)
		}
	}
	denies := func(statement string, args ...any) {
		t.Helper()
		exec(`SAVEPOINT source_authority`)
		_, err := tx.Exec(ctx, statement, args...)
		var rejection *pgconn.PgError
		if !errors.As(err, &rejection) || rejection.Code != "42501" {
			t.Fatalf("retired source did not fence the request: %v", err)
		}
		exec(`ROLLBACK TO SAVEPOINT source_authority`)
		exec(`RELEASE SAVEPOINT source_authority`)
	}
	type source struct {
		scope                                              []any
		integration, repo, actor, completed, running       string
		queued, lease, finding, occurrence, retainedDigest string
		proposal, fixAttempt                               string
		checkLease                                         string
	}
	const location = "fixture-service/package-lock.json"
	checkHead := strings.Repeat("d", 40)
	create := func(nativeRepository int64) source {
		t.Helper()
		o, w, e := id(), id(), id()
		s := source{scope: []any{o, w, e}, integration: id(), repo: id(), actor: id(), completed: id(), running: id(), queued: id(), lease: strings.TrimPrefix(id(), "pid_"), checkLease: strings.TrimPrefix(id(), "pid_")}
		credential, installation := id(), nativeRepository+1000
		exec(`SET LOCAL session_replication_role=replica`)
		exec(`INSERT INTO public.zasp_organizations(id,name,domain) VALUES($1,'Retention fixture',$2)`, o, o[4:12]+".invalid")
		exec(`INSERT INTO public.zasp_workspaces(id,organization_id,name) VALUES($1,$2,'Fixture workspace')`, w, o)
		exec(`INSERT INTO public.zasp_environments(id,organization_id,workspace_id,name,environment_class) VALUES($1,$2,$3,'Fixture environment','test')`, e, o, w)
		exec(`INSERT INTO public.zasp_data_controls(organization_id,workspace_id,environment_id,environment_class,collection_mode,retention_days,deletion_enabled)
 VALUES($1,$2,$3,'test','metadata_only',1,true) ON CONFLICT (organization_id,workspace_id,environment_id) DO UPDATE SET retention_days=1,deletion_enabled=true`, s.scope...)
		exec(`INSERT INTO public.zasp_integrations(organization_id,workspace_id,environment_id,id,kind,connector_version,display_name,state)
 VALUES($1,$2,$3,$4,'github','collector-v1','Fixture GitHub','active')`, append(s.scope, s.integration)...)
		exec(`INSERT INTO public.zasp_workflow_records(organization_id,workspace_id,environment_id,kind,id,body)
 VALUES($1,$2,$3,'integration',$4,'{"status":"active"}')`, append(s.scope, s.integration)...)
		exec(`INSERT INTO public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,state,first_seen_at,last_seen_at,product_kind)
 VALUES($1,$2,$3,$4,'github_repository','fixture/service','active',now(),now(),'tool')`, append(s.scope, s.repo)...)
		exec(`INSERT INTO public.zasp_integration_connections(organization_id,workspace_id,environment_id,integration_id,id,provider,connection_reference,state,verified_at)
 VALUES($1,$2,$3,$4,$5,'github','ref:github/installation/'||$6::bigint,'verified',now())`, append(s.scope, s.integration, id(), installation)...)
		exec(`INSERT INTO public.zasp_connector_credentials(organization_id,workspace_id,environment_id,integration_id,id,provider,credential_class,credential_reference,version,metadata)
 VALUES($1,$2,$3,$4,$5,'github','github_installation_reference','ref:github/installation/'||$6::bigint,1,
 jsonb_build_object('source','nango','installation_id',$6::bigint::text,'account_id','1','app_id','10'))`, append(s.scope, s.integration, credential, installation)...)
		exec(`INSERT INTO public.zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,entity_id,source,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,stable_fields)
 VALUES($1,$2,$3,$4,$5,'github','github:repository:'||$6::bigint,$7,'present','{"default_branch":"main"}',now(),now(),'github','github_repository',
 jsonb_build_object('installation_id',$8::bigint::text,'owner','fixture','repository','service'))`, append(s.scope, s.integration, s.repo, nativeRepository, id(), installation)...)
		exec(`SET LOCAL session_replication_role=origin`)
		exec(`INSERT INTO zasp_code_cloud.github_selections(organization_id,workspace_id,environment_id,integration_id,repository_id,selected_by,enabled)
 VALUES($1,$2,$3,$4,$5,$6,true)`, append(s.scope, s.integration, s.repo, s.actor)...)
		exec(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,
  installation_id,owner_id,provider_repository_id,status,requested_at,finished_at,receipt,lease,lease_expires_at)
 SELECT $1,$2,$3,$4,$5,x.id,$6,repeat('a',40),$7,$8,$13,1,$14,x.state,now()-interval '2 hours',x.finished,x.receipt,x.lease,x.expiry
 FROM (VALUES ($9::text,'complete',now()-interval '1 hour','{"scanner_version":"fixture"}'::jsonb,NULL::uuid,NULL::timestamptz),
  ($10::text,'running',NULL,NULL,$12::uuid,clock_timestamp()+interval '10 minutes'),($11::text,'queued',NULL,NULL,NULL,NULL)) x(id,state,finished,receipt,lease,expiry)`,
			append(s.scope, s.integration, s.repo, s.actor, location, credential, s.completed, s.running, s.queued, s.lease, installation, nativeRepository)...)
		exec(`INSERT INTO zasp_code_cloud.github_check_bindings(organization_id,workspace_id,environment_id,integration_id,repository_id,provider_repository_id,
 owner_id,discovery_app_id,read_app_id,read_installation_id,checks_app_id,checks_installation_id,enabled,required_branches,lockfile_path)
 VALUES($1,$2,$3,$4,$5,$6,1,10,20,21,30,31,true,ARRAY[]::text[],$7)`, append(s.scope, s.integration, s.repo, nativeRepository, location)...)
		exec(`INSERT INTO zasp_code_cloud.github_check_jobs(organization_id,workspace_id,environment_id,integration_id,repository_id,head_sha,pull_number,
 base_branch,generation,state,observed_at,lease,lease_expires_at)
 VALUES($1,$2,$3,$4,$5,$6,1,'main',1,'running',now(),$7::uuid,clock_timestamp()+interval '10 minutes')`, append(s.scope, s.integration, s.repo, checkHead, s.checkLease)...)
		exec(`INSERT INTO zasp_code_cloud.github_check_journal(organization_id,workspace_id,environment_id,integration_id,repository_id,head_sha,check_name,external_id,pull_number,base_branch)
 VALUES($1,$2,$3,$4,$5,$6,'Zasp advisory','zasp-pr-advisory-v1:'||encode(sha256(convert_to($1::text,'UTF8')),'hex'),1,'main')`, append(s.scope, s.integration, s.repo, checkHead)...)
		return s
	}
	observe := func(s source, group, key, surface, evidence string) (string, string) {
		t.Helper()
		var finding, occurrence string
		err := tx.QueryRow(ctx, `SELECT observed->>'finding_id',observed->>'occurrence_id' FROM jsonb_array_elements(zasp_code_cloud.apply_observations($1,$2,$3,
 jsonb_build_array(jsonb_build_object('group_key',$5::text,'observation_key',$6::text,'finding_type','dependencies','title','Update package',
 'severity','high','surface',$7::text,'location',$8::text,'observed_at',now()-interval '2 hours','evidence_id',$9::text,'subject_kind','tool','subject_id',$4::text)))) observed`,
			append(s.scope, s.repo, group, key, surface, location, evidence)...).Scan(&finding, &occurrence)
		if err != nil {
			t.Fatal(err)
		}
		return finding, occurrence
	}
	primary, sibling := create(71), create(72)
	assertCheck := func(s source, current bool) {
		t.Helper()
		assert(`SELECT zasp_code_cloud.github_current_check($1,$2,$3,$4,$5,$6,$7::uuid,'checks_write')::text::boolean=$8`,
			append(s.scope, s.integration, s.repo, checkHead, s.checkLease, current)...)
	}
	assertCheck(primary, true)
	assertCheck(sibling, true)
	for _, s := range []*source{&primary, &sibling} {
		s.finding, s.occurrence = observe(*s, "service-dependency", "service-lock", "repository", s.completed)
		s.proposal, s.fixAttempt = id(), id()
		exec(`INSERT INTO zasp_code_cloud.fix_proposals(organization_id,workspace_id,environment_id,finding_id,proposal_id,version,category,body,producer_assessment_id)
 VALUES($1,$2,$3,$4,$5,1,'dependencies',jsonb_build_object('finding_id',$4::text,'id',$5::text,'version',1,'category','dependencies'),$6)`, append(s.scope, s.finding, s.proposal, s.completed)...)
		exec(`INSERT INTO zasp_code_cloud.fix_attempts(organization_id,workspace_id,environment_id,finding_id,proposal_id,attempt_id,actor_id,proposal_version,revision,selection,preview,state)
 VALUES($1,$2,$3,$4,$5,$6,$7,1,repeat('a',40),'{}','{}','queued')`, append(s.scope, s.finding, s.proposal, s.fixAttempt, s.actor)...)
		exec(`INSERT INTO zasp_code_cloud.period_exports(organization_id,workspace_id,environment_id,id,actor,request_key,start_at,end_at,captured_at,expires_at,payload)
 VALUES($1,$2,$3,$4,$5,'retention-fixture-key',now()-interval '1 day',now(),now(),now()+interval '1 day',
 jsonb_build_object('assets',jsonb_build_array(jsonb_build_object('assessment_id',$6::text)),'occurrences','[]'::jsonb))`, append(s.scope, id(), s.actor, s.completed)...)
		exec(`INSERT INTO public.zasp_finding_ticket_deliveries(organization_id,workspace_id,environment_id,delivery_id,principal_id,finding_id,expected_version,idempotency_key,correlation_id,
  payload,payload_digest,destination_url,secret_reference,state)
 VALUES($1,$2,$3,$4,$5,$6,1,'retention-fixture-key',$7,'{}',decode(repeat('0',64),'hex'),'https://invalid.example/tickets','secret_ref_fixture','retryable')`, append(s.scope, id(), s.actor, s.finding, id())...)
	}
	mixedGroup, _ := observe(primary, "shared-evidence", "mixed-lock", "repository", primary.completed)
	primary.retainedDigest = id()
	_, keptOccurrence := observe(primary, "shared-evidence", "independent-image", "image", primary.retainedDigest)
	assert(`SELECT count(*)=2 FROM zasp_code_cloud.finding_projection_deliveries WHERE occurrence_id=$1`, primary.occurrence)
	exec(`UPDATE public.zasp_workflow_records SET body='{"status":"revoking"}' WHERE (organization_id,workspace_id,environment_id,kind,id)=($1,$2,$3,'integration',$4)`, append(primary.scope, primary.integration)...)
	exec(`UPDATE public.zasp_integrations SET state='degraded' WHERE (organization_id,workspace_id,environment_id,id)=($1,$2,$3,$4)`, append(primary.scope, primary.integration)...)
	assert(`SELECT count(*)=2 FROM zasp_code_cloud.github_assessments WHERE (organization_id,workspace_id,environment_id,integration_id)=($1,$2,$3,$4)
 AND status='unknown' AND lease IS NULL AND receipt='{"reason":"source_disconnected"}'`, append(primary.scope, primary.integration)...)
	assert(`SELECT NOT zasp_code_cloud.github_current($1,$2,$3,$4,$5::uuid)::text::boolean`, append(primary.scope, primary.running, primary.lease)...)
	assert(`SELECT count(*)=0 FROM zasp_code_cloud.github_source_retirements WHERE organization_id=$1`, sibling.scope[0])
	assertCheck(primary, false)
	assertCheck(sibling, true)
	denies(`UPDATE public.zasp_finding_ticket_deliveries SET state='reserved',lease_token=repeat('f',64),lease_expires_at=clock_timestamp()+interval '30 seconds' WHERE finding_id=$1`, primary.finding)
	denies(`UPDATE zasp_code_cloud.fix_attempts SET delivery_lease=$1,delivery_deadline=clock_timestamp()+interval '30 seconds',writer_generation=1 WHERE attempt_id=$2`, id(), primary.fixAttempt)

	purge := func(s source) json.RawMessage {
		t.Helper()
		exec(`SET LOCAL SESSION AUTHORIZATION zasp_operator`)
		var receipt json.RawMessage
		if err := tx.QueryRow(ctx, `SELECT zasp_code_cloud.purge_retired_github_source($1,$2,$3,$4)`, append(s.scope, s.integration)...).Scan(&receipt); err != nil {
			t.Fatal(err)
		}
		exec(`RESET SESSION AUTHORIZATION`)
		return receipt
	}
	if string(purge(primary)) != `{"state": "retained"}` {
		t.Fatal("purged a retained source")
	}
	exec(`UPDATE zasp_code_cloud.github_source_retirements SET disconnected_at=clock_timestamp()-interval '2 days'
 WHERE (organization_id,workspace_id,environment_id,integration_id)=($1,$2,$3,$4)`, append(primary.scope, primary.integration)...)
	if string(purge(primary)) != `{"state": "provider_revocation_pending"}` {
		t.Fatal("purge accepted pending provider revocation")
	}
	exec(`UPDATE public.zasp_integrations SET state='deleted',deleted_at=clock_timestamp() WHERE (organization_id,workspace_id,environment_id,id)=($1,$2,$3,$4)`, append(primary.scope, primary.integration)...)
	exec(`UPDATE public.zasp_data_controls SET deletion_enabled=false WHERE (organization_id,workspace_id,environment_id)=($1,$2,$3)`, primary.scope...)
	if string(purge(primary)) != `{"state": "retained"}` {
		t.Fatal("purge ignored the environment's disabled deletion setting")
	}
	exec(`UPDATE public.zasp_data_controls SET deletion_enabled=true WHERE (organization_id,workspace_id,environment_id)=($1,$2,$3)`, primary.scope...)
	first, replay := purge(primary), purge(primary)
	var audit map[string]any
	if string(first) != string(replay) || json.Unmarshal(first, &audit) != nil || len(audit) != 9 || audit["assessments_removed"] != float64(3) ||
		audit["occurrences_removed"] != float64(2) || audit["integration_id"] != primary.integration || strings.Contains(string(first), location) {
		t.Fatalf("retirement audit = %s, replay = %s", first, replay)
	}
	assert(`SELECT NOT EXISTS(SELECT FROM public.zasp_risk_findings WHERE id=$1)
 AND NOT EXISTS(SELECT FROM zasp_code_cloud.finding_occurrences WHERE occurrence_id=$2)
 AND NOT EXISTS(SELECT FROM zasp_code_cloud.finding_projection_deliveries WHERE occurrence_id=$2)
 AND NOT EXISTS(SELECT FROM public.zasp_finding_ticket_deliveries WHERE finding_id=$1)
 AND NOT EXISTS(SELECT FROM zasp_code_cloud.period_exports WHERE organization_id=$3)`, primary.finding, primary.occurrence, primary.scope[0])
	assert(`SELECT count(*)=1 FROM public.zasp_risk_finding_evidence WHERE finding_id=$1 AND evidence_id=$2`, mixedGroup, primary.retainedDigest)
	assert(`SELECT count(*)=2 FROM zasp_code_cloud.finding_projection_deliveries WHERE occurrence_id=$1`, keptOccurrence)
	assert(`SELECT count(*)=1 FROM zasp_code_cloud.finding_occurrences WHERE occurrence_id=$1 AND location=$2`, sibling.occurrence, location)
	assert(`SELECT count(*)=2 FROM zasp_code_cloud.finding_projection_deliveries WHERE occurrence_id=$1`, sibling.occurrence)
	assert(`SELECT count(*)=1 FROM public.zasp_finding_ticket_deliveries WHERE finding_id=$1 AND state='retryable'`, sibling.finding)
	assert(`SELECT count(*)=1 FROM zasp_code_cloud.period_exports WHERE organization_id=$1`, sibling.scope[0])
	assert(`SELECT NOT EXISTS(SELECT FROM zasp_code_cloud.fix_attempts WHERE attempt_id=$1)
 AND EXISTS(SELECT FROM zasp_code_cloud.fix_attempts WHERE attempt_id=$2 AND state='queued')`, primary.fixAttempt, sibling.fixAttempt)
	assert(`SELECT NOT EXISTS(SELECT FROM zasp_code_cloud.github_check_bindings WHERE integration_id=$1)
 AND NOT EXISTS(SELECT FROM zasp_code_cloud.github_check_jobs WHERE integration_id=$1)
 AND NOT EXISTS(SELECT FROM zasp_code_cloud.github_check_journal WHERE integration_id=$1)
 AND EXISTS(SELECT FROM zasp_code_cloud.github_check_bindings WHERE integration_id=$2)
 AND EXISTS(SELECT FROM zasp_code_cloud.github_check_jobs WHERE integration_id=$2 AND state='running')
 AND EXISTS(SELECT FROM zasp_code_cloud.github_check_journal WHERE integration_id=$2)`, primary.integration, sibling.integration)
	assert(`SELECT NOT zasp_code_cloud.github_finish($1,$2,$3,$4,$5::uuid,'complete','{}','[]')::text::boolean`, append(primary.scope, primary.running, primary.lease)...)
	denies(`INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,repeat('a',40),$8,$9,1,1,1)`, append(primary.scope, primary.integration, primary.repo, id(), primary.actor, location, id())...)
	if string(purge(sibling)) != `null` {
		t.Fatal("an active source acquired a retirement receipt")
	}
	assert(`SELECT NOT has_table_privilege('zasp_discovery_api','zasp_code_cloud.github_source_retirements','SELECT')
 AND NOT has_function_privilege('zasp_discovery_api','zasp_code_cloud.purge_retired_github_source(text,text,text,text)','EXECUTE')`)
}
