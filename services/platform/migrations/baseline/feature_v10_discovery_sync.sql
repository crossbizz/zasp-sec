-- Manual, periodic, and webhook-driven discovery share each source's durable
-- window. Retention can delete sync history without resetting the allowance.
CREATE TABLE IF NOT EXISTS zasp_temporal72.source_plan_windows (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 integration_id text NOT NULL,
 operation_id text NOT NULL,
 admitted_at timestamptz NOT NULL,
 PRIMARY KEY (organization_id,workspace_id,environment_id,integration_id),
 FOREIGN KEY (organization_id,workspace_id,environment_id,integration_id)
  REFERENCES public.zasp_integrations(organization_id,workspace_id,environment_id,id) ON DELETE CASCADE
);
ALTER TABLE zasp_temporal72.source_plan_windows OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_temporal72.source_plan_windows FROM PUBLIC;
INSERT INTO zasp_temporal72.source_plan_windows
 SELECT DISTINCT ON (organization_id,workspace_id,environment_id,integration_id)
  organization_id,workspace_id,environment_id,integration_id,id,requested_at
 FROM public.zasp_discovery_syncs
 WHERE requested_at>=statement_timestamp()-interval '24 hours'
 ORDER BY organization_id,workspace_id,environment_id,integration_id,requested_at DESC,id DESC
 ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS zasp_temporal72.plan_schedule_wakeups (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 schedule_id text NOT NULL,
 revision bigint NOT NULL,
 nominal timestamptz NOT NULL,
 job_id text NOT NULL,
 PRIMARY KEY (organization_id,workspace_id,environment_id,schedule_id,revision,nominal),
 FOREIGN KEY (organization_id,workspace_id,environment_id,job_id)
  REFERENCES zasp_temporal72.runs(organization_id,workspace_id,environment_id,job_id) ON DELETE CASCADE
);
ALTER TABLE zasp_temporal72.plan_schedule_wakeups OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_temporal72.plan_schedule_wakeups FROM PUBLIC;

DO $plan_sync_boundaries$
DECLARE d text; signature regprocedure;
BEGIN
 d := pg_get_functiondef('zasp_temporal72.admit(text,text,text,text,text,text,text,text,text,bytea,text,text,text,text,timestamptz)'::regprocedure);
 IF position('zasp_temporal72.source_plan_windows' IN d)>0 THEN RETURN; END IF;
 d := zasp_authorization80_worker.discovery72_replace(d,
  'payload jsonb;now_value timestamptz;',
  'payload jsonb;now_value timestamptz; plan_value record; next_eligible timestamptz;');
 d := zasp_authorization80_worker.discovery72_replace(d,
  $old$ PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'discovery72-admit',o,w,e,i,k),0));$old$,
  $new$ PERFORM zasp_org_plan.lock_organization(o);
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'discovery72-admit',o,w,e,i,k),0));$new$);
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' SELECT * INTO integration_row FROM public.zasp_integrations',
  $new$ SELECT * INTO plan_value FROM zasp_org_plan.effective(o);
 IF plan_value.discovery_enabled IS DISTINCT FROM true THEN
  RETURN jsonb_build_object('outcome','plan_required');
 END IF;
 SELECT * INTO integration_row FROM public.zasp_integrations$new$);
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' now_value:=clock_timestamp();',
  $new$ -- A connector row lock may outlive the current contract term.
 SELECT * INTO plan_value FROM zasp_org_plan.effective(o);
 IF plan_value.discovery_enabled IS DISTINCT FROM true THEN
  RETURN jsonb_build_object('outcome','plan_required');
 END IF;
 now_value:=clock_timestamp();
 IF plan_value.sync_interval_seconds > 0 THEN
  SELECT window_row.admitted_at + make_interval(secs=>plan_value.sync_interval_seconds)
   INTO next_eligible
  FROM zasp_temporal72.source_plan_windows window_row
  WHERE (window_row.organization_id,window_row.workspace_id,window_row.environment_id,window_row.integration_id)=(o,w,e,i);
  IF next_eligible > now_value THEN
   RETURN jsonb_build_object('outcome','plan_sync_cooldown',
    'retry_after_seconds',least(86400,ceil(EXTRACT(epoch FROM next_eligible-now_value))::integer),
    'next_eligible_at',to_char(next_eligible AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'));
  END IF;
 END IF;
 INSERT INTO zasp_temporal72.source_plan_windows VALUES(o,w,e,i,j,now_value)
 ON CONFLICT (organization_id,workspace_id,environment_id,integration_id) DO UPDATE
 SET operation_id=excluded.operation_id,admitted_at=excluded.admitted_at;$new$);
 EXECUTE d;

 d := pg_get_functiondef('zasp_temporal72.public_request_sync(text,text,text,text,text,text,bigint,text,text,text,bytea,text,text,text,text,text)'::regprocedure);
 d := zasp_authorization80_worker.discovery72_replace(d,
  'body_value jsonb;version_value bigint;', 'body_value jsonb;version_value bigint;admission jsonb;');
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' PERFORM 1 FROM public.zasp_integrations',
  E' PERFORM zasp_org_plan.lock_organization(o);\n PERFORM 1 FROM public.zasp_integrations');
 d := zasp_authorization80_worker.discovery72_replace(d,
  $old$ PERFORM zasp_temporal72.admit(o,w,e,p,i,s,j,b,k,d,'manual',parser_value,tool_value,NULL,NULL);$old$,
  $new$ admission := zasp_temporal72.admit(o,w,e,p,i,s,j,b,k,d,'manual',parser_value,tool_value,NULL,NULL);
 IF admission->>'outcome' = 'plan_sync_cooldown' THEN
  PERFORM zasp_authorization80_worker.discovery72_human_replay();
  RETURN admission;
 END IF;
 IF admission->>'outcome' = 'plan_required' THEN
  RAISE EXCEPTION USING ERRCODE='ZP001', MESSAGE='organization plan does not grant discovery', DETAIL='plan_required';
 END IF;$new$);
 EXECUTE d;

 d := pg_get_functiondef('zasp_temporal72.scheduled_admit(text,text,text,text,text,bigint,timestamptz)'::regprocedure);
 d := zasp_authorization80_worker.discovery72_replace(d,
  'outbox_value text;', 'outbox_value text; replay_run zasp_temporal72.runs%ROWTYPE;');
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' SELECT * INTO schedule_row FROM zasp_temporal72.schedules',
  E' PERFORM zasp_org_plan.lock_organization(o);\n SELECT * INTO schedule_row FROM zasp_temporal72.schedules');
 d := zasp_authorization80_worker.discovery72_replace(d,
  $old$ IF schedule_row.next_run_at>now_value THEN RETURN jsonb_build_object('outcome','not_due');END IF;$old$,
  $new$ SELECT run.* INTO replay_run FROM zasp_temporal72.plan_schedule_wakeups wakeup
 JOIN zasp_temporal72.runs run USING(organization_id,workspace_id,environment_id,job_id)
 WHERE (wakeup.organization_id,wakeup.workspace_id,wakeup.environment_id,wakeup.schedule_id,wakeup.revision,wakeup.nominal)
  =(o,w,e,s,scheduled_admit.revision,scheduled_admit.nominal);
 IF FOUND THEN RETURN jsonb_build_object('outcome','admitted','start',zasp_temporal72.start_receipt(replay_run)); END IF;
 IF schedule_row.next_run_at>now_value OR schedule_row.next_run_at>nominal THEN RETURN jsonb_build_object('outcome','not_due'); END IF;$new$);
 d := zasp_authorization80_worker.discovery72_replace(d,
  'floor(extract(epoch FROM now_value-schedule_row.next_run_at)/schedule_row.cadence_seconds)',
  $new$floor(extract(epoch FROM greatest(now_value,
   (result->>'next_eligible_at')::timestamptz-interval '1 microsecond')-schedule_row.next_run_at)/schedule_row.cadence_seconds)$new$);
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' PERFORM zasp_authorization80_worker.discovery72_capture_scheduled(o,w,e,job_value);',
  $new$ IF result->>'outcome' <> 'admitted' THEN
  RETURN jsonb_build_object('outcome','not_due');
 END IF;
 INSERT INTO zasp_temporal72.plan_schedule_wakeups VALUES(o,w,e,s,revision,nominal,job_value);
 PERFORM zasp_authorization80_worker.discovery72_capture_scheduled(o,w,e,job_value);$new$);
 EXECUTE d;

 -- Reconciliation must take locks in the same order as a direct schedule tick.
 d := pg_get_functiondef('zasp_temporal72.reconcile_due(text,text,text,text,text)'::regprocedure);
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' SELECT * INTO r FROM zasp_temporal72.schedules',
  $new$ PERFORM 1 FROM zasp_authorization79.organizations WHERE organization_id=o FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='discovery scheduled organization missing'; END IF;
 PERFORM zasp_org_plan.lock_organization(o);
 SELECT * INTO r FROM zasp_temporal72.schedules$new$);
 EXECUTE d;

 d := pg_get_functiondef('zasp_temporal72.public_put_schedule(text,text,text,text,text,text,bigint,integer,text,text,text,text)'::regprocedure);
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' PERFORM 1 FROM public.zasp_integrations',
  $new$ IF state_value='enabled' THEN PERFORM zasp_org_plan.require_capability(o,'discovery'); END IF;
 PERFORM 1 FROM public.zasp_integrations$new$);
 EXECUTE d;

 -- Fresh page effects, and their per-send guard, recheck the active grant
 -- after the existing worker proof. Receipt replay and settlement stay intact.
 d := pg_get_functiondef('zasp_authorization80_worker.discovery72_source(text,jsonb)'::regprocedure);
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' SELECT * INTO r FROM zasp_temporal72.runs',
  $new$ IF NOT compensation AND a.job_id IS NOT NULL THEN
  PERFORM zasp_org_plan.lock_organization(a.organization_id);
 END IF;
 SELECT * INTO r FROM zasp_temporal72.runs$new$);
 EXECUTE d;
 FOREACH signature IN ARRAY ARRAY[
  'zasp_temporal72.prepare_page(text,text,text,text,text,text,timestamptz,bigint,text)'::regprocedure,
  'zasp_temporal72.guard_page_effect(text,text,text,text,text,timestamptz)'::regprocedure,
  'zasp_temporal72.prepare_apply(text,text,text,text,text,text,timestamptz,text)'::regprocedure,
  'zasp_temporal72.commit_apply(text,text,text,text,text,timestamptz)'::regprocedure
 ] LOOP
  d := pg_get_functiondef(signature);
  d := zasp_authorization80_worker.discovery72_replace(d,
   $old$ PERFORM zasp_temporal72.require_current_run(r,budget);$old$,
   $new$ PERFORM zasp_org_plan.require_capability(o,'discovery');
 PERFORM zasp_temporal72.require_current_run(r,budget);$new$,
   CASE WHEN signature='zasp_temporal72.commit_apply(text,text,text,text,text,timestamptz)'::regprocedure THEN 2 ELSE 1 END);
  EXECUTE d;
 END LOOP;

 d := pg_get_functiondef('zasp_temporal72.capacity_available(text,text,text,text,text,text)'::regprocedure);
 d := zasp_authorization80_worker.discovery72_replace(d,
  'already_owned boolean;resource_busy boolean;BEGIN',
  $new$already_owned boolean;resource_busy boolean;plan_value record;BEGIN
 SELECT * INTO plan_value FROM zasp_org_plan.effective(o);
 IF plan_value.discovery_enabled IS DISTINCT FROM true THEN RETURN false; END IF;$new$);
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' RETURN NOT resource_busy AND',
  $new$ IF plan_value.tier='startup' THEN maximum_active := least(maximum_active,1); END IF;
 RETURN NOT resource_busy AND$new$);
 EXECUTE d;

 -- This is the input authority for queued work retained from a predecessor.
 d := pg_get_functiondef('public.zasp_execution_job_input(text,text,text,text,text,text)'::regprocedure);
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' result_value:=zasp_typed_inventory_job_input_v13(',
  E' PERFORM zasp_org_plan.require_capability(organization_value,\'discovery\');\n result_value:=zasp_typed_inventory_job_input_v13(');
 EXECUTE d;
END
$plan_sync_boundaries$;

-- The V8 source can recreate this function during baseline generation.
-- Reapply this patch independently of the Temporal function changes.
DO $plan_github_admission$
DECLARE d text;
BEGIN
 -- Resolve provider events before taking the plan lock. Recheck the exact
 -- credential after the lock so webhook-driven admissions share the ordering.
 d := pg_get_functiondef('zasp_code_cloud.record_github_installation_event(bigint,bigint,bigint,uuid,text,text,timestamptz,bigint[])'::regprocedure);
 IF position('zasp_org_plan.lock_organization(scope_row.organization_id)' IN d)>0 THEN RETURN; END IF;
 d := zasp_authorization80_worker.discovery72_replace(d,
  'inserted integer; seed text;', 'inserted integer; seed text; admission jsonb;');
 d := zasp_authorization80_worker.discovery72_replace(d, 'c.credential_reference)) FOR SHARE)', 'c.credential_reference)))');
 d := zasp_authorization80_worker.discovery72_replace(d,
  ' PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(',
  $new$ PERFORM 1 FROM zasp_authorization79.organizations WHERE organization_id=scope_row.organization_id FOR UPDATE;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM zasp_org_plan.lock_organization(scope_row.organization_id);
 IF NOT EXISTS (SELECT 1 FROM zasp_org_plan.effective(scope_row.organization_id) WHERE discovery_enabled) THEN
  RETURN false;
 END IF;
 PERFORM 1 FROM public.zasp_connector_credentials c
 JOIN public.zasp_integration_connections x ON (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.provider,x.state,x.connection_reference)
 = (c.organization_id,c.workspace_id,c.environment_id,c.integration_id,'github','verified',c.credential_reference)
 WHERE (c.organization_id,c.workspace_id,c.environment_id,c.integration_id,c.id,c.provider,c.status)=
  (scope_row.organization_id,scope_row.workspace_id,scope_row.environment_id,scope_row.integration_id,scope_row.credential_id,'github','active')
  AND c.credential_class='github_installation_reference' AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
  AND c.metadata->>'source'='nango' AND c.metadata->>'app_id'=app::text AND c.metadata->>'installation_id'=installation::text AND c.metadata->>'account_id'=account::text
 FOR SHARE OF c,x;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws($new$);
 d := zasp_authorization80_worker.discovery72_replace(d,
  '   PERFORM zasp_temporal72.admit(', '   admission := zasp_temporal72.admit(');
 d := zasp_authorization80_worker.discovery72_replace(d,
  '  EXCEPTION WHEN insufficient_privilege THEN',
  $new$   IF admission->>'outcome'='admitted' THEN
    PERFORM zasp_authorization80_worker.discovery72_capture_scheduled(scope_row.organization_id,scope_row.workspace_id,
     scope_row.environment_id,admission#>>'{start,ref,run_id}');
   END IF;
  EXCEPTION WHEN insufficient_privilege OR no_data_found THEN$new$);
 EXECUTE d;
END
$plan_github_admission$;

CREATE OR REPLACE FUNCTION zasp_temporal72.sync_detail(o text,w text,e text,i text,s text)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path TO pg_catalog,public AS $detail$
DECLARE plan_value record; v bigint; cutoff timestamptz;
BEGIN
 PERFORM zasp_temporal72.require_principal('zasp_discovery_api');
 SELECT * INTO plan_value FROM zasp_org_plan.effective(o);
 IF plan_value.historical_discovery_enabled IS DISTINCT FROM true THEN
  RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='discovery sync missing';
 END IF;
 IF plan_value.historical_sync_history_days > 0 THEN
  cutoff := statement_timestamp()-make_interval(secs=>86400.0*plan_value.historical_sync_history_days);
 END IF;
 SELECT version INTO STRICT v FROM public.zasp_discovery_syncs
 WHERE (organization_id,workspace_id,environment_id,integration_id,id)=(o,w,e,i,s)
  AND (cutoff IS NULL OR requested_at>=cutoff);
 RETURN jsonb_build_object('body',zasp_temporal72.sync_body(o,w,e,i,s),'version',v);
END
$detail$;

CREATE OR REPLACE FUNCTION zasp_temporal72.sync_history(o text,w text,e text,i text,before_time timestamptz,before_id text,lim integer)
RETURNS jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path TO pg_catalog,public AS $history$
DECLARE plan_value record; cutoff timestamptz; result jsonb;
BEGIN
 PERFORM zasp_temporal72.require_principal('zasp_discovery_api');
 IF lim IS NULL OR lim NOT BETWEEN 1 AND 100 OR (before_time IS NULL)<>(before_id IS NULL)
    OR (before_id IS NOT NULL AND NOT public.zasp_valid_product_id(before_id)) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid sync history cursor';
 END IF;
 IF NOT EXISTS(SELECT FROM public.zasp_integrations WHERE (organization_id,workspace_id,environment_id,id)=(o,w,e,i)) THEN
  RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='integration missing';
 END IF;
 SELECT * INTO plan_value FROM zasp_org_plan.effective(o);
 IF plan_value.historical_sync_history_days > 0 THEN
  cutoff := statement_timestamp()-make_interval(secs=>86400.0*plan_value.historical_sync_history_days);
 END IF;
 WITH candidates AS (
  SELECT sync.requested_at,sync.id FROM public.zasp_discovery_syncs sync
  WHERE (sync.organization_id,sync.workspace_id,sync.environment_id,sync.integration_id)=(o,w,e,i)
   AND plan_value.historical_discovery_enabled AND (cutoff IS NULL OR sync.requested_at>=cutoff)
   AND (before_time IS NULL OR (sync.requested_at,sync.id)<(before_time,before_id))
  ORDER BY sync.requested_at DESC,sync.id DESC LIMIT lim+1
 ), visible AS (
  SELECT * FROM candidates ORDER BY requested_at DESC,id DESC LIMIT lim
 ), cursor_row AS (
  SELECT * FROM visible WHERE (SELECT count(*) FROM candidates)>lim ORDER BY requested_at,id LIMIT 1
 )
 SELECT jsonb_build_object(
  'items',COALESCE(jsonb_agg(zasp_temporal72.sync_body(o,w,e,i,id) ORDER BY requested_at DESC,id DESC),'[]'::jsonb),
  'next_requested_at',to_char((SELECT requested_at FROM cursor_row) AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
  'next_id',(SELECT id FROM cursor_row))
 INTO result FROM visible;
 RETURN result;
END
$history$;
