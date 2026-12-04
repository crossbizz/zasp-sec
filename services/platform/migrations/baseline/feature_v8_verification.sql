-- A registered target belongs to one finding occurrence and its existing
-- scoped workload. The evaluator commits a checkpoint and append-only
-- transition receipt atomically. Product roles can only read derived state.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.rollout_targets (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 finding_id text NOT NULL, occurrence_id text NOT NULL, workload_id text NOT NULL,
 target jsonb NOT NULL CHECK(jsonb_typeof(target)='object' AND octet_length(target::text)<=8192),
 version bigint NOT NULL DEFAULT 0 CHECK(version>=0),
 checkpoint jsonb CHECK(jsonb_typeof(checkpoint)='object' AND octet_length(checkpoint::text)<=4194304),
 status jsonb NOT NULL DEFAULT '{"change_progress":"open","disposition":"open","coverage":"unknown","coverage_reason":"deployment_evidence_missing","currently_verified":false,"eligible":0,"on_replacement":0,"advisory_impact":"unknown"}',
 deployment_fresh_until timestamptz, assessment_fresh_until timestamptz,
 PRIMARY KEY(organization_id,workspace_id,environment_id,finding_id,occurrence_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,occurrence_id) REFERENCES zasp_code_cloud.finding_occurrences,
 CHECK((version=0)=(checkpoint IS NULL)),
 CHECK(jsonb_typeof(status)='object' AND octet_length(status::text)<=8192)
);
CREATE TABLE IF NOT EXISTS zasp_code_cloud.rollout_receipts (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 finding_id text NOT NULL, occurrence_id text NOT NULL, version bigint NOT NULL CHECK(version>0),
 id text NOT NULL CHECK(id ~ '^sha256:[0-9a-f]{64}$'),
 receipt jsonb NOT NULL CHECK(jsonb_typeof(receipt)='object' AND octet_length(receipt::text)<=4096),
 PRIMARY KEY(organization_id,workspace_id,environment_id,finding_id,occurrence_id,version),
 UNIQUE(organization_id,workspace_id,environment_id,finding_id,occurrence_id,id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,finding_id,occurrence_id) REFERENCES zasp_code_cloud.rollout_targets
);
CREATE TABLE IF NOT EXISTS zasp_code_cloud.rollout_observations (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 finding_id text NOT NULL, occurrence_id text NOT NULL,
 kind text NOT NULL CHECK(kind IN('deployment','assessment')),
 reader_id text NOT NULL CHECK(public.zasp_valid_product_id(reader_id)),
 evidence_id text NOT NULL CHECK(public.zasp_valid_product_id(evidence_id)),
 cursor_value numeric(20,0) NOT NULL CHECK(cursor_value>0),
 observed_at timestamptz NOT NULL, ingested_at timestamptz NOT NULL CHECK(ingested_at>=observed_at),
 payload jsonb NOT NULL CHECK(jsonb_typeof(payload)='object' AND octet_length(payload::text)<=4194304),
 PRIMARY KEY(organization_id,workspace_id,environment_id,finding_id,occurrence_id,kind,cursor_value),
 UNIQUE(organization_id,workspace_id,environment_id,finding_id,occurrence_id,kind,evidence_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,finding_id,occurrence_id) REFERENCES zasp_code_cloud.rollout_targets
);

ALTER TABLE zasp_code_cloud.rollout_targets OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.rollout_receipts OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.rollout_observations OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.rollout_targets ENABLE ROW LEVEL SECURITY;
ALTER TABLE zasp_code_cloud.rollout_targets FORCE ROW LEVEL SECURITY;
ALTER TABLE zasp_code_cloud.rollout_receipts ENABLE ROW LEVEL SECURITY;
ALTER TABLE zasp_code_cloud.rollout_receipts FORCE ROW LEVEL SECURITY;
ALTER TABLE zasp_code_cloud.rollout_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE zasp_code_cloud.rollout_observations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS authority ON zasp_code_cloud.rollout_targets;
DROP POLICY IF EXISTS authority ON zasp_code_cloud.rollout_receipts;
DROP POLICY IF EXISTS authority ON zasp_code_cloud.rollout_observations;
CREATE POLICY authority ON zasp_code_cloud.rollout_targets TO zasp_discovery_authority USING(true) WITH CHECK(true);
CREATE POLICY authority ON zasp_code_cloud.rollout_receipts TO zasp_discovery_authority USING(true) WITH CHECK(true);
CREATE POLICY authority ON zasp_code_cloud.rollout_observations TO zasp_discovery_authority USING(true) WITH CHECK(true);
REVOKE ALL ON zasp_code_cloud.rollout_targets,zasp_code_cloud.rollout_receipts,zasp_code_cloud.rollout_observations FROM PUBLIC;
CREATE OR REPLACE TRIGGER immutable_rollout_receipts BEFORE UPDATE OR DELETE OR TRUNCATE ON zasp_code_cloud.rollout_receipts
 FOR EACH STATEMENT EXECUTE FUNCTION zasp_temporal67.immutable();
CREATE OR REPLACE TRIGGER immutable_rollout_observations BEFORE UPDATE OR DELETE OR TRUNCATE ON zasp_code_cloud.rollout_observations
 FOR EACH STATEMENT EXECUTE FUNCTION zasp_temporal67.immutable();

-- The operator controls initial provider binding. Browser sessions, product
-- API tokens and retained worker roles cannot submit verification verdicts.
CREATE OR REPLACE FUNCTION zasp_code_cloud.require_rollout_writer() RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $writer$
BEGIN
 IF session_user<>'zasp_operator' OR NOT EXISTS(
   SELECT FROM pg_catalog.pg_database WHERE datname=current_database() AND datdba=session_user::regrole
 ) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='verification writer scope rejected'; END IF;
END $writer$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.register_rollout(o text,w text,e text,f text,i text,binding jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $register$
DECLARE work text:=binding->>'workload_id'; existing jsonb;
BEGIN
 PERFORM zasp_code_cloud.require_rollout_writer();
 IF NOT coalesce(jsonb_typeof(binding)='object' AND octet_length(binding::text)<=8192 AND
    binding ?& ARRAY['finding_id','occurrence_id','workload_id','deployment_reader_id','assessment_reader_id','deployment_uid','service_uid','container_name','affected_digest','replacement_digest','ecosystem','package','advisory','affected_version','replacement_version','freshness_ns'] AND
    binding-ARRAY['finding_id','occurrence_id','workload_id','deployment_reader_id','assessment_reader_id','deployment_uid','service_uid','container_name','affected_digest','replacement_digest','ecosystem','package','advisory','affected_version','replacement_version','freshness_ns']='{}'::jsonb AND
    (binding->>'finding_id',binding->>'occurrence_id')=(f,i) AND public.zasp_valid_product_id(work) AND
    public.zasp_valid_product_id(binding->>'deployment_reader_id') AND public.zasp_valid_product_id(binding->>'assessment_reader_id') AND
    binding->>'deployment_uid' ~ '^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$' AND binding->>'service_uid' ~ '^[A-Za-z0-9][A-Za-z0-9._+:-]{0,127}$' AND binding->>'container_name' ~ '^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$' AND
    binding->>'affected_digest' ~ '^sha256:[0-9a-f]{64}$' AND binding->>'replacement_digest' ~ '^sha256:[0-9a-f]{64}$' AND
    binding->>'affected_digest'<>binding->>'replacement_digest' AND (binding->>'freshness_ns')::bigint>0,false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='verification target rejected'; END IF;
 IF NOT EXISTS(SELECT FROM zasp_code_cloud.finding_occurrences v
  WHERE (v.organization_id,v.workspace_id,v.environment_id,v.finding_id,v.occurrence_id,v.subject_id)=(o,w,e,f,i,work)
    AND v.subject_kind IN('asset','runtime') AND v.surface='runtime') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='verification occurrence unavailable';
 END IF;
 INSERT INTO zasp_code_cloud.rollout_targets(organization_id,workspace_id,environment_id,finding_id,occurrence_id,workload_id,target)
 VALUES(o,w,e,f,i,work,binding) ON CONFLICT DO NOTHING;
 SELECT x.target INTO existing FROM zasp_code_cloud.rollout_targets x
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.finding_id,x.occurrence_id)=(o,w,e,f,i);
 IF existing IS DISTINCT FROM binding THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='verification target already registered'; END IF;
 RETURN true;
END $register$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.load_rollout(o text,w text,e text,f text,i text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $load$
BEGIN
 PERFORM zasp_code_cloud.require_rollout_writer();
 RETURN(SELECT jsonb_build_object('target',x.target,'checkpoint',x.checkpoint,'version',x.version)
 FROM zasp_code_cloud.rollout_targets x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.finding_id,x.occurrence_id)=(o,w,e,f,i)
   AND EXISTS(SELECT FROM zasp_code_cloud.finding_occurrences v
       WHERE (v.organization_id,v.workspace_id,v.environment_id,v.finding_id,v.occurrence_id,v.subject_id)=(o,w,e,f,i,x.workload_id)
         AND v.subject_kind IN('asset','runtime') AND v.surface='runtime'));
END $load$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.commit_rollout(o text,w text,e text,f text,i text,expected bigint,next_checkpoint jsonb,next_status jsonb,deployment_expiry timestamptz,assessment_expiry timestamptz,new_receipt jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $commit$
DECLARE previous zasp_code_cloud.rollout_targets%ROWTYPE; source_kind text; next_observation jsonb; prior_observation jsonb; changed boolean:=false;
BEGIN
 PERFORM zasp_code_cloud.require_rollout_writer();
 IF NOT coalesce(expected>=0 AND jsonb_typeof(next_checkpoint)='object' AND jsonb_typeof(next_status)='object' AND
    next_checkpoint->>'disposition'=next_status->>'disposition' AND next_checkpoint->>'change'=next_status->>'change_progress' AND
    next_checkpoint->>'disposition' IN('open','verified','reopened') AND
    (new_receipt='null'::jsonb OR (jsonb_typeof(new_receipt)='object' AND new_receipt->>'disposition'=next_status->>'disposition' AND new_receipt->>'disposition' IN('verified','reopened'))),false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='verification checkpoint rejected'; END IF;
 SELECT x.* INTO previous FROM zasp_code_cloud.rollout_targets x
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.finding_id,x.occurrence_id,x.version)=(o,w,e,f,i,expected)
   AND EXISTS(SELECT FROM zasp_code_cloud.finding_occurrences v
       WHERE (v.organization_id,v.workspace_id,v.environment_id,v.finding_id,v.occurrence_id,v.subject_id)=(o,w,e,f,i,x.workload_id)
         AND v.subject_kind IN('asset','runtime') AND v.surface='runtime')
 FOR UPDATE OF x;
 IF NOT FOUND THEN RETURN false; END IF;
 FOREACH source_kind IN ARRAY ARRAY['deployment','assessment'] LOOP
  prior_observation:=previous.checkpoint->source_kind;
  next_observation:=next_checkpoint->source_kind;
  IF next_observation IS NOT DISTINCT FROM prior_observation THEN CONTINUE; END IF;
  IF NOT coalesce(jsonb_typeof(next_observation)='object' AND
    next_observation->>'reader_id'=previous.target->>(source_kind||'_reader_id') AND
    (next_observation->>'cursor')::numeric>coalesce((prior_observation->>'cursor')::numeric,0) AND
    (prior_observation IS NULL OR (next_observation->>'observed_at')::timestamptz>=(prior_observation->>'observed_at')::timestamptz) AND
    (next_observation->>'ingested_at')::timestamptz<=clock_timestamp()+interval '1 second' AND
    CASE source_kind WHEN 'deployment' THEN
      (next_observation->>'workload_id',next_observation->>'deployment_uid',next_observation->>'service_uid',next_observation->>'container_name')=
      (previous.workload_id,previous.target->>'deployment_uid',previous.target->>'service_uid',previous.target->>'container_name')
    ELSE (next_observation->>'digest',next_observation->>'ecosystem',next_observation->>'package',next_observation->>'advisory')=
      (previous.target->>'replacement_digest',previous.target->>'ecosystem',previous.target->>'package',previous.target->>'advisory') END,false)
  THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='verification observation rejected'; END IF;
  INSERT INTO zasp_code_cloud.rollout_observations VALUES(o,w,e,f,i,source_kind,next_observation->>'reader_id',next_observation->>'evidence_id',
    (next_observation->>'cursor')::numeric,(next_observation->>'observed_at')::timestamptz,(next_observation->>'ingested_at')::timestamptz,next_observation);
  changed:=true;
 END LOOP;
 IF NOT changed THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='verification observation required'; END IF;
 UPDATE zasp_code_cloud.rollout_targets x SET checkpoint=next_checkpoint,status=next_status,version=x.version+1,
    deployment_fresh_until=deployment_expiry,assessment_fresh_until=assessment_expiry
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.finding_id,x.occurrence_id,x.version)=(o,w,e,f,i,expected);
 IF new_receipt<>'null'::jsonb THEN
  INSERT INTO zasp_code_cloud.rollout_receipts VALUES(o,w,e,f,i,expected+1,new_receipt->>'id',new_receipt);
 END IF;
 RETURN true;
END $commit$;

-- Every returned row also requires visibility of the exact workload
-- occurrence, including the current OpenFGA grant for its subject.
CREATE OR REPLACE FUNCTION zasp_code_cloud.finding_verification(o text,w text,e text,f text,include_history boolean DEFAULT true) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $read$
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['getFinding','listFindings'],'view');
 IF NOT zasp_authorization80.allowed(o,w,e,'finding',f) THEN RETURN '[]'::jsonb; END IF;
 RETURN coalesce((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
   'occurrence_id',t.occurrence_id,
   'repository_association',source_link.value,
   'status',CASE
    WHEN t.deployment_fresh_until<=transaction_timestamp() THEN
     t.status-'observed_at'-'on_affected'||'{"currently_verified":false,"coverage":"unknown","coverage_reason":"deployment_evidence_stale","eligible":0,"on_replacement":0,"advisory_impact":"unknown"}'::jsonb
    WHEN t.status->>'coverage'='current' AND (t.assessment_fresh_until IS NULL OR t.assessment_fresh_until<=transaction_timestamp()) THEN
     t.status||'{"currently_verified":false,"coverage":"unknown","coverage_reason":"assessment_evidence_stale","advisory_impact":"unknown"}'::jsonb
    WHEN t.assessment_fresh_until<=transaction_timestamp() AND coalesce((t.status->>'on_affected')::integer,0)=0 THEN
     t.status||'{"advisory_impact":"unknown"}'::jsonb
    ELSE t.status END||jsonb_build_object('change_progress',coalesce(change_state.progress,t.status->>'change_progress')),
   'history',CASE WHEN include_history THEN coalesce((SELECT jsonb_agg(h.receipt ORDER BY h.version DESC) FROM (
     SELECT r.receipt,r.version FROM zasp_code_cloud.rollout_receipts r
     WHERE (r.organization_id,r.workspace_id,r.environment_id,r.finding_id,r.occurrence_id)=(o,w,e,f,t.occurrence_id)
     ORDER BY r.version DESC LIMIT 50) h),'[]'::jsonb) ELSE '[]'::jsonb END
  )) ORDER BY t.occurrence_id)
  FROM zasp_code_cloud.rollout_targets t JOIN zasp_code_cloud.finding_occurrences v
   ON (v.organization_id,v.workspace_id,v.environment_id,v.finding_id,v.occurrence_id,v.subject_id)=(o,w,e,f,t.occurrence_id,t.workload_id)
  LEFT JOIN LATERAL (
   SELECT CASE a.state WHEN 'approved' THEN 'plan_approved' WHEN 'draft_opened' THEN 'pr_linked' END AS progress
   FROM zasp_code_cloud.fix_attempts a
   WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id)=(o,w,e,f)
    AND a.selection->'occurrence_ids' ? t.occurrence_id AND a.state IN('approved','draft_opened')
    AND zasp_code_cloud.fix_occurrences_visible(o,w,e,f,a.selection->'occurrence_ids')
   ORDER BY a.updated_at DESC,a.attempt_id LIMIT 1
  ) change_state ON true
  LEFT JOIN LATERAL (
   SELECT jsonb_build_object('repository_id',a.id,'kind','finding_group_anchor') AS value
   FROM zasp_code_cloud.finding_groups g JOIN public.zasp_inventory_entities a
    ON (a.organization_id,a.workspace_id,a.environment_id,a.product_kind,a.id)=(o,w,e,g.anchor_kind,g.anchor_id)
   WHERE (g.organization_id,g.workspace_id,g.environment_id,g.finding_id)=(o,w,e,f)
    AND g.anchor_kind IN('tool','asset') AND a.state='active' AND a.winning_provider='github'
    AND a.winning_source_native_id~'^github:repository:[1-9][0-9]*$'
    AND zasp_authorization80.allowed(o,w,e,g.anchor_kind,a.id)
  ) source_link ON true
  WHERE (t.organization_id,t.workspace_id,t.environment_id,t.finding_id)=(o,w,e,f)
   AND v.surface='runtime' AND zasp_code_cloud.occurrence_visible(o,w,e,t.occurrence_id)),'[]'::jsonb);
END $read$;

ALTER FUNCTION zasp_code_cloud.require_rollout_writer() OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.register_rollout(text,text,text,text,text,jsonb) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.load_rollout(text,text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.commit_rollout(text,text,text,text,text,bigint,jsonb,jsonb,timestamptz,timestamptz,jsonb) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.finding_verification(text,text,text,text,boolean) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.require_rollout_writer(),zasp_code_cloud.register_rollout(text,text,text,text,text,jsonb),
 zasp_code_cloud.load_rollout(text,text,text,text,text),zasp_code_cloud.commit_rollout(text,text,text,text,text,bigint,jsonb,jsonb,timestamptz,timestamptz,jsonb),
 zasp_code_cloud.finding_verification(text,text,text,text,boolean) FROM PUBLIC;
REVOKE USAGE ON SCHEMA zasp_code_cloud FROM zasp_operator;
REVOKE EXECUTE ON FUNCTION zasp_code_cloud.register_rollout(text,text,text,text,text,jsonb),zasp_code_cloud.load_rollout(text,text,text,text,text),
 zasp_code_cloud.commit_rollout(text,text,text,text,text,bigint,jsonb,jsonb,timestamptz,timestamptz,jsonb) FROM zasp_operator;
