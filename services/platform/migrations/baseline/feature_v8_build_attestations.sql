-- An explicitly enrolled other-CI builder can attest the origin of one
-- independently observed artifact. Keep that receipt distinct from SBOM
-- coverage, production verification and application membership.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.build_attestation_trust (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 producer_id text NOT NULL, version bigint NOT NULL CHECK(version>0), producer_version bigint NOT NULL CHECK(producer_version>0),
 assessment_id text NOT NULL, finding_id text NOT NULL, occurrence_id text NOT NULL,
 issuer text NOT NULL, builder text NOT NULL, workflow text NOT NULL, public_key text NOT NULL CHECK(public_key~'^[0-9a-f]{64}$'),
 expires_at timestamptz NOT NULL, revoked_at timestamptz,
 PRIMARY KEY(organization_id,workspace_id,environment_id,producer_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,producer_id) REFERENCES zasp_code_cloud.assessment_producers ON DELETE CASCADE,
 FOREIGN KEY(organization_id,workspace_id,environment_id,assessment_id) REFERENCES zasp_code_cloud.github_assessments ON DELETE CASCADE,
 FOREIGN KEY(organization_id,workspace_id,environment_id,finding_id,occurrence_id) REFERENCES zasp_code_cloud.rollout_targets ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.build_attestation_receipts (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 producer_id text NOT NULL, repository_id text NOT NULL, image_digest text NOT NULL CHECK(image_digest~'^sha256:[0-9a-f]{64}$'),
 run_id text NOT NULL, receipt text NOT NULL CHECK(receipt~'^sha256:[0-9a-f]{64}$'),
 signing_message text NOT NULL CHECK(octet_length(signing_message)<=4096), signature bytea NOT NULL CHECK(octet_length(signature)=64),
 public_key text NOT NULL CHECK(public_key~'^[0-9a-f]{64}$'),
 assessment_id text NOT NULL, deployment_evidence_id text NOT NULL, recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY(organization_id,workspace_id,environment_id,producer_id,repository_id,image_digest,run_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,producer_id) REFERENCES zasp_code_cloud.assessment_producers ON DELETE CASCADE,
 FOREIGN KEY(organization_id,workspace_id,environment_id,assessment_id) REFERENCES zasp_code_cloud.github_assessments ON DELETE CASCADE
);

DO $attestation_tables$
DECLARE name text;
BEGIN
 FOREACH name IN ARRAY ARRAY['build_attestation_trust','build_attestation_receipts'] LOOP
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I OWNER TO zasp_discovery_authority',name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('REVOKE ALL ON zasp_code_cloud.%I FROM PUBLIC',name);
  IF NOT EXISTS(SELECT FROM pg_policies WHERE schemaname='zasp_code_cloud' AND tablename=name AND policyname='authority') THEN
   EXECUTE format('CREATE POLICY authority ON zasp_code_cloud.%I TO zasp_discovery_authority USING(true) WITH CHECK(true)',name);
  END IF;
 END LOOP;
END $attestation_tables$;

-- Uses the same owned-database operator boundary as deployment read-back.
-- A producer can never enable its own signing authority.
CREATE OR REPLACE FUNCTION zasp_code_cloud.configure_build_attestation(o text,w text,e text,pid text,expected bigint,settings jsonb) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $configure$
DECLARE producer zasp_code_cloud.assessment_producers%ROWTYPE; current_version bigint; expiry timestamptz;
BEGIN
 PERFORM zasp_code_cloud.require_rollout_writer();
 IF NOT coalesce(public.zasp_valid_product_id(pid) AND expected BETWEEN 0 AND 2147483646
   AND jsonb_typeof(settings)='object' AND octet_length(settings::text)<=4096,false) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='build attestation enrollment rejected';
 END IF;
 SELECT p.* INTO producer FROM zasp_code_cloud.assessment_producers p
 WHERE (p.organization_id,p.workspace_id,p.environment_id,p.producer_id)=(o,w,e,pid) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='build attestation producer unavailable'; END IF;
 SELECT t.version INTO current_version FROM zasp_code_cloud.build_attestation_trust t
 WHERE (t.organization_id,t.workspace_id,t.environment_id,t.producer_id)=(o,w,e,pid) FOR UPDATE;
 IF coalesce(current_version,0)<>expected THEN RETURN NULL; END IF;
 IF settings='{"revoke":true}'::jsonb THEN
  UPDATE zasp_code_cloud.build_attestation_trust t SET revoked_at=clock_timestamp(),version=expected+1
  WHERE (t.organization_id,t.workspace_id,t.environment_id,t.producer_id)=(o,w,e,pid) AND t.revoked_at IS NULL;
  IF NOT FOUND THEN RETURN NULL; END IF;
  RETURN expected+1;
 END IF;
 expiry:=(settings->>'expires_at')::timestamptz;
 IF NOT coalesce(settings ?& ARRAY['assessment_id','finding_id','occurrence_id','issuer','builder','workflow','public_key','expires_at']
   AND settings-ARRAY['assessment_id','finding_id','occurrence_id','issuer','builder','workflow','public_key','expires_at']='{}'::jsonb
   AND public.zasp_valid_product_id(settings->>'assessment_id') AND public.zasp_valid_product_id(settings->>'finding_id')
   AND public.zasp_valid_product_id(settings->>'occurrence_id')
   AND length(settings->>'issuer') BETWEEN 1 AND 512 AND settings->>'issuer'~'^[A-Za-z0-9][A-Za-z0-9_.:/@+-]*$'
   AND length(settings->>'builder') BETWEEN 1 AND 512 AND settings->>'builder'~'^[A-Za-z0-9][A-Za-z0-9_.:/@+-]*$'
   AND length(settings->>'workflow') BETWEEN 1 AND 512 AND settings->>'workflow'~'^[A-Za-z0-9][A-Za-z0-9_.:/@+-]*$'
   AND settings->>'public_key'~'^[0-9a-f]{64}$' AND settings->>'public_key' NOT IN(producer.public_key,repeat('0',64))
   AND isfinite(expiry) AND expiry>clock_timestamp() AND expiry<=producer.expires_at
   AND producer.revoked_at IS NULL AND producer.subject ? 'image_digest',false) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='build attestation enrollment rejected';
 END IF;
 IF NOT EXISTS(SELECT FROM zasp_code_cloud.github_assessments a
   WHERE (a.organization_id,a.workspace_id,a.environment_id,a.id,a.status)=(o,w,e,settings->>'assessment_id','complete'))
 OR NOT EXISTS(SELECT FROM zasp_code_cloud.rollout_targets t
   WHERE (t.organization_id,t.workspace_id,t.environment_id,t.finding_id,t.occurrence_id)=
    (o,w,e,settings->>'finding_id',settings->>'occurrence_id')
    AND (producer.subject->>'image_digest') IN(t.target->>'affected_digest',t.target->>'replacement_digest')) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='build attestation evidence unavailable';
 END IF;
 INSERT INTO zasp_code_cloud.build_attestation_trust VALUES(o,w,e,pid,expected+1,producer.version,
  settings->>'assessment_id',settings->>'finding_id',settings->>'occurrence_id',
  settings->>'issuer',settings->>'builder',settings->>'workflow',settings->>'public_key',expiry,NULL)
 ON CONFLICT ON CONSTRAINT build_attestation_trust_pkey DO UPDATE SET
  version=excluded.version,producer_version=excluded.producer_version,assessment_id=excluded.assessment_id,
  finding_id=excluded.finding_id,occurrence_id=excluded.occurrence_id,issuer=excluded.issuer,builder=excluded.builder,
  workflow=excluded.workflow,public_key=excluded.public_key,expires_at=excluded.expires_at,revoked_at=NULL;
 RETURN expected+1;
END $configure$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.build_attestation_context(o text,w text,e text,actor text,pid text,app text,expected bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $binding$
DECLARE proof jsonb:=zasp_authorization80.context(); binding jsonb;
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['submitBuildAttestation'],'submit_assessment_reports',false,actor);
 IF NOT coalesce(proof->>'credential_kind'='2' AND proof->'pat_ceiling'='["submit_assessment_reports"]'::jsonb
  AND public.zasp_valid_product_id(proof->>'credential_id') AND zasp_authorization80.allowed(o,w,e,'environment',e),false) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='build attestation authority rejected';
 END IF;
 SELECT jsonb_build_object('repository_id',a.repository_id,'commit',a.revision,'image_digest',p.subject->>'image_digest',
   'deployment_evidence_id',d.evidence_id,'assessment_id',a.id,'issuer',b.issuer,'builder',b.builder,'workflow',b.workflow,
   'public_key',b.public_key,'expires_at',b.expires_at)
 INTO binding
 FROM zasp_code_cloud.assessment_producers p
 JOIN public.zasp_product_api_tokens c
  ON (c.organization_id,c.workspace_id,c.environment_id,c.id)=(o,w,e,p.credential_id)
 JOIN zasp_code_cloud.build_attestation_trust b
  ON (b.organization_id,b.workspace_id,b.environment_id,b.producer_id,b.producer_version)=(o,w,e,pid,p.version)
 JOIN zasp_code_cloud.github_assessments a
  ON (a.organization_id,a.workspace_id,a.environment_id,a.id)=(o,w,e,b.assessment_id)
 JOIN zasp_code_cloud.rollout_targets t
  ON (t.organization_id,t.workspace_id,t.environment_id,t.finding_id,t.occurrence_id)=(o,w,e,b.finding_id,b.occurrence_id)
 JOIN zasp_code_cloud.rollout_observations d
  ON (d.organization_id,d.workspace_id,d.environment_id,d.finding_id,d.occurrence_id,d.kind,d.evidence_id)=
   (o,w,e,t.finding_id,t.occurrence_id,'deployment',t.checkpoint#>>'{deployment,evidence_id}')
 JOIN zasp_code_cloud.finding_occurrences f
  ON (f.organization_id,f.workspace_id,f.environment_id,f.finding_id,f.occurrence_id,f.subject_id)=(o,w,e,t.finding_id,t.occurrence_id,t.workload_id)
 WHERE (p.organization_id,p.workspace_id,p.environment_id,p.producer_id,p.application_id,p.credential_id)=(o,w,e,pid,app,proof->>'credential_id')
  AND p.expires_at>clock_timestamp() AND p.revoked_at IS NULL AND p.subject ? 'image_digest'
  AND c.permissions='["submit_assessment_reports"]'::jsonb AND c.expires_at>clock_timestamp() AND c.revoked_at IS NULL
  AND b.version=expected AND b.expires_at>clock_timestamp() AND b.revoked_at IS NULL
  AND a.status='complete' AND zasp_code_cloud.github_scan_valid(a)
  AND f.surface='runtime' AND f.subject_kind IN('runtime','asset') AND zasp_code_cloud.subject_exists(o,w,e,f.subject_kind,f.subject_id)
  AND t.deployment_fresh_until>clock_timestamp() AND d.observed_at<=clock_timestamp() AND d.payload=t.checkpoint->'deployment'
  AND d.payload->>'complete'='true' AND d.reader_id=t.target->>'deployment_reader_id'
  AND EXISTS(SELECT FROM jsonb_array_elements(d.payload->'instances') x
   WHERE x->>'eligible'='true' AND x->>'digest'=p.subject->>'image_digest')
 FOR SHARE OF p,c,b,a,t;
 RETURN binding;
END $binding$;

CREATE OR REPLACE FUNCTION zasp_authorization80.build_attestation_binding(o text,w text,e text,actor text,pid text,app text,expected bigint)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public AS $lookup$
 SELECT coalesce(zasp_code_cloud.build_attestation_context(o,w,e,actor,pid,app,expected)-'assessment_id','null'::jsonb)
$lookup$;

CREATE OR REPLACE FUNCTION zasp_authorization80.build_attestation_submit(o text,w text,e text,actor text,observation text,receipt_value text,message text,signature_value bytea)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $submit$
DECLARE prefix text:='zasp-build-provenance.v1'||chr(10); claim jsonb; binding jsonb;
 prior zasp_code_cloud.build_attestation_receipts%ROWTYPE; pid text; app text; trust_version bigint; repository text; digest text; run text;
BEGIN
 IF NOT coalesce(octet_length(message)<=4096 AND left(message,length(prefix))=prefix
  AND octet_length(signature_value)=64 AND receipt_value='sha256:'||encode(public.digest(convert_to(message,'UTF8'),'sha256'),'hex'),false) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='build attestation receipt rejected';
 END IF;
 claim:=substr(message,length(prefix)+1)::jsonb;
 pid:=claim->>'producer_id'; app:=claim->>'application_id'; trust_version:=(claim->>'trust_version')::bigint;
 repository:=claim->>'repository_id'; digest:=claim->>'image_digest'; run:=claim->>'run_id';
 IF NOT coalesce(jsonb_typeof(claim)='object' AND claim ?& ARRAY[
   'organization_id','workspace_id','environment_id','producer_id','application_id','trust_version','kind','issuer','builder','workflow',
   'repository_id','commit','image_digest','run_id','observed_at']
  AND claim-ARRAY['organization_id','workspace_id','environment_id','producer_id','application_id','trust_version','kind','issuer','builder',
   'workflow','repository_id','commit','image_digest','run_id','observed_at']='{}'::jsonb
  AND (claim->>'organization_id',claim->>'workspace_id',claim->>'environment_id',claim->>'kind')=(o,w,e,'build_provenance')
  AND public.zasp_valid_product_id(pid) AND public.zasp_valid_product_id(app) AND trust_version>0
  AND run~'^[A-Za-z0-9][A-Za-z0-9_.:/+-]{0,127}$'
  AND isfinite((claim->>'observed_at')::timestamptz) AND (claim->>'observed_at')::timestamptz<=clock_timestamp(),false) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='build attestation claim rejected';
 END IF;
 binding:=zasp_code_cloud.build_attestation_context(o,w,e,actor,pid,app,trust_version);
 IF NOT coalesce((binding->>'repository_id',binding->>'commit',binding->>'image_digest',binding->>'deployment_evidence_id',
    binding->>'issuer',binding->>'builder',binding->>'workflow')=
  (repository,claim->>'commit',digest,observation,claim->>'issuer',claim->>'builder',claim->>'workflow'),false) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='build attestation evidence changed';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'zasp-build-attestation',o,w,e,pid,repository,digest,run),0));
 SELECT r.* INTO prior FROM zasp_code_cloud.build_attestation_receipts r
 WHERE (r.organization_id,r.workspace_id,r.environment_id,r.producer_id,r.repository_id,r.image_digest,r.run_id)=(o,w,e,pid,repository,digest,run);
 IF FOUND THEN
  IF (prior.signing_message,prior.signature) IS DISTINCT FROM (message,signature_value) THEN RETURN '"conflict"'::jsonb; END IF;
 ELSE
  INSERT INTO zasp_code_cloud.build_attestation_receipts(organization_id,workspace_id,environment_id,producer_id,repository_id,image_digest,
   run_id,receipt,signing_message,signature,public_key,assessment_id,deployment_evidence_id)
  VALUES(o,w,e,pid,repository,digest,run,receipt_value,message,signature_value,binding->>'public_key',binding->>'assessment_id',observation);
 END IF;
 RETURN jsonb_build_object('kind','build_provenance','receipt',receipt_value,'repository_id',repository,'commit',claim->>'commit','image_digest',digest);
END $submit$;

ALTER FUNCTION zasp_code_cloud.configure_build_attestation(text,text,text,text,bigint,jsonb) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.build_attestation_context(text,text,text,text,text,text,bigint) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.build_attestation_binding(text,text,text,text,text,text,bigint) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.build_attestation_submit(text,text,text,text,text,text,text,bytea) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.configure_build_attestation(text,text,text,text,bigint,jsonb),
 zasp_code_cloud.build_attestation_context(text,text,text,text,text,text,bigint),
 zasp_authorization80.build_attestation_binding(text,text,text,text,text,text,bigint),
 zasp_authorization80.build_attestation_submit(text,text,text,text,text,text,text,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.build_attestation_binding(text,text,text,text,text,text,bigint),
 zasp_authorization80.build_attestation_submit(text,text,text,text,text,text,text,bytea) TO zasp_discovery_api;

-- Read only current exact links, with both endpoints within the application's
-- returned membership evidence. The digest describes the proved artifact;
-- this does not create an image inventory member or imply complete rollout.
CREATE INDEX IF NOT EXISTS build_attestation_application_producers ON zasp_code_cloud.assessment_producers
 (organization_id,workspace_id,environment_id,application_id,producer_id) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS build_attestation_recent_receipts ON zasp_code_cloud.build_attestation_receipts
 (organization_id,workspace_id,environment_id,producer_id,repository_id,image_digest,recorded_at DESC,receipt DESC);

-- Both product entry points evaluate the current proof. The graph uses an
-- incident endpoint selector, while application detail passes its bounded list
-- of already visible members.
CREATE OR REPLACE FUNCTION zasp_code_cloud.qualified_build_lineage(o text,w text,e text,app text,
 repositories text[],workloads text[],root_id text,direction text)
RETURNS TABLE(repository_id text,revision text,image_digest text,workload_id text,receipt text,
 recorded_at timestamptz,deployment_observed_at timestamptz,deployment_ingested_at timestamptz)
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $qualified$
  SELECT a.repository_id,a.revision,p.subject->>'image_digest',t.workload_id,origin.receipt,origin.recorded_at,live.observed_at,live.ingested_at
  FROM zasp_code_cloud.assessment_producers p
  JOIN public.zasp_product_api_tokens c ON (c.organization_id,c.workspace_id,c.environment_id,c.id)=(o,w,e,p.credential_id)
  JOIN zasp_code_cloud.build_attestation_trust b
   ON (b.organization_id,b.workspace_id,b.environment_id,b.producer_id,b.producer_version)=(o,w,e,p.producer_id,p.version)
  JOIN zasp_code_cloud.github_assessments a ON (a.organization_id,a.workspace_id,a.environment_id,a.id)=(o,w,e,b.assessment_id)
  JOIN zasp_code_cloud.rollout_targets t
   ON (t.organization_id,t.workspace_id,t.environment_id,t.finding_id,t.occurrence_id)=(o,w,e,b.finding_id,b.occurrence_id)
  JOIN zasp_code_cloud.finding_occurrences f
   ON (f.organization_id,f.workspace_id,f.environment_id,f.finding_id,f.occurrence_id,f.subject_id)=(o,w,e,t.finding_id,t.occurrence_id,t.workload_id)
  JOIN zasp_code_cloud.application_assets repository_member
   ON (repository_member.organization_id,repository_member.workspace_id,repository_member.environment_id,
    repository_member.application_id,repository_member.subject_kind,repository_member.subject_id)=(o,w,e,p.application_id,'tool',a.repository_id)
  JOIN zasp_code_cloud.application_assets workload_member
   ON (workload_member.organization_id,workload_member.workspace_id,workload_member.environment_id,
    workload_member.application_id,workload_member.subject_kind,workload_member.subject_id)=(o,w,e,p.application_id,f.subject_kind,t.workload_id)
  JOIN public.zasp_inventory_entities repository_entity
   ON (repository_entity.organization_id,repository_entity.workspace_id,repository_entity.environment_id,
    repository_entity.product_kind,repository_entity.id,repository_entity.state)=(o,w,e,'tool',a.repository_id,'active')
  JOIN public.zasp_inventory_entities workload_entity
   ON (workload_entity.organization_id,workload_entity.workspace_id,workload_entity.environment_id,
    workload_entity.product_kind,workload_entity.id,workload_entity.state)=(o,w,e,f.subject_kind,t.workload_id,'active')
  JOIN zasp_code_cloud.rollout_observations live
   ON (live.organization_id,live.workspace_id,live.environment_id,live.finding_id,live.occurrence_id,live.kind,live.evidence_id)=
    (o,w,e,t.finding_id,t.occurrence_id,'deployment',t.checkpoint#>>'{deployment,evidence_id}')
  JOIN LATERAL (
   SELECT r.receipt,r.recorded_at
   FROM zasp_code_cloud.build_attestation_receipts r
   JOIN zasp_code_cloud.rollout_observations original
    ON (original.organization_id,original.workspace_id,original.environment_id,original.finding_id,
        original.occurrence_id,original.kind,original.evidence_id)=
     (o,w,e,t.finding_id,t.occurrence_id,'deployment',r.deployment_evidence_id)
   WHERE (r.organization_id,r.workspace_id,r.environment_id,r.producer_id,r.repository_id,r.image_digest,r.assessment_id)=
    (o,w,e,p.producer_id,a.repository_id,p.subject->>'image_digest',a.id)
    AND r.public_key=b.public_key AND original.reader_id=t.target->>'deployment_reader_id'
    -- The receipt signed this exact enrollment version. Matching issuer or
    -- key alone would also admit receipts from a prior enrolled target.
    AND (substr(r.signing_message,length('zasp-build-provenance.v1'||chr(10))+1)::jsonb->>'trust_version')=b.version::text
   ORDER BY r.recorded_at DESC,r.receipt DESC LIMIT 1
  ) origin ON true
  WHERE (p.organization_id,p.workspace_id,p.environment_id)=(o,w,e)
   AND (app IS NULL OR p.application_id=app)
   AND (repositories IS NULL OR a.repository_id=ANY(repositories))
   AND (workloads IS NULL OR t.workload_id=ANY(workloads))
   AND (root_id IS NULL OR (direction IN('outgoing','both') AND a.repository_id=root_id)
                       OR (direction IN('incoming','both') AND t.workload_id=root_id))
   AND p.revoked_at IS NULL AND p.expires_at>statement_timestamp()
   AND c.revoked_at IS NULL AND c.expires_at>statement_timestamp() AND c.permissions='["submit_assessment_reports"]'::jsonb
   AND b.revoked_at IS NULL AND b.expires_at>statement_timestamp()
   AND a.status='complete' AND zasp_code_cloud.github_scan_valid(a)
   AND f.surface='runtime' AND f.subject_kind IN('runtime','asset')
   AND zasp_authorization80.allowed(o,w,e,'tool',a.repository_id) AND zasp_authorization80.allowed(o,w,e,f.subject_kind,t.workload_id)
   AND t.deployment_fresh_until>statement_timestamp() AND live.observed_at<=statement_timestamp()
   AND live.reader_id=t.target->>'deployment_reader_id' AND live.payload=t.checkpoint->'deployment' AND live.payload->>'complete'='true'
   AND EXISTS(SELECT FROM jsonb_array_elements(live.payload->'instances') x
    WHERE x->>'eligible'='true' AND x->>'digest'=p.subject->>'image_digest')
 $qualified$;
ALTER FUNCTION zasp_code_cloud.qualified_build_lineage(text,text,text,text,text[],text[],text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.qualified_build_lineage(text,text,text,text,text[],text[],text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.application_build_lineage(o text,w text,e text,app text,
 repositories text[],workloads text[],members_complete boolean) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $lineage$
DECLARE value jsonb;
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['getApplication'],'view');
 IF NOT coalesce(public.zasp_valid_product_id(app) AND
     zasp_authorization80.context()#>>'{path_parameters,id}'=app AND
     cardinality(repositories)+cardinality(workloads)<=200 AND members_complete IS NOT NULL,false) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='application lineage selector rejected';
 END IF;
 WITH distinct_links AS MATERIALIZED (
  SELECT DISTINCT ON(repository_id,revision,image_digest,workload_id) *
  FROM zasp_code_cloud.qualified_build_lineage(o,w,e,app,repositories,workloads,NULL,NULL)
  ORDER BY repository_id,revision,image_digest,workload_id,recorded_at DESC,receipt DESC LIMIT 201
 ), page AS (
  SELECT * FROM distinct_links ORDER BY repository_id,revision,image_digest,workload_id LIMIT 200
 )
 SELECT jsonb_build_object('items',coalesce((SELECT jsonb_agg(jsonb_build_object(
   'repository_id',repository_id,'commit',revision,'image_digest',image_digest,'workload_id',workload_id,'receipt',receipt
  ) ORDER BY repository_id,revision,image_digest,workload_id) FROM page),'[]'::jsonb),
  'complete',members_complete AND (SELECT count(*) FROM distinct_links)<=200) INTO value;
 RETURN value;
END $lineage$;
ALTER FUNCTION zasp_code_cloud.application_build_lineage(text,text,text,text,text[],text[],boolean) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.application_build_lineage(text,text,text,text,text[],text[],boolean) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.build_graph_relationships(o text,w text,e text,root_id text,direction text)
RETURNS TABLE(id text,from_id text,to_id text,kind text,provider text,integration_id text,record_id text,
 authority_scope text,evidence_kind text,operation text,state text,observed_at timestamptz,checked_at timestamptz,coverage text,history jsonb)
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $edges$
 WITH links AS (
  SELECT DISTINCT ON(repository_id,revision,image_digest,workload_id) *
  FROM zasp_code_cloud.qualified_build_lineage(o,w,e,NULL,NULL,NULL,root_id,direction)
  ORDER BY repository_id,revision,image_digest,workload_id,recorded_at DESC,receipt DESC
 )
 SELECT public.zasp_discovery_canonical_id(o,w,e,'code_cloud_build_lineage_edge',
   jsonb_build_array(l.repository_id,l.revision,l.image_digest,l.workload_id)::text),
  l.repository_id,l.workload_id,'verified_build_lineage','code_cloud',NULL,l.receipt,l.workload_id,
  'build_provenance','build_attestation','present',l.deployment_observed_at,greatest(l.recorded_at,l.deployment_ingested_at),'verified',
  jsonb_build_array(jsonb_build_object('state','present','change','verified','coverage','verified',
    'observed_at',l.deployment_observed_at,'source','build_attestation','record_id',l.receipt,
    'authority_scope',l.workload_id,'evidence_kind','build_provenance'))
 FROM links l
$edges$;
ALTER FUNCTION zasp_code_cloud.build_graph_relationships(text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.build_graph_relationships(text,text,text,text,text) FROM PUBLIC;
