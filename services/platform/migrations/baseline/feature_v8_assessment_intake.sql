CREATE TABLE IF NOT EXISTS zasp_code_cloud.assessment_producers (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 producer_id text NOT NULL CHECK (public.zasp_valid_product_id(producer_id)),
 application_id text NOT NULL,
 credential_id text NOT NULL CHECK (public.zasp_valid_product_id(credential_id)),
 configured_by text NOT NULL CHECK (public.zasp_valid_product_id(configured_by)),
 public_key text NOT NULL CHECK (public_key ~ '^[0-9a-f]{64}$'),
 subject jsonb NOT NULL CHECK (jsonb_typeof(subject)='object'),
 expires_at timestamptz NOT NULL,
 version bigint NOT NULL CHECK (version>0),
 revoked_at timestamptz,
 PRIMARY KEY (organization_id,workspace_id,environment_id,producer_id),
 FOREIGN KEY (organization_id,workspace_id,environment_id,application_id) REFERENCES zasp_code_cloud.applications ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.assessment_repository_declarations (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 repository_id text NOT NULL CHECK (public.zasp_valid_product_id(repository_id)),
 application_id text NOT NULL,
 declared_by text NOT NULL CHECK (public.zasp_valid_product_id(declared_by)),
 declared_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY (organization_id,workspace_id,environment_id,repository_id),
 FOREIGN KEY (organization_id,workspace_id,environment_id,application_id) REFERENCES zasp_code_cloud.applications ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.assessment_producer_audit (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 producer_id text NOT NULL, producer_version bigint NOT NULL, actor_id text NOT NULL,
 action text NOT NULL CHECK (action IN ('configured','revoked')),
 request_digest bytea NOT NULL CHECK (octet_length(request_digest)=32),
 recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY (organization_id,workspace_id,environment_id,producer_id,producer_version),
 FOREIGN KEY (organization_id,workspace_id,environment_id,producer_id) REFERENCES zasp_code_cloud.assessment_producers ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.assessment_reports (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 producer_id text NOT NULL,
 replay_key text NOT NULL CHECK (replay_key ~ '^sha256:[0-9a-f]{64}$'),
 receipt text NOT NULL CHECK (receipt ~ '^sha256:[0-9a-f]{64}$'),
 producer_version bigint NOT NULL,
 normalized jsonb NOT NULL CHECK (jsonb_typeof(normalized)='object'),
 observation_ids jsonb NOT NULL CHECK (jsonb_typeof(observation_ids)='array'),
 recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY (organization_id,workspace_id,environment_id,producer_id,replay_key),
 FOREIGN KEY (organization_id,workspace_id,environment_id,producer_id) REFERENCES zasp_code_cloud.assessment_producers ON DELETE CASCADE
);

ALTER TABLE zasp_code_cloud.assessment_producers OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.assessment_repository_declarations OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.assessment_producer_audit OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.assessment_reports OWNER TO zasp_discovery_authority;
REVOKE ALL ON TABLE zasp_code_cloud.assessment_producers,zasp_code_cloud.assessment_repository_declarations,
 zasp_code_cloud.assessment_producer_audit,zasp_code_cloud.assessment_reports FROM PUBLIC;

DO $isolate$
DECLARE table_name text;
BEGIN
 FOREACH table_name IN ARRAY ARRAY['assessment_producers','assessment_repository_declarations','assessment_producer_audit','assessment_reports'] LOOP
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I ENABLE ROW LEVEL SECURITY',table_name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I FORCE ROW LEVEL SECURITY',table_name);
  IF NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='zasp_code_cloud' AND tablename=table_name AND policyname='authority') THEN
   EXECUTE format('CREATE POLICY authority ON zasp_code_cloud.%I TO zasp_discovery_authority USING (true) WITH CHECK (true)',table_name);
  END IF;
 END LOOP;
END $isolate$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.assessment_subject_valid(value jsonb, allow_unpinned_repo boolean) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,public AS $valid$
 SELECT coalesce(jsonb_typeof(value)='object' AND (
  (value ? 'image_digest' AND value-'image_digest'='{}'::jsonb AND value->>'image_digest'~'^sha256:[a-f0-9]{64}$')
  OR (value ? 'repository_id' AND value-ARRAY['repository_id','commit']='{}'::jsonb AND public.zasp_valid_product_id(value->>'repository_id')
      AND (value->>'commit'~'^[a-f0-9]{40}([a-f0-9]{24})?$' OR allow_unpinned_repo AND NOT value ? 'commit'))),false)
$valid$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.assert_assessment_producer(o text,w text,e text,actor text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $producer$
DECLARE proof jsonb:=zasp_authorization80.context();
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['submitAssessmentReport'],'submit_assessment_reports',false,actor);
 IF NOT COALESCE(proof->>'credential_kind'='2' AND proof->'pat_ceiling'='["submit_assessment_reports"]'::jsonb
  AND public.zasp_valid_product_id(proof->>'credential_id') AND zasp_authorization80.allowed(o,w,e,'environment',e),false)
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='assessment producer authority rejected'; END IF;
 RETURN proof->>'credential_id';
END $producer$;

CREATE OR REPLACE FUNCTION zasp_authorization80.assessment_producer_binding(o text,w text,e text,actor text,producer_id text,application_id text,subject jsonb) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $binding$
DECLARE credential text; result jsonb;
BEGIN
 credential:=zasp_code_cloud.assert_assessment_producer(o,w,e,actor);
 IF NOT zasp_code_cloud.assessment_subject_valid(subject,false) THEN RETURN 'null'::jsonb; END IF;
 SELECT jsonb_build_object('public_key',p.public_key,'expires_at',p.expires_at,'version',p.version) INTO result
 FROM zasp_code_cloud.assessment_producers p
 WHERE (p.organization_id,p.workspace_id,p.environment_id,p.producer_id,p.application_id,p.credential_id)=(o,w,e,$5,$6,credential)
  AND p.revoked_at IS NULL AND p.expires_at>clock_timestamp() AND $7 @> p.subject;
 RETURN coalesce(result,'null'::jsonb);
END $binding$;

CREATE OR REPLACE FUNCTION zasp_authorization80.assessment_producer_put(o text,w text,e text,actor text,producer_id text,expected_version bigint,grant_value jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $grant_write$
DECLARE old zasp_code_cloud.assessment_producers%ROWTYPE; app zasp_code_cloud.applications%ROWTYPE;
 next_version bigint; action_value text; expires timestamptz; application text; repository text; owner_value text; request_digest_value bytea;
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['putAssessmentProducerGrant'],'manage_api_tokens',true,actor);
 IF NOT COALESCE(zasp_authorization80.allowed(o,w,e,'environment',e)
   AND zasp_authorization80.context()->>'fresh_auth'='true'
   AND zasp_authorization80.context()#>>'{path_parameters,id}'=producer_id,false)
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='assessment grant authority rejected'; END IF;
 IF NOT COALESCE(public.zasp_valid_product_id(producer_id) AND expected_version>=0 AND jsonb_typeof(grant_value)='object' AND octet_length(grant_value::text)<=4096,false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='assessment grant rejected'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'zasp-assessment-producer',o,w,e,producer_id),0));
 SELECT * INTO old FROM zasp_code_cloud.assessment_producers p
 WHERE (p.organization_id,p.workspace_id,p.environment_id,p.producer_id)=(o,w,e,$5) FOR UPDATE;
 IF old.version IS NOT NULL AND old.configured_by<>actor THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='assessment grant authority rejected';
 END IF;
 next_version:=expected_version+1;
 request_digest_value:=public.digest(convert_to(grant_value::text,'UTF8'),'sha256');
 IF coalesce(old.version,0)<>expected_version THEN
  SELECT a.action INTO action_value FROM zasp_code_cloud.assessment_producer_audit a
   WHERE (a.organization_id,a.workspace_id,a.environment_id,a.producer_id,a.producer_version,a.actor_id,a.request_digest)=
    (o,w,e,$5,next_version,actor,request_digest_value);
  IF NOT FOUND THEN RETURN '"conflict"'::jsonb; END IF;
  RETURN jsonb_build_object('producer_id',producer_id,'version',next_version,'status',CASE WHEN action_value='revoked' THEN 'revoked' ELSE 'active' END);
 END IF;
 IF grant_value='{"revoke":true}'::jsonb THEN
  IF old.version IS NULL OR old.revoked_at IS NOT NULL THEN RETURN '"conflict"'::jsonb; END IF;
  UPDATE zasp_code_cloud.assessment_producers p SET revoked_at=clock_timestamp(),version=next_version
   WHERE (p.organization_id,p.workspace_id,p.environment_id,p.producer_id)=(o,w,e,$5);
  action_value:='revoked';
 ELSE
  expires:=(grant_value->>'expires_at')::timestamptz;
  application:=grant_value->>'application_id'; repository:=grant_value->'subject'->>'repository_id'; owner_value:=grant_value->>'owner';
  IF NOT COALESCE(grant_value ?& ARRAY['application_id','credential_id','public_key','subject','expires_at']
   AND grant_value-ARRAY['application_id','credential_id','public_key','subject','expires_at','application_name','owner']='{}'::jsonb
   AND public.zasp_valid_product_id(application) AND public.zasp_valid_product_id(grant_value->>'credential_id')
   AND grant_value->>'public_key'~'^[0-9a-f]{64}$' AND grant_value->>'public_key'<>repeat('0',64)
   AND (NOT grant_value ? 'application_name' OR (char_length(grant_value->>'application_name') BETWEEN 1 AND 128
       AND btrim(grant_value->>'application_name')=grant_value->>'application_name' AND grant_value->>'application_name'!~'[[:cntrl:]]'))
   AND (NOT grant_value ? 'owner' OR public.zasp_valid_product_id(owner_value))
   AND zasp_code_cloud.assessment_subject_valid(grant_value->'subject',true) AND isfinite(expires) AND expires>clock_timestamp(),false)
  THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='assessment grant rejected'; END IF;
  IF (old.version IS NOT NULL AND old.application_id<>application)
   OR NOT EXISTS(SELECT 1 FROM public.zasp_product_api_tokens t WHERE (t.organization_id,t.workspace_id,t.environment_id,t.id)=(o,w,e,grant_value->>'credential_id')
    AND t.permissions='["submit_assessment_reports"]'::jsonb AND t.revoked_at IS NULL AND t.expires_at>=expires FOR SHARE)
   OR (owner_value IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.zasp_identity_admin_effective_scopes(owner_value,o) s WHERE (s.workspace_id,s.environment_id)=(w,e)))
  THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='assessment grant target unavailable'; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'zasp-assessment-app',o,w,e,application),0));
  SELECT * INTO app FROM zasp_code_cloud.applications a
   WHERE (a.organization_id,a.workspace_id,a.environment_id,a.application_id)=(o,w,e,application) FOR SHARE;
  IF NOT FOUND THEN
   INSERT INTO zasp_code_cloud.applications(organization_id,workspace_id,environment_id,application_id,name,owner)
   VALUES(o,w,e,application,coalesce(grant_value->>'application_name','CI application'),owner_value);
  ELSIF (app.owner IS DISTINCT FROM actor AND old.application_id IS DISTINCT FROM application)
   OR (grant_value ? 'application_name' AND app.name IS DISTINCT FROM grant_value->>'application_name')
   OR (grant_value ? 'owner' AND app.owner IS DISTINCT FROM owner_value)
  THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='assessment grant target unavailable'; END IF;
  IF repository IS NOT NULL AND NOT EXISTS(SELECT 1 FROM zasp_code_cloud.application_assets a
   WHERE (a.organization_id,a.workspace_id,a.environment_id,a.application_id,a.subject_id)=(o,w,e,application,repository)
    AND a.subject_kind IN('asset','tool') AND zasp_code_cloud.subject_exists(o,w,e,a.subject_kind,a.subject_id))
  THEN
   IF EXISTS(SELECT 1 FROM public.zasp_inventory_entities x WHERE (x.organization_id,x.id)=(o,repository))
   THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='assessment grant target unavailable'; END IF;
   INSERT INTO zasp_code_cloud.assessment_repository_declarations(organization_id,workspace_id,environment_id,repository_id,application_id,declared_by)
   VALUES(o,w,e,repository,application,actor) ON CONFLICT DO NOTHING;
   IF NOT EXISTS(SELECT 1 FROM zasp_code_cloud.assessment_repository_declarations x
    WHERE (x.organization_id,x.workspace_id,x.environment_id,x.repository_id,x.application_id)=(o,w,e,repository,application))
   THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='assessment grant target unavailable'; END IF;
  END IF;
  INSERT INTO zasp_code_cloud.assessment_producers(organization_id,workspace_id,environment_id,producer_id,application_id,credential_id,configured_by,public_key,subject,expires_at,version)
  VALUES(o,w,e,producer_id,application,grant_value->>'credential_id',actor,grant_value->>'public_key',grant_value->'subject',expires,next_version)
  ON CONFLICT ON CONSTRAINT assessment_producers_pkey DO UPDATE SET
   credential_id=excluded.credential_id,public_key=excluded.public_key,subject=excluded.subject,
   expires_at=excluded.expires_at,version=excluded.version,revoked_at=NULL;
  action_value:='configured';
 END IF;
 INSERT INTO zasp_code_cloud.assessment_producer_audit(organization_id,workspace_id,environment_id,producer_id,producer_version,actor_id,action,request_digest)
 VALUES(o,w,e,producer_id,next_version,actor,action_value,request_digest_value);
 RETURN jsonb_build_object('producer_id',producer_id,'version',next_version,'status',CASE WHEN action_value='revoked' THEN 'revoked' ELSE 'active' END);
END $grant_write$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.assessment_boundary_valid(claim jsonb, normalized jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,public AS $boundary$
 SELECT CASE WHEN NOT claim ? 'assessment_boundary' THEN NOT normalized ? 'role_coverage'
 ELSE coalesce(jsonb_typeof(claim->'assessment_boundary')='object'
   AND (claim->'assessment_boundary')-ARRAY['method','route_template','covered_roles']='{}'::jsonb
   AND claim->'assessment_boundary'->>'method' IN('GET','HEAD','POST','PUT','PATCH','DELETE','OPTIONS')
   AND char_length(claim->'assessment_boundary'->>'route_template') BETWEEN 1 AND 256
   AND claim->'assessment_boundary'->>'route_template'~'^/(([a-zA-Z0-9][a-zA-Z0-9._~-]*|[{][a-zA-Z][a-zA-Z0-9_]*[}])(/([a-zA-Z0-9][a-zA-Z0-9._~-]*|[{][a-zA-Z][a-zA-Z0-9_]*[}]))*)?$'
   AND CASE WHEN claim->'assessment_boundary' ? 'covered_roles' THEN
    jsonb_typeof(claim->'assessment_boundary'->'covered_roles')='array'
    AND jsonb_array_length(claim->'assessment_boundary'->'covered_roles') BETWEEN 1 AND 20
    AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(claim->'assessment_boundary'->'covered_roles') r WHERE NOT public.zasp_valid_product_id(r))
    AND normalized->>'role_coverage'='reported'
   ELSE normalized->>'role_coverage'='unknown' END,false)
 END
$boundary$;

CREATE OR REPLACE FUNCTION zasp_authorization80.assessment_report_submit(o text,w text,e text,actor text,grant_version bigint,normalized jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $submit$
DECLARE credential text; claim jsonb; subject jsonb; item jsonb; location jsonb; findings jsonb; packages jsonb; producer text;
 application text; repository text; repository_kind text; subject_id_value text; owner_value text; replay text; receipt_value text; format_value text;
 at_value timestamptz; occurrence_keys jsonb; prior zasp_code_cloud.assessment_reports%ROWTYPE;
 observations jsonb; located_observations jsonb[]:=ARRAY[]::jsonb[];
 evidence_value text; identity_value text; path_value text; level_value text; line_value integer;
BEGIN
 credential:=zasp_code_cloud.assert_assessment_producer(o,w,e,actor);
 claim:=normalized->'claim';subject:=claim->'subject';producer:=claim->>'producer_id';application:=claim->>'application_id';
 replay:=normalized->>'replay_key';receipt_value:=normalized->>'receipt';format_value:=claim->>'format';
 findings:=coalesce(normalized->'findings','[]'::jsonb);packages:=coalesce(normalized->'npm_packages','[]'::jsonb);
 at_value:=(claim->>'observed_at')::timestamptz;
 IF NOT COALESCE(jsonb_typeof(normalized)='object' AND octet_length(normalized::text)<=16777216
  AND normalized ?& ARRAY['claim','replay_key','receipt','version','coverage']
  AND normalized-ARRAY['claim','replay_key','receipt','version','coverage','findings','npm_packages','role_coverage']='{}'::jsonb
  AND jsonb_typeof(claim)='object' AND claim ?& ARRAY['organization_id','workspace_id','environment_id','producer_id','application_id','run_id','subject','format','report_digest','coverage','observed_at']
  AND claim-ARRAY['organization_id','workspace_id','environment_id','producer_id','application_id','run_id','subject','format','report_digest','coverage','observed_at','assessment_boundary']='{}'::jsonb
  AND (claim->>'organization_id',claim->>'workspace_id',claim->>'environment_id')=(o,w,e)
  AND public.zasp_valid_product_id(producer) AND public.zasp_valid_product_id(application) AND grant_version>0
  AND claim->>'run_id'~'^[a-zA-Z0-9][a-zA-Z0-9_.:/+-]{0,127}$' AND at_value<=clock_timestamp() AND isfinite(at_value)
  AND replay~'^sha256:[0-9a-f]{64}$' AND receipt_value~'^sha256:[0-9a-f]{64}$' AND claim->>'report_digest'~'^sha256:[0-9a-f]{64}$'
  AND normalized->>'coverage' IN('complete','partial') AND claim->>'coverage' IN('complete','partial')
  AND (claim->>'coverage'='complete' OR normalized->>'coverage'='partial')
  AND jsonb_typeof(findings)='array' AND jsonb_typeof(packages)='array' AND jsonb_array_length(findings)+jsonb_array_length(packages)<=10000
  AND zasp_code_cloud.assessment_subject_valid(subject,false) AND zasp_code_cloud.assessment_boundary_valid(claim,normalized)
  AND ((format_value='sarif' AND subject ? 'repository_id' AND normalized->>'version'='2.1.0' AND packages='[]'::jsonb)
   OR (format_value='cyclonedx' AND subject ? 'image_digest' AND normalized->>'version' IN('1.5','1.6') AND findings='[]'::jsonb)),false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='normalized assessment rejected'; END IF;
 -- Lock the grant version rechecked after the Go signature verification.
 IF NOT EXISTS(SELECT 1 FROM zasp_code_cloud.assessment_producers p
  WHERE (p.organization_id,p.workspace_id,p.environment_id,p.producer_id,p.application_id,p.credential_id,p.version)=(o,w,e,producer,application,credential,grant_version)
   AND p.revoked_at IS NULL AND p.expires_at>clock_timestamp() AND (claim->'subject') @> p.subject FOR SHARE)
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='assessment producer grant changed'; END IF;
 IF format_value='sarif' THEN
  repository:=subject->>'repository_id';
  SELECT a.subject_kind,b.owner INTO repository_kind,owner_value FROM zasp_code_cloud.application_assets a JOIN zasp_code_cloud.applications b
   ON (a.organization_id,a.workspace_id,a.environment_id,a.application_id)=(b.organization_id,b.workspace_id,b.environment_id,b.application_id)
   WHERE (a.organization_id,a.workspace_id,a.environment_id,a.application_id,a.subject_id)=(o,w,e,application,repository)
    AND a.subject_kind IN('asset','tool') AND zasp_code_cloud.subject_exists(o,w,e,a.subject_kind,a.subject_id) FOR SHARE OF a,b;
  IF repository_kind IS NULL THEN
   SELECT b.owner INTO owner_value FROM zasp_code_cloud.assessment_repository_declarations a JOIN zasp_code_cloud.applications b
    ON (a.organization_id,a.workspace_id,a.environment_id,a.application_id)=(b.organization_id,b.workspace_id,b.environment_id,b.application_id)
    WHERE (a.organization_id,a.workspace_id,a.environment_id,a.application_id,a.repository_id)=(o,w,e,application,repository)
      AND NOT EXISTS(SELECT 1 FROM public.zasp_inventory_entities x WHERE (x.organization_id,x.id)=(o,repository))
    FOR SHARE OF a,b;
   IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='assessment repository unavailable'; END IF;
   repository_kind:='environment';subject_id_value:=e;
  ELSE
   subject_id_value:=repository;
  END IF;
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'zasp-assessment-report',o,w,e,producer,replay),0));
 SELECT * INTO prior FROM zasp_code_cloud.assessment_reports r
 WHERE (r.organization_id,r.workspace_id,r.environment_id,r.producer_id,r.replay_key)=(o,w,e,producer,replay);
 IF FOUND THEN
  IF prior.receipt IS DISTINCT FROM receipt_value OR prior.normalized IS DISTINCT FROM normalized THEN RETURN '"conflict"'::jsonb; END IF;
 ELSE
  FOR item IN SELECT value FROM jsonb_array_elements(findings) LOOP
   IF NOT COALESCE(jsonb_typeof(item)='object' AND item ?& ARRAY['observation_id','rule_id','original_level','locations']
    AND item-ARRAY['observation_id','upstream_id','rule_id','original_level','locations']='{}'::jsonb
    AND item->>'observation_id'~'^sha256:[0-9a-f]{64}$' AND item->>'rule_id'~'^[a-zA-Z0-9][a-zA-Z0-9_.:/+-]{0,127}$'
    AND (NOT item ? 'upstream_id' OR item->>'upstream_id'~'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$')
    AND item->>'original_level' IN('none','note','warning','error') AND jsonb_typeof(item->'locations')='array',false)
   THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='normalized assessment finding rejected'; END IF;
   level_value:=item->>'original_level';
   FOR location IN SELECT value FROM jsonb_array_elements(item->'locations') LOOP
    IF NOT COALESCE(jsonb_typeof(location)='object' AND location-ARRAY['path','line']='{}'::jsonb
     AND octet_length(location->>'path') BETWEEN 1 AND 512 AND location->>'path'~'^[a-zA-Z0-9._@+ -]+(/[a-zA-Z0-9._@+ -]+)*$'
     AND location->>'path'!~'(^|/)[.]{1,2}(/|$)' AND (NOT location ? 'line' OR location->>'line'~'^[0-9]{1,10}$'),false)
    THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='normalized assessment location rejected'; END IF;
    path_value:=location->>'path';line_value:=coalesce((location->>'line')::integer,0);
    identity_value:=encode(public.digest(convert_to(jsonb_build_array(producer,repository,item->>'rule_id',path_value)::text,'UTF8'),'sha256'),'hex');
    evidence_value:=public.zasp_discovery_canonical_id(o,w,e,'code_cloud_ci_evidence',concat_ws(chr(31),receipt_value,item->>'observation_id',path_value,line_value));
    located_observations:=array_append(located_observations,jsonb_strip_nulls(jsonb_build_object(
     'group_key','ci:'||identity_value,'observation_key','ci:'||identity_value||':'||line_value,
     'finding_type','code','title','Scanner finding '||(item->>'rule_id'),'rule',left(item->>'rule_id',64),
     'severity',CASE level_value WHEN 'error' THEN 'high' WHEN 'warning' THEN 'medium' ELSE 'low' END,'original_severity',level_value,
     'surface','ci','location',path_value||CASE WHEN line_value>0 THEN ':'||line_value ELSE '' END,'observed_at',at_value,'evidence_id',evidence_value,
     'subject_kind',repository_kind,'subject_id',subject_id_value,'owner',owner_value,'application_id',application,'revision',subject->>'commit')));
    IF cardinality(located_observations)>10000 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='assessment observation bound exceeded'; END IF;
   END LOOP;
  END LOOP;
  FOR item IN SELECT value FROM jsonb_array_elements(packages) LOOP
   IF NOT COALESCE(jsonb_typeof(item)='object' AND item-ARRAY['ecosystem','name','version']='{}'::jsonb AND item->>'ecosystem'='npm'
    AND octet_length(item->>'name') BETWEEN 1 AND 214 AND item->>'name'~'^(@[a-z0-9_.-]+/)?[a-z0-9_.-]+$'
    AND octet_length(item->>'version') BETWEEN 1 AND 128
    AND item->>'version'~'^[0-9]+[.][0-9]+[.][0-9]+(-[0-9a-zA-Z.-]+)?([+][0-9a-zA-Z.-]+)?$',false)
   THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='normalized assessment component rejected'; END IF;
  END LOOP;
  -- Multiple scanners may report the same stable locator. Preserve each
  -- source result in the report, then project one occurrence per locator.
  SELECT coalesce(jsonb_agg(value ORDER BY value->>'observation_key'),'[]'::jsonb) INTO observations FROM (
   SELECT DISTINCT ON (value->>'observation_key') value FROM unnest(located_observations) AS entries(value)
   ORDER BY value->>'observation_key',array_position(ARRAY['critical','high','medium','low'],value->>'severity'),value->>'evidence_id'
  ) AS located;
  occurrence_keys:=zasp_code_cloud.apply_observations(o,w,e,observations);
  INSERT INTO zasp_code_cloud.assessment_reports(organization_id,workspace_id,environment_id,producer_id,replay_key,receipt,producer_version,normalized,observation_ids)
  VALUES(o,w,e,producer,replay,receipt_value,grant_version,normalized,occurrence_keys);
 END IF;
 RETURN jsonb_build_object('receipt',receipt_value,'replay_key',replay,'format',format_value,'coverage',normalized->>'coverage',
   'finding_count',jsonb_array_length(findings),'component_count',jsonb_array_length(packages));
END $submit$;

ALTER FUNCTION zasp_code_cloud.assessment_subject_valid(jsonb,boolean) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.assert_assessment_producer(text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.assessment_boundary_valid(jsonb,jsonb) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.assessment_producer_binding(text,text,text,text,text,text,jsonb) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.assessment_producer_put(text,text,text,text,text,bigint,jsonb) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.assessment_report_submit(text,text,text,text,bigint,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.assessment_subject_valid(jsonb,boolean),zasp_code_cloud.assert_assessment_producer(text,text,text,text),
 zasp_code_cloud.assessment_boundary_valid(jsonb,jsonb),zasp_authorization80.assessment_producer_binding(text,text,text,text,text,text,jsonb),
 zasp_authorization80.assessment_producer_put(text,text,text,text,text,bigint,jsonb),zasp_authorization80.assessment_report_submit(text,text,text,text,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.assessment_producer_binding(text,text,text,text,text,text,jsonb),
 zasp_authorization80.assessment_producer_put(text,text,text,text,text,bigint,jsonb),zasp_authorization80.assessment_report_submit(text,text,text,text,bigint,jsonb) TO zasp_discovery_api;

DO $pat_permission$
DECLARE f record; d text; admitted boolean:=false;
 prior constant text:=$prior$'sync_endpoint','use_gateway','view','report_browser_usage',$prior$;
 expanded constant text:=$expanded$'sync_endpoint','use_gateway','view','report_browser_usage','submit_assessment_reports',$expanded$;
BEGIN
 FOR f IN SELECT oid FROM pg_proc WHERE pronamespace='zasp_authorization80_identity'::regnamespace AND proname='create_pat' ORDER BY oid LOOP
  d:=pg_get_functiondef(f.oid);
  IF strpos(d,expanded)=0 AND length(d)-length(replace(d,prior,''))=length(prior)
  THEN
   EXECUTE replace(d,prior,expanded);
   d:=pg_get_functiondef(f.oid);
  END IF;
  admitted:=admitted OR strpos(d,expanded)>0;
 END LOOP;
 IF NOT admitted THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='assessment token permission predecessor changed'; END IF;
END $pat_permission$;
