-- Selected scans extend the existing integration and repository inventory.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.github_selections (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 integration_id text NOT NULL, repository_id text NOT NULL,
 enabled boolean NOT NULL, selected_by text NOT NULL, confirmed_owner text CHECK(length(confirmed_owner) BETWEEN 1 AND 128),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(organization_id,workspace_id,environment_id,integration_id,repository_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,integration_id) REFERENCES public.zasp_integrations(organization_id,workspace_id,environment_id,id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,repository_id) REFERENCES public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id)
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.github_assessment_requests (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 id text NOT NULL CHECK(public.zasp_valid_product_id(id)), integration_id text NOT NULL, repository_id text NOT NULL,
 actor text NOT NULL, enabled boolean NOT NULL, revision text, lockfile_path text, confirmed_owner text,
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(organization_id,workspace_id,environment_id,id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,integration_id,repository_id) REFERENCES zasp_code_cloud.github_selections
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.github_assessments (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 integration_id text NOT NULL, repository_id text NOT NULL,
 id text NOT NULL CHECK(public.zasp_valid_product_id(id)), actor text NOT NULL,
 revision text NOT NULL CHECK(revision~'^[0-9a-f]{40}$'), lockfile_path text NOT NULL CHECK(length(lockfile_path) BETWEEN 1 AND 512),
 credential_id text NOT NULL CHECK(public.zasp_valid_product_id(credential_id)),
 installation_id bigint NOT NULL, owner_id bigint NOT NULL, provider_repository_id bigint NOT NULL,
 status text NOT NULL DEFAULT 'queued' CHECK(status IN('queued','running','complete','partial','unknown')),
 requested_at timestamptz NOT NULL DEFAULT clock_timestamp(), finished_at timestamptz,
 lease uuid, lease_expires_at timestamptz,
 receipt jsonb CHECK(receipt IS NULL OR (jsonb_typeof(receipt)='object' AND octet_length(receipt::text)<=262144)),
 PRIMARY KEY(organization_id,workspace_id,environment_id,id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,integration_id,repository_id) REFERENCES zasp_code_cloud.github_selections,
 CHECK((status='running')=(lease IS NOT NULL AND lease_expires_at IS NOT NULL)),
 CHECK((status IN('complete','partial','unknown'))=(finished_at IS NOT NULL AND receipt IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS github_assessment_queue ON zasp_code_cloud.github_assessments(requested_at,id) WHERE status IN('queued','running');
CREATE INDEX IF NOT EXISTS github_assessment_history ON zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,requested_at DESC,id DESC);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.github_installation_events (
 app_id bigint NOT NULL, installation_id bigint NOT NULL, account_id bigint NOT NULL,
 delivery_id uuid NOT NULL, body_digest text NOT NULL CHECK(body_digest~'^[0-9a-f]{64}$'),
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 integration_id text NOT NULL, credential_id text NOT NULL,
 action text NOT NULL CHECK(action IN('created','deleted','suspend','unsuspend','new_permissions_accepted','added','removed')),
 observed_at timestamptz NOT NULL, verified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 removed_repository_ids bigint[] NOT NULL CHECK(cardinality(removed_repository_ids)<=10000),
 PRIMARY KEY(app_id,body_digest), UNIQUE(app_id,delivery_id)
);
CREATE INDEX IF NOT EXISTS github_installation_event_scope ON zasp_code_cloud.github_installation_events(organization_id,workspace_id,environment_id,integration_id,credential_id,verified_at);

DO $github_tables$
DECLARE name text;
BEGIN
 FOR name IN SELECT unnest(ARRAY['github_selections','github_assessments','github_assessment_requests','github_installation_events']) LOOP
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I OWNER TO zasp_discovery_authority',name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('REVOKE ALL ON zasp_code_cloud.%I FROM PUBLIC',name);
  IF NOT EXISTS (SELECT FROM pg_policies WHERE schemaname='zasp_code_cloud' AND tablename=name AND policyname='github_authority') THEN
   EXECUTE format('CREATE POLICY github_authority ON zasp_code_cloud.%I TO zasp_discovery_authority USING(true) WITH CHECK(true)',name);
  END IF;
 END LOOP;
END $github_tables$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_repositories(o text,w text,e text,i text)
RETURNS TABLE(id text, native_id bigint, installation_id bigint, owner_id bigint, owner_login text, repository text, default_branch text, credential_id text, active boolean)
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $repos$
 SELECT DISTINCT ON (src.entity_id) src.entity_id,
  substring(src.source_native_id FROM '^github:repository:([0-9]{1,16})$')::bigint,
  substring(src.stable_fields->>'installation_id' FROM '^([0-9]{1,16})$')::bigint,
  substring(c.metadata->>'account_id' FROM '^([0-9]{1,16})$')::bigint,
  src.stable_fields->>'owner',src.stable_fields->>'repository',src.attributes->>'default_branch',c.id,
  src.source_state='present' AND a.state='active' AND coalesce(src.attributes->>'archived','false')='false' AND c.id IS NOT NULL
   AND src.stable_fields->>'installation_id'=c.metadata->>'installation_id'
   AND NOT EXISTS (SELECT FROM zasp_code_cloud.github_installation_events ev
    WHERE (ev.organization_id,ev.workspace_id,ev.environment_id,ev.integration_id,ev.credential_id)=(o,w,e,i,c.id)
     AND ev.observed_at>=coalesce(src.observed_at,src.last_seen_at)
     AND (ev.action IN('suspend','deleted') OR substring(src.source_native_id FROM '^github:repository:([0-9]{1,16})$')::bigint=ANY(ev.removed_repository_ids)))
 FROM public.zasp_inventory_source_observations src
 JOIN public.zasp_inventory_entities a ON (a.organization_id,a.workspace_id,a.environment_id,a.id)=(src.organization_id,src.workspace_id,src.environment_id,src.entity_id)
 LEFT JOIN public.zasp_connector_credentials c ON (c.organization_id,c.workspace_id,c.environment_id,c.integration_id,c.provider,c.credential_class,c.status)=(o,w,e,i,'github','github_installation_reference','active')
  AND (c.expires_at IS NULL OR c.expires_at>statement_timestamp()) AND c.metadata->>'source'='nango'
  AND EXISTS (SELECT FROM public.zasp_integration_connections x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.provider,x.state,x.connection_reference)=(o,w,e,i,'github','verified',c.credential_reference))
 WHERE (src.organization_id,src.workspace_id,src.environment_id,src.integration_id,src.provider,src.source_kind)=(o,w,e,i,'github','github_repository')
 ORDER BY src.entity_id,src.last_seen_at DESC
$repos$;

CREATE OR REPLACE FUNCTION zasp_authorization80.github_repository_assessments(o text,w text,e text,i text)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $summary$
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['listGitHubRepositories'],'view');
 IF zasp_authorization80.context()#>>'{path_parameters,id}' IS DISTINCT FROM i OR NOT zasp_authorization80.allowed(o,w,e,'integration',i) THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 RETURN (SELECT jsonb_build_object(
  'items',coalesce(jsonb_agg(row ORDER BY row->>'id'),'[]'::jsonb),
  'onboarding_sources',zasp_authorization80.github_onboarding_sources(o,w,e,i)) FROM (
  SELECT jsonb_strip_nulls(jsonb_build_object('id',r.id,'provider_repository_id',r.native_id,'full_name',r.owner_login||'/'||r.repository,'default_branch',r.default_branch,
   'scan_enabled',coalesce(s.enabled,false),'coverage',CASE WHEN r.active IS DISTINCT FROM true THEN 'stale'
    WHEN latest.interrupted THEN 'unknown' ELSE coalesce(latest.status,'unassessed') END,
   'reason',CASE WHEN r.active IS DISTINCT FROM true THEN 'repository_access_unverified'
    WHEN latest.interrupted THEN 'assessment_interrupted' ELSE latest.receipt->>'reason' END,
   'assessment_id',latest.id,'revision',latest.revision,'lockfile_path',CASE WHEN r.active
    AND octet_length(latest.lockfile_path)<=512 AND latest.lockfile_path=btrim(latest.lockfile_path)
    AND latest.lockfile_path~'(^|/)package-lock[.]json$' AND latest.lockfile_path!~'(^/|//|(^|/)[.]{1,2}(/|$)|[[:cntrl:]]|\\)'
    THEN latest.lockfile_path END,
   'last_complete_revision',complete.revision,'last_completed_at',complete.finished_at,
   'owner',s.confirmed_owner,'owner_suggestion',nullif(latest.receipt->>'owner_suggestion',''),
   'pull_checks',zasp_code_cloud.github_check_repository_summary(o,w,e,i,r.id),
   'native_assessment',CASE WHEN r.active AND s.enabled AND jsonb_typeof(latest.receipt->'native_assessment')='object'
    THEN (latest.receipt->'native_assessment')-'occurrences' END)) AS row
  FROM zasp_code_cloud.github_repositories(o,w,e,i) r
  LEFT JOIN zasp_code_cloud.github_selections s ON (s.organization_id,s.workspace_id,s.environment_id,s.integration_id,s.repository_id)=(o,w,e,i,r.id)
  LEFT JOIN LATERAL (SELECT h.id,h.status,h.revision,h.lockfile_path,h.receipt,(h.status='running' AND h.lease_expires_at<=statement_timestamp()) AS interrupted
   FROM zasp_code_cloud.github_assessments h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id,h.repository_id)=(o,w,e,i,r.id) ORDER BY h.requested_at DESC,h.id DESC LIMIT 1) latest ON true
  LEFT JOIN LATERAL (SELECT h.revision,h.finished_at FROM zasp_code_cloud.github_assessments h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id,h.repository_id,h.status)=(o,w,e,i,r.id,'complete') ORDER BY h.requested_at DESC,h.id DESC LIMIT 1) complete ON true
  WHERE zasp_authorization80.allowed(o,w,e,'tool',r.id) OR zasp_authorization80.allowed(o,w,e,'asset',r.id)
  ORDER BY r.id LIMIT 1000) result);
END $summary$;

CREATE OR REPLACE FUNCTION zasp_authorization80.github_repository_request(o text,w text,e text,a text,i text,rid text,j text,enabled_value boolean,revision_value text,path_value text,owner_value text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $request$
DECLARE p jsonb; repo record; job zasp_code_cloud.github_assessments%ROWTYPE; prior zasp_code_cloud.github_assessment_requests%ROWTYPE;
BEGIN
 p:=zasp_authorization80.product_request(o,w,e,a,'requestGitHubRepositoryAssessment','manage_workflows','integration',i,true,true,false,true);
 IF p#>>'{path_parameters,id}' IS DISTINCT FROM i OR p#>>'{path_parameters,repositoryId}' IS DISTINCT FROM rid
  OR NOT (zasp_authorization80.allowed(o,w,e,'tool',rid) OR zasp_authorization80.allowed(o,w,e,'asset',rid)) THEN
  RAISE EXCEPTION USING ERRCODE='42501';
 END IF;
 SELECT * INTO repo FROM zasp_code_cloud.github_repositories(o,w,e,i) r WHERE r.id=rid;
 IF NOT FOUND THEN RETURN 'null'; END IF;
 IF enabled_value IS NULL OR NOT public.zasp_valid_product_id(j) OR (enabled_value AND (revision_value IS NULL OR revision_value!~'^[0-9a-f]{40}$' OR path_value IS NULL OR length(path_value)>512 OR path_value!~'(^|/)package-lock[.]json$' OR path_value~'(^/|//|(^|/)[.]{1,2}(/|$)|[[:cntrl:]]|\\)'))
  OR (NOT enabled_value AND (revision_value IS NOT NULL OR path_value IS NOT NULL OR owner_value IS NOT NULL))
  OR (owner_value IS NOT NULL AND (length(owner_value) NOT BETWEEN 1 AND 128 OR owner_value~'[[:cntrl:]]' OR trim(owner_value)<>owner_value)) THEN
  RAISE EXCEPTION USING ERRCODE='22023';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('/',o,w,e,i,rid),0));
 SELECT * INTO prior FROM zasp_code_cloud.github_assessment_requests h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id)=(o,w,e,j);
 IF FOUND THEN
  IF (prior.integration_id,prior.repository_id,prior.actor,prior.revision,prior.lockfile_path,prior.enabled,prior.confirmed_owner) IS DISTINCT FROM (i,rid,a,revision_value,path_value,enabled_value,owner_value) THEN RETURN '"conflict"'; END IF;
  PERFORM zasp_authorization80.product_settled(p);
  IF NOT enabled_value THEN RETURN jsonb_build_object('repository_id',rid,'status','disabled'); END IF;
  SELECT * INTO STRICT job FROM zasp_code_cloud.github_assessments h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id)=(o,w,e,j);
  RETURN jsonb_build_object('id',job.id,'repository_id',rid,'status',job.status,'revision',job.revision);
 END IF;
 IF enabled_value AND (repo.active IS DISTINCT FROM true OR repo.native_id IS NULL OR repo.installation_id IS NULL OR repo.owner_id IS NULL) THEN RETURN '"unavailable"'; END IF;
 INSERT INTO zasp_code_cloud.github_selections AS s VALUES(o,w,e,i,rid,enabled_value,a,owner_value,clock_timestamp())
 ON CONFLICT(organization_id,workspace_id,environment_id,integration_id,repository_id) DO UPDATE SET enabled=excluded.enabled,selected_by=excluded.selected_by,confirmed_owner=coalesce(excluded.confirmed_owner,s.confirmed_owner),updated_at=excluded.updated_at;
 INSERT INTO zasp_code_cloud.github_assessment_requests(organization_id,workspace_id,environment_id,id,integration_id,repository_id,actor,enabled,revision,lockfile_path,confirmed_owner)
 VALUES(o,w,e,j,i,rid,a,enabled_value,revision_value,path_value,owner_value);
 IF enabled_value THEN
  INSERT INTO zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,integration_id,repository_id,id,actor,revision,lockfile_path,credential_id,installation_id,owner_id,provider_repository_id)
  VALUES(o,w,e,i,rid,j,a,revision_value,path_value,repo.credential_id,repo.installation_id,repo.owner_id,repo.native_id);
 ELSE
  UPDATE zasp_code_cloud.github_assessments h SET status='unknown',lease=NULL,lease_expires_at=NULL,finished_at=clock_timestamp(),receipt='{"reason":"scan_disabled"}'
  WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id,h.repository_id)=(o,w,e,i,rid) AND h.status IN('queued','running');
 END IF;
 PERFORM zasp_authorization80.product_settled(p);
 RETURN jsonb_strip_nulls(jsonb_build_object('id',CASE WHEN enabled_value THEN j END,'repository_id',rid,'status',CASE WHEN enabled_value THEN 'queued' ELSE 'disabled' END,'revision',revision_value));
END $request$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_scan_valid(job zasp_code_cloud.github_assessments)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $valid$
 SELECT EXISTS(SELECT FROM zasp_code_cloud.github_selections s
  JOIN LATERAL zasp_code_cloud.github_repositories(job.organization_id,job.workspace_id,job.environment_id,job.integration_id) r ON r.id=s.repository_id
  WHERE (s.organization_id,s.workspace_id,s.environment_id,s.integration_id,s.repository_id,s.enabled)=(job.organization_id,job.workspace_id,job.environment_id,job.integration_id,job.repository_id,true)
   AND (r.active,r.native_id,r.installation_id,r.owner_id,r.credential_id)=(true,job.provider_repository_id,job.installation_id,job.owner_id,job.credential_id))
$valid$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_claim(token uuid)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $claim$
DECLARE job zasp_code_cloud.github_assessments%ROWTYPE; repo record;
BEGIN
 IF token IS NULL THEN RAISE EXCEPTION USING ERRCODE='22023'; END IF;
 SELECT * INTO job FROM zasp_code_cloud.github_assessments h WHERE (h.status='queued' OR h.status='running' AND h.lease_expires_at<clock_timestamp())
  ORDER BY h.requested_at,h.id FOR UPDATE SKIP LOCKED LIMIT 1;
 IF NOT FOUND THEN RETURN 'null'; END IF;
 IF NOT zasp_code_cloud.github_scan_valid(job) THEN
  UPDATE zasp_code_cloud.github_assessments h SET status='unknown',lease=NULL,lease_expires_at=NULL,finished_at=clock_timestamp(),receipt='{"reason":"repository_access_unverified"}'
  WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id)=(job.organization_id,job.workspace_id,job.environment_id,job.id);
  RETURN 'null';
 END IF;
 UPDATE zasp_code_cloud.github_assessments h SET status='running',lease=token,lease_expires_at=clock_timestamp()+interval '2 minutes'
 WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id)=(job.organization_id,job.workspace_id,job.environment_id,job.id) RETURNING * INTO job;
 SELECT * INTO STRICT repo FROM zasp_code_cloud.github_repositories(job.organization_id,job.workspace_id,job.environment_id,job.integration_id) r WHERE r.id=job.repository_id;
 RETURN jsonb_build_object('organization_id',job.organization_id,'workspace_id',job.workspace_id,'environment_id',job.environment_id,'repository_id',job.repository_id,
  'id',job.id,'revision',job.revision,'lockfile_path',job.lockfile_path,'installation_id',job.installation_id,'owner_id',job.owner_id,'provider_repository_id',job.provider_repository_id,
  'owner',repo.owner_login,'repository',repo.repository,'requested_at',job.requested_at,'lease_expires_at',job.lease_expires_at);
END $claim$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_current(o text,w text,e text,j text,token uuid)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $current$
 SELECT to_jsonb(EXISTS(SELECT FROM zasp_code_cloud.github_assessments h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id,h.lease,h.status)=(o,w,e,j,token,'running')
  AND h.lease_expires_at>clock_timestamp() AND zasp_code_cloud.github_scan_valid(h)))
$current$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_finish(o text,w text,e text,j text,token uuid,coverage_value text,result jsonb,findings jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $finish$
DECLARE job zasp_code_cloud.github_assessments%ROWTYPE; observations jsonb; assigned text; stored jsonb;
BEGIN
 SELECT * INTO job FROM zasp_code_cloud.github_assessments h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id,h.lease,h.status)=(o,w,e,j,token,'running');
 IF NOT FOUND OR job.lease_expires_at<=clock_timestamp() THEN RETURN 'false'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('/',o,w,e,job.integration_id,'github-delivery'),0));
 SELECT s.confirmed_owner INTO assigned FROM zasp_code_cloud.github_selections s WHERE (s.organization_id,s.workspace_id,s.environment_id,s.integration_id,s.repository_id)=(o,w,e,job.integration_id,job.repository_id) FOR SHARE;
 PERFORM 1 FROM public.zasp_connector_credentials c WHERE (c.organization_id,c.workspace_id,c.environment_id,c.id)=(o,w,e,job.credential_id) FOR SHARE;
 SELECT * INTO job FROM zasp_code_cloud.github_assessments h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id,h.lease,h.status)=(o,w,e,j,token,'running') FOR UPDATE;
 IF NOT FOUND OR job.lease_expires_at<=clock_timestamp() THEN RETURN 'false'; END IF;
 IF NOT zasp_code_cloud.github_scan_valid(job) THEN
  coverage_value:='unknown'; result:='{"reason":"repository_access_unverified"}'; findings:='[]';
 END IF;
 IF coverage_value IS NULL OR coverage_value NOT IN('complete','partial','unknown') OR jsonb_typeof(result) IS DISTINCT FROM 'object' OR octet_length(result::text)>262144 OR jsonb_typeof(findings) IS DISTINCT FROM 'array' OR jsonb_array_length(findings)>1000 THEN
  RAISE EXCEPTION USING ERRCODE='22023';
 END IF;
 IF jsonb_array_length(findings)>0 THEN
  SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('group_key',job.repository_id||':'||(f->>'group_key'),'observation_key',f->>'observation_key',
   'finding_type',f->>'finding_type','title',f->>'title','severity',f->>'severity','original_severity',f->>'original_severity','surface','repository','location',f->>'location',
   'observed_at',job.requested_at,'evidence_id',job.id,'subject_kind','tool','subject_id',job.repository_id,'revision',job.revision,'rule',f->>'rule','owner',assigned))) INTO observations
  FROM jsonb_array_elements(findings) f;
  stored:=zasp_code_cloud.apply_observations(o,w,e,observations);
  PERFORM zasp_code_cloud.github_assessment_fix_proposals(o,w,e,j,job.repository_id,job.revision,job.lockfile_path,result,findings);
  IF assigned IS NOT NULL THEN
   UPDATE zasp_code_cloud.finding_groups grp SET owner=assigned
   WHERE (grp.organization_id,grp.workspace_id,grp.environment_id)=(o,w,e)
    AND grp.finding_id IN (SELECT f->>'finding_id' FROM jsonb_array_elements(stored) f);
  END IF;
 END IF;
 UPDATE zasp_code_cloud.github_assessments h SET status=coverage_value,
  receipt=result||jsonb_build_object('entered_owned_queue',assigned IS NOT NULL AND coalesce(jsonb_array_length(stored),0)>0),
  finished_at=clock_timestamp(),lease=NULL,lease_expires_at=NULL
 WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id)=(o,w,e,j);
 RETURN 'true';
END $finish$;

DO $github_grants$
DECLARE target text;
BEGIN
 FOREACH target IN ARRAY ARRAY['zasp_code_cloud.github_repositories(text,text,text,text)','zasp_code_cloud.github_scan_valid(zasp_code_cloud.github_assessments)',
  'zasp_authorization80.github_repository_assessments(text,text,text,text)','zasp_authorization80.github_repository_request(text,text,text,text,text,text,text,boolean,text,text,text)',
  'zasp_code_cloud.github_claim(uuid)','zasp_code_cloud.github_current(text,text,text,text,uuid)','zasp_code_cloud.github_finish(text,text,text,text,uuid,text,jsonb,jsonb)'] LOOP
  EXECUTE format('ALTER FUNCTION %s OWNER TO zasp_discovery_authority',target);
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',target);
 END LOOP;
END $github_grants$;
GRANT USAGE ON SCHEMA zasp_code_cloud TO zasp_discovery_worker;
GRANT EXECUTE ON FUNCTION zasp_authorization80.github_repository_assessments(text,text,text,text),zasp_authorization80.github_repository_request(text,text,text,text,text,text,text,boolean,text,text,text) TO zasp_discovery_api;
GRANT EXECUTE ON FUNCTION zasp_code_cloud.github_claim(uuid),zasp_code_cloud.github_current(text,text,text,text,uuid),zasp_code_cloud.github_finish(text,text,text,text,uuid,text,jsonb,jsonb) TO zasp_discovery_worker;
