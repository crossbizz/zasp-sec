-- Advisory checks use a separate opt-in repository binding. Repository scope is
-- established by discovery but its credential is never a Checks capability.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.github_check_bindings (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 integration_id text NOT NULL, repository_id text NOT NULL, provider_repository_id bigint NOT NULL,
 owner_id bigint NOT NULL, discovery_app_id bigint NOT NULL, read_app_id bigint NOT NULL,
 read_installation_id bigint NOT NULL, checks_app_id bigint NOT NULL, checks_installation_id bigint NOT NULL,
 generation bigint NOT NULL DEFAULT 1 CHECK(generation>0), enabled boolean NOT NULL,
 required_branches text[] NOT NULL CHECK(cardinality(required_branches)<=16), required_budget_receipt text,
 lockfile_path text NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(organization_id,workspace_id,environment_id,integration_id,repository_id),
 UNIQUE(checks_app_id,provider_repository_id), UNIQUE(read_app_id,read_installation_id,provider_repository_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,integration_id,repository_id) REFERENCES zasp_code_cloud.github_selections,
 CHECK(discovery_app_id<>read_app_id AND discovery_app_id<>checks_app_id),
 CHECK((cardinality(required_branches)>0)=(required_budget_receipt IS NOT NULL)),
 CHECK(required_budget_receipt IS NULL OR public.zasp_valid_product_id(required_budget_receipt))
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.github_check_deliveries (
 app_id bigint NOT NULL, body_digest text NOT NULL CHECK(body_digest~'^[0-9a-f]{64}$'), delivery_id uuid NOT NULL,
 admitted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(app_id,body_digest), UNIQUE(app_id,delivery_id)
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.github_check_jobs (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 integration_id text NOT NULL, repository_id text NOT NULL, head_sha text NOT NULL CHECK(head_sha~'^[0-9a-f]{40}$'),
 pull_number bigint NOT NULL, base_branch text NOT NULL, generation bigint NOT NULL,
 state text NOT NULL CHECK(state IN('queued','running','complete','partial','unavailable')),
 observed_at timestamptz NOT NULL, available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 attempt integer NOT NULL DEFAULT 0 CHECK(attempt BETWEEN 0 AND 4), lease uuid, lease_expires_at timestamptz,
 base_sha text CHECK(base_sha~'^[0-9a-f]{40}$'), advisory_run bigint, required_run bigint,
 advisory_conclusion text CHECK(advisory_conclusion IN('success','neutral')),
 required_conclusion text CHECK(required_conclusion IN('success','failure','action_required')),
 enforcement text CHECK(enforcement IN('advisory','required','disabled','unverified')),
 reason text CHECK(reason IN('comparison_unverified','analysis_deadline','pull_request_access_unverified','pull_request_revision_changed','checks_access_unverified','publication_pending','repository_access_unverified')),
 assessed_at timestamptz,
 PRIMARY KEY(organization_id,workspace_id,environment_id,integration_id,repository_id,head_sha),
 FOREIGN KEY(organization_id,workspace_id,environment_id,integration_id,repository_id) REFERENCES zasp_code_cloud.github_check_bindings,
 CHECK((state='running')=(lease IS NOT NULL AND lease_expires_at IS NOT NULL)),
 CHECK((advisory_run IS NULL)=(advisory_conclusion IS NULL)), CHECK((required_run IS NULL)=(required_conclusion IS NULL))
);
CREATE INDEX IF NOT EXISTS github_check_queue ON zasp_code_cloud.github_check_jobs(available_at,observed_at,head_sha) WHERE state IN('queued','running');

CREATE TABLE IF NOT EXISTS zasp_code_cloud.github_check_journal (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 integration_id text NOT NULL, repository_id text NOT NULL, head_sha text NOT NULL,
 check_name text NOT NULL, external_id text NOT NULL CHECK(external_id~'^zasp-pr-advisory-v1:[0-9a-f]{64}$'),
 pull_number bigint NOT NULL, base_branch text NOT NULL, create_claimed_at timestamptz,
 PRIMARY KEY(organization_id,workspace_id,environment_id,integration_id,repository_id,head_sha,check_name), UNIQUE(external_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,integration_id,repository_id,head_sha) REFERENCES zasp_code_cloud.github_check_jobs
);

DO $checks_tables$
DECLARE name text;
BEGIN
 FOR name IN SELECT unnest(ARRAY['github_check_bindings','github_check_deliveries','github_check_jobs','github_check_journal']) LOOP
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I OWNER TO zasp_discovery_authority',name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('REVOKE ALL ON zasp_code_cloud.%I FROM PUBLIC',name);
  IF NOT EXISTS(SELECT FROM pg_policies WHERE schemaname='zasp_code_cloud' AND tablename=name AND policyname='github_check_authority') THEN
   EXECUTE format('CREATE POLICY github_check_authority ON zasp_code_cloud.%I TO zasp_discovery_authority USING(true) WITH CHECK(true)',name);
  END IF;
 END LOOP;
END $checks_tables$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_check_valid_branch(branch text) RETURNS boolean
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,public AS $branch$
 SELECT coalesce(octet_length(branch) BETWEEN 1 AND 255 AND branch<>'@' AND branch!~'(^-|^/|/$|//|[.][.]|[.]$|(^|/)[.]|[.]lock(/|$)|[[:space:][:cntrl:]~^:?*\[\\]|@[{])',false)
$branch$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_required_check_name(branch text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog,public AS $name$
 SELECT CASE WHEN octet_length(branch)<=70 THEN 'Zasp required / '||branch
 ELSE 'Zasp required SHA256 / '||encode(substring(sha256(convert_to(branch,'UTF8')) FROM 1 FOR 16),'hex') END
$name$;

-- Only the existing operator role can opt a specific selected repository into
-- this pilot. Every worker effect still verifies the provider installation live.
CREATE OR REPLACE FUNCTION zasp_code_cloud.github_set_check_binding(o text,w text,e text,i text,rid text,
 read_app bigint,read_install bigint,checks_app bigint,checks_install bigint,branches text[],budget_receipt text,enabled_value boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $register$
DECLARE repo record; app bigint; lockfile text;
BEGIN
 IF session_user<>'zasp_operator' OR NOT EXISTS(SELECT FROM pg_catalog.pg_database WHERE datname=current_database() AND datdba=session_user::regrole)
 THEN RAISE insufficient_privilege; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('/',o,w,e,i,rid),0));
 IF enabled_value IS FALSE THEN
  UPDATE zasp_code_cloud.github_check_bindings b SET enabled=false,generation=generation+1,updated_at=clock_timestamp()
  WHERE (b.organization_id,b.workspace_id,b.environment_id,b.integration_id,b.repository_id)=(o,w,e,i,rid) AND b.enabled;
  RETURN FOUND;
 END IF;
 IF enabled_value IS DISTINCT FROM true OR NOT coalesce(read_app BETWEEN 1 AND 9007199254740991 AND read_install BETWEEN 1 AND 9007199254740991
  AND checks_app BETWEEN 1 AND 9007199254740991 AND checks_install BETWEEN 1 AND 9007199254740991,false) OR branches IS NULL OR cardinality(branches)>16
  OR (cardinality(branches)>0)<>(budget_receipt IS NOT NULL) OR (budget_receipt IS NOT NULL AND NOT public.zasp_valid_product_id(budget_receipt))
  OR EXISTS(SELECT FROM unnest(branches) b WHERE NOT zasp_code_cloud.github_check_valid_branch(b)) THEN RETURN false; END IF;
 SELECT * INTO repo FROM zasp_code_cloud.github_repositories(o,w,e,i) r WHERE r.id=rid AND r.active;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT substring(c.metadata->>'app_id' FROM '^([0-9]{1,16})$')::bigint INTO app FROM public.zasp_connector_credentials c
 WHERE (c.organization_id,c.workspace_id,c.environment_id,c.integration_id,c.id)=(o,w,e,i,repo.credential_id);
 SELECT a.lockfile_path INTO lockfile FROM zasp_code_cloud.github_assessments a JOIN zasp_code_cloud.github_selections s
 ON a.organization_id=s.organization_id AND a.workspace_id=s.workspace_id AND a.environment_id=s.environment_id AND a.integration_id=s.integration_id AND a.repository_id=s.repository_id
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.integration_id,a.repository_id,a.status)=(o,w,e,i,rid,'complete') AND s.enabled
  AND a.credential_id=repo.credential_id ORDER BY a.finished_at DESC,a.id LIMIT 1;
 IF app IS NULL OR app IN(read_app,checks_app) OR lockfile IS NULL THEN RETURN false; END IF;
 IF EXISTS(SELECT FROM zasp_code_cloud.github_check_bindings b WHERE (b.organization_id,b.workspace_id,b.environment_id,b.integration_id,b.repository_id)=(o,w,e,i,rid)
  AND b.checks_app_id<>checks_app) THEN RETURN false; END IF;
 SELECT coalesce(array_agg(DISTINCT value ORDER BY value),ARRAY[]::text[]) INTO branches FROM unnest(branches) b(value);
 INSERT INTO zasp_code_cloud.github_check_bindings AS b (organization_id,workspace_id,environment_id,integration_id,repository_id,provider_repository_id,
  owner_id,discovery_app_id,read_app_id,read_installation_id,checks_app_id,checks_installation_id,required_branches,required_budget_receipt,lockfile_path,enabled)
 VALUES(o,w,e,i,rid,repo.native_id,repo.owner_id,app,read_app,read_install,checks_app,checks_install,branches,budget_receipt,lockfile,true)
 ON CONFLICT(organization_id,workspace_id,environment_id,integration_id,repository_id) DO UPDATE SET
  provider_repository_id=excluded.provider_repository_id,owner_id=excluded.owner_id,discovery_app_id=excluded.discovery_app_id,
  read_app_id=excluded.read_app_id,read_installation_id=excluded.read_installation_id,checks_app_id=excluded.checks_app_id,
  checks_installation_id=excluded.checks_installation_id,required_branches=excluded.required_branches,required_budget_receipt=excluded.required_budget_receipt,lockfile_path=excluded.lockfile_path,
  enabled=true,generation=b.generation+1,updated_at=clock_timestamp()
 WHERE (b.provider_repository_id,b.owner_id,b.discovery_app_id,b.read_app_id,b.read_installation_id,b.checks_app_id,b.checks_installation_id,b.required_branches,b.required_budget_receipt,b.lockfile_path,b.enabled)
  IS DISTINCT FROM (excluded.provider_repository_id,excluded.owner_id,excluded.discovery_app_id,excluded.read_app_id,excluded.read_installation_id,excluded.checks_app_id,excluded.checks_installation_id,excluded.required_branches,excluded.required_budget_receipt,excluded.lockfile_path,true);
 RETURN true;
END $register$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_check_binding_valid(b zasp_code_cloud.github_check_bindings) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $active$
 SELECT b.enabled AND EXISTS(SELECT FROM public.zasp_integrations i
  WHERE (i.organization_id,i.workspace_id,i.environment_id,i.id,i.kind,i.state)=
   (b.organization_id,b.workspace_id,b.environment_id,b.integration_id,'github','active'))
  AND EXISTS(SELECT FROM zasp_code_cloud.github_repositories(b.organization_id,b.workspace_id,b.environment_id,b.integration_id) r
 JOIN zasp_code_cloud.github_selections s ON s.organization_id=b.organization_id AND s.workspace_id=b.workspace_id AND s.environment_id=b.environment_id AND s.integration_id=b.integration_id AND s.repository_id=r.id
 JOIN public.zasp_connector_credentials c ON c.organization_id=b.organization_id AND c.workspace_id=b.workspace_id AND c.environment_id=b.environment_id AND c.id=r.credential_id
 WHERE r.id=b.repository_id AND r.native_id=b.provider_repository_id AND r.owner_id=b.owner_id AND r.active AND s.enabled AND c.metadata->>'app_id'=b.discovery_app_id::text)
$active$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.record_github_check_delivery(app bigint,installation bigint,owner_value bigint,repo_value bigint,
 event_id uuid,digest_value text,number_value bigint,head_value text,branch_value text,observed timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $delivery$
DECLARE b zasp_code_cloud.github_check_bindings%ROWTYPE;
BEGIN
 IF event_id IS NULL OR digest_value IS NULL OR digest_value!~'^[0-9a-f]{64}$' OR head_value IS NULL OR head_value!~'^[0-9a-f]{40}$'
  OR NOT zasp_code_cloud.github_check_valid_branch(branch_value) OR number_value IS NULL OR number_value NOT BETWEEN 1 AND 9007199254740991
  OR observed IS NULL OR observed<clock_timestamp()-interval '15 minutes' OR observed>clock_timestamp()+interval '1 minute' THEN RETURN false; END IF;
 SELECT * INTO b FROM zasp_code_cloud.github_check_bindings x WHERE (x.read_app_id,x.read_installation_id,x.owner_id,x.provider_repository_id,x.enabled)=(app,installation,owner_value,repo_value,true) FOR SHARE;
 IF NOT FOUND OR NOT zasp_code_cloud.github_check_binding_valid(b) THEN RETURN false; END IF;
 INSERT INTO zasp_code_cloud.github_check_deliveries(app_id,body_digest,delivery_id) VALUES(app,digest_value,event_id) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN false; END IF;
 INSERT INTO zasp_code_cloud.github_check_jobs AS j (organization_id,workspace_id,environment_id,integration_id,repository_id,head_sha,pull_number,base_branch,generation,state,observed_at)
 VALUES(b.organization_id,b.workspace_id,b.environment_id,b.integration_id,b.repository_id,head_value,number_value,branch_value,b.generation,'queued',observed)
 ON CONFLICT(organization_id,workspace_id,environment_id,integration_id,repository_id,head_sha) DO UPDATE SET
  pull_number=excluded.pull_number,base_branch=excluded.base_branch,generation=excluded.generation,state='queued',observed_at=excluded.observed_at,
  available_at=clock_timestamp(),attempt=0,lease=NULL,lease_expires_at=NULL,base_sha=NULL,advisory_run=NULL,required_run=NULL,
  advisory_conclusion=NULL,required_conclusion=NULL,enforcement=NULL,reason=NULL,assessed_at=NULL
 WHERE excluded.observed_at>j.observed_at AND j.pull_number=excluded.pull_number;
 RETURN true;
END $delivery$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_claim_check(token uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $claim$
DECLARE j zasp_code_cloud.github_check_jobs%ROWTYPE; b zasp_code_cloud.github_check_bindings%ROWTYPE; repo record;
BEGIN
 IF token IS NULL THEN RETURN 'null'; END IF;
 SELECT * INTO j FROM zasp_code_cloud.github_check_jobs x WHERE
  x.state='queued' AND x.available_at<=clock_timestamp() OR x.state='running' AND x.lease_expires_at<=clock_timestamp()
 ORDER BY x.available_at,x.observed_at,x.head_sha FOR UPDATE SKIP LOCKED LIMIT 1;
 IF NOT FOUND THEN RETURN 'null'; END IF;
 SELECT * INTO b FROM zasp_code_cloud.github_check_bindings x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.generation)=
 (j.organization_id,j.workspace_id,j.environment_id,j.integration_id,j.repository_id,j.generation);
 IF NOT FOUND OR NOT zasp_code_cloud.github_check_binding_valid(b) OR j.attempt>=4 THEN
  UPDATE zasp_code_cloud.github_check_jobs x SET state='unavailable',lease=NULL,lease_expires_at=NULL,reason='repository_access_unverified',assessed_at=clock_timestamp()
  WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha)=(j.organization_id,j.workspace_id,j.environment_id,j.integration_id,j.repository_id,j.head_sha);
  RETURN 'null';
 END IF;
 SELECT * INTO STRICT repo FROM zasp_code_cloud.github_repositories(j.organization_id,j.workspace_id,j.environment_id,j.integration_id) r WHERE r.id=j.repository_id;
 UPDATE zasp_code_cloud.github_check_jobs x SET state='running',attempt=attempt+1,lease=token,lease_expires_at=clock_timestamp()+interval '3 minutes'
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha)=(j.organization_id,j.workspace_id,j.environment_id,j.integration_id,j.repository_id,j.head_sha) RETURNING * INTO j;
 RETURN jsonb_build_object('organization_id',j.organization_id,'workspace_id',j.workspace_id,'environment_id',j.environment_id,'integration_id',j.integration_id,'repository_id',j.repository_id,
  'provider_repository_id',b.provider_repository_id,'owner_id',b.owner_id,'owner',repo.owner_login,'repository',repo.repository,'discovery_app_id',b.discovery_app_id,
  'read_app_id',b.read_app_id,'read_installation_id',b.read_installation_id,'checks_app_id',b.checks_app_id,'checks_installation_id',b.checks_installation_id,
  'generation',b.generation,'lockfile_path',b.lockfile_path,'required_branches',b.required_branches,'pull_number',j.pull_number,'head_sha',j.head_sha,'base_branch',j.base_branch,'lease_expires_at',j.lease_expires_at);
END $claim$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_current_check(o text,w text,e text,i text,rid text,head text,token uuid,cap text) RETURNS jsonb
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $current$
 SELECT to_jsonb(EXISTS(SELECT FROM zasp_code_cloud.github_check_jobs j JOIN zasp_code_cloud.github_check_bindings b
 ON j.organization_id=b.organization_id AND j.workspace_id=b.workspace_id AND j.environment_id=b.environment_id AND j.integration_id=b.integration_id AND j.repository_id=b.repository_id AND j.generation=b.generation
 WHERE (j.organization_id,j.workspace_id,j.environment_id,j.integration_id,j.repository_id,j.head_sha,j.lease,j.state)=(o,w,e,i,rid,head,token,'running')
 AND j.lease_expires_at>clock_timestamp() AND zasp_code_cloud.github_check_binding_valid(b)
 AND (cap IN('pull_read','checks_write') OR cap='rules_read' AND j.base_branch=ANY(b.required_branches))))
$current$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_journal_check(o text,w text,e text,i text,rid text,head text,token uuid,
 number_value bigint,branch_value text,external_value text,name_value text,claim_value boolean) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $journal$
DECLARE j zasp_code_cloud.github_check_jobs%ROWTYPE; b zasp_code_cloud.github_check_bindings%ROWTYPE; prior zasp_code_cloud.github_check_journal%ROWTYPE; boundary bytea:=decode('00','hex');
BEGIN
 IF claim_value IS NULL OR NOT coalesce(zasp_code_cloud.github_current_check(o,w,e,i,rid,head,token,'checks_write')='true',false) THEN RETURN 'false'; END IF;
 SELECT * INTO j FROM zasp_code_cloud.github_check_jobs x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha,x.lease,x.state)=(o,w,e,i,rid,head,token,'running') FOR UPDATE;
 IF NOT FOUND OR j.pull_number IS DISTINCT FROM number_value OR j.base_branch IS DISTINCT FROM branch_value THEN RETURN 'false'; END IF;
 SELECT * INTO b FROM zasp_code_cloud.github_check_bindings x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.generation)=(o,w,e,i,rid,j.generation) FOR SHARE;
 IF NOT FOUND OR NOT zasp_code_cloud.github_check_binding_valid(b) OR j.lease_expires_at<=clock_timestamp()
  OR NOT coalesce(name_value='Zasp advisory' OR (branch_value=ANY(b.required_branches) AND name_value=zasp_code_cloud.github_required_check_name(branch_value)),false)
  OR external_value IS DISTINCT FROM 'zasp-pr-advisory-v1:'||encode(sha256(convert_to('zasp-pr-advisory-v1','UTF8')||boundary||convert_to(o,'UTF8')||boundary||convert_to(w,'UTF8')||boundary||convert_to(e,'UTF8')||boundary||convert_to(b.provider_repository_id::text,'UTF8')||boundary||convert_to(head,'UTF8')||boundary||convert_to(name_value,'UTF8')),'hex') THEN RETURN 'false'; END IF;
 INSERT INTO zasp_code_cloud.github_check_journal(organization_id,workspace_id,environment_id,integration_id,repository_id,head_sha,check_name,external_id,pull_number,base_branch)
 VALUES(o,w,e,i,rid,head,name_value,external_value,number_value,branch_value) ON CONFLICT DO NOTHING;
 SELECT * INTO prior FROM zasp_code_cloud.github_check_journal x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha,x.check_name)=(o,w,e,i,rid,head,name_value) FOR UPDATE;
 IF NOT FOUND OR (prior.pull_number,prior.external_id) IS DISTINCT FROM (number_value,external_value) THEN RETURN 'false'; END IF;
 IF prior.base_branch IS DISTINCT FROM branch_value THEN
  IF name_value<>'Zasp advisory' THEN RETURN 'false'; END IF;
  UPDATE zasp_code_cloud.github_check_journal x SET base_branch=branch_value
  WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha,x.check_name)=(o,w,e,i,rid,head,name_value);
 END IF;
 IF NOT claim_value THEN RETURN 'true'; END IF;
 IF prior.create_claimed_at IS NOT NULL THEN RETURN 'false'; END IF;
 UPDATE zasp_code_cloud.github_check_journal x SET create_claimed_at=clock_timestamp() WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha,x.check_name)=(o,w,e,i,rid,head,name_value);
 RETURN 'true';
END $journal$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_finish_check(o text,w text,e text,i text,rid text,head text,token uuid,
 base_value text,enforcement_value text,advisory_value bigint,advisory_result text,required_value bigint,required_result text,reason_value text,retry_value boolean) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $finish$
DECLARE j zasp_code_cloud.github_check_jobs%ROWTYPE; b zasp_code_cloud.github_check_bindings%ROWTYPE;
BEGIN
 SELECT * INTO j FROM zasp_code_cloud.github_check_jobs x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha,x.lease,x.state)=(o,w,e,i,rid,head,token,'running') FOR UPDATE;
 IF NOT FOUND OR j.lease_expires_at<=clock_timestamp() OR retry_value IS NULL THEN RETURN 'false'; END IF;
 SELECT * INTO b FROM zasp_code_cloud.github_check_bindings x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.generation)=(o,w,e,i,rid,j.generation) FOR SHARE;
 IF NOT FOUND OR NOT zasp_code_cloud.github_check_binding_valid(b) THEN
  base_value:=NULL; enforcement_value:='unverified'; advisory_value:=NULL; advisory_result:=NULL; required_value:=NULL; required_result:=NULL;
  reason_value:='repository_access_unverified'; retry_value:=false;
 END IF;
 IF enforcement_value IS NULL OR enforcement_value NOT IN('advisory','required','disabled','unverified')
  OR enforcement_value IN('required','disabled') AND NOT coalesce(j.base_branch=ANY(b.required_branches),false)
  OR (base_value IS NOT NULL AND base_value!~'^[0-9a-f]{40}$') OR (advisory_value IS NULL)<>(advisory_result IS NULL) OR (required_value IS NULL)<>(required_result IS NULL)
  OR advisory_value IS NOT NULL AND (advisory_value NOT BETWEEN 1 AND 9007199254740991 OR advisory_result NOT IN('success','neutral') OR base_value IS NULL)
  OR required_value IS NOT NULL AND (required_value NOT BETWEEN 1 AND 9007199254740991 OR required_result NOT IN('success','failure','action_required') OR enforcement_value<>'required' OR base_value IS NULL)
  OR retry_value AND reason_value IS DISTINCT FROM 'publication_pending' THEN RETURN 'false'; END IF;
 IF advisory_value IS NOT NULL AND NOT EXISTS(SELECT FROM zasp_code_cloud.github_check_journal x
  WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha,x.check_name,x.pull_number,x.base_branch)
   =(o,w,e,i,rid,head,'Zasp advisory',j.pull_number,j.base_branch))
 OR required_value IS NOT NULL AND NOT EXISTS(SELECT FROM zasp_code_cloud.github_check_journal x
  WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha,x.check_name,x.pull_number,x.base_branch)
   =(o,w,e,i,rid,head,zasp_code_cloud.github_required_check_name(j.base_branch),j.pull_number,j.base_branch)) THEN RETURN 'false'; END IF;
 UPDATE zasp_code_cloud.github_check_jobs x SET lease=NULL,lease_expires_at=NULL,base_sha=base_value,
  state=CASE WHEN retry_value AND j.attempt<4 THEN 'queued' WHEN reason_value='repository_access_unverified' THEN 'unavailable'
   WHEN reason_value IS NULL AND advisory_value IS NOT NULL THEN 'complete' ELSE 'partial' END,
  available_at=CASE WHEN retry_value THEN clock_timestamp()+make_interval(secs=>j.attempt*5) ELSE x.available_at END,
  enforcement=enforcement_value,advisory_run=advisory_value,advisory_conclusion=advisory_result,
  required_run=required_value,required_conclusion=required_result,reason=reason_value,assessed_at=clock_timestamp()
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.head_sha)=(o,w,e,i,rid,head);
 RETURN 'true';
END $finish$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.github_check_repository_summary(o text,w text,e text,i text,rid text) RETURNS jsonb
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,public AS $coverage$
DECLARE b zasp_code_cloud.github_check_bindings%ROWTYPE; current_job zasp_code_cloud.github_check_jobs%ROWTYPE; active boolean;
BEGIN
 SELECT * INTO b FROM zasp_code_cloud.github_check_bindings x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id)=(o,w,e,i,rid);
 IF NOT FOUND THEN RETURN NULL; END IF;
 active:=zasp_code_cloud.github_check_binding_valid(b);
 SELECT * INTO current_job FROM zasp_code_cloud.github_check_jobs x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.generation)=(o,w,e,i,rid,b.generation)
 ORDER BY x.observed_at DESC,x.head_sha LIMIT 1;
 RETURN jsonb_strip_nulls(jsonb_build_object('state',CASE WHEN NOT b.enabled THEN 'disabled' WHEN NOT active THEN 'unavailable' ELSE coalesce(current_job.state,'waiting') END,
  'head_sha',CASE WHEN active THEN current_job.head_sha END,
  'advisory_run_id',CASE WHEN active THEN current_job.advisory_run END,
  'reason',CASE WHEN NOT active AND b.enabled THEN 'repository_access_unverified' WHEN active THEN current_job.reason END,
  'required_branches',coalesce((SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object('branch',name,'check_name',zasp_code_cloud.github_required_check_name(name),
   'status',CASE WHEN NOT b.enabled THEN 'disabled' WHEN active AND recent.assessed_at>statement_timestamp()-interval '15 minutes' AND recent.enforcement IN ('required','disabled','unverified') THEN recent.enforcement ELSE 'unverified' END,
   'checked_at',CASE WHEN active AND recent.assessed_at>statement_timestamp()-interval '15 minutes' THEN recent.assessed_at END,
   'check_run_id',CASE WHEN active AND recent.assessed_at>statement_timestamp()-interval '15 minutes' AND recent.enforcement='required' THEN recent.required_run END)) ORDER BY name)
  FROM unnest(b.required_branches) branches(name) LEFT JOIN LATERAL (
   SELECT x.assessed_at,x.enforcement,x.required_run FROM zasp_code_cloud.github_check_jobs x
   WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.repository_id,x.generation,x.base_branch)=(o,w,e,i,rid,b.generation,name) AND x.assessed_at IS NOT NULL
   ORDER BY x.observed_at DESC,x.head_sha LIMIT 1) recent ON true),'[]'::jsonb)));
END $coverage$;

DO $checks_functions$
DECLARE f text;
BEGIN
 FOREACH f IN ARRAY ARRAY[
  'zasp_code_cloud.github_check_valid_branch(text)','zasp_code_cloud.github_required_check_name(text)',
  'zasp_code_cloud.github_check_binding_valid(zasp_code_cloud.github_check_bindings)','zasp_code_cloud.record_github_check_delivery(bigint,bigint,bigint,bigint,uuid,text,bigint,text,text,timestamptz)',
  'zasp_code_cloud.github_claim_check(uuid)','zasp_code_cloud.github_current_check(text,text,text,text,text,text,uuid,text)',
  'zasp_code_cloud.github_journal_check(text,text,text,text,text,text,uuid,bigint,text,text,text,boolean)',
  'zasp_code_cloud.github_finish_check(text,text,text,text,text,text,uuid,text,text,bigint,text,bigint,text,text,boolean)',
  'zasp_code_cloud.github_check_repository_summary(text,text,text,text,text)',
  'zasp_code_cloud.github_set_check_binding(text,text,text,text,text,bigint,bigint,bigint,bigint,text[],text,boolean)'] LOOP
  EXECUTE format('ALTER FUNCTION %s OWNER TO zasp_discovery_authority',f);
  EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',f);
 END LOOP;
END $checks_functions$;
GRANT EXECUTE ON FUNCTION zasp_code_cloud.record_github_check_delivery(bigint,bigint,bigint,bigint,uuid,text,bigint,text,text,timestamptz) TO zasp_discovery_api;
GRANT EXECUTE ON FUNCTION zasp_code_cloud.github_claim_check(uuid),zasp_code_cloud.github_current_check(text,text,text,text,text,text,uuid,text),
 zasp_code_cloud.github_journal_check(text,text,text,text,text,text,uuid,bigint,text,text,text,boolean),
 zasp_code_cloud.github_finish_check(text,text,text,text,text,text,uuid,text,text,bigint,text,bigint,text,text,boolean) TO zasp_discovery_worker;
