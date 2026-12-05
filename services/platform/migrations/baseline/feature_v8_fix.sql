CREATE TABLE IF NOT EXISTS zasp_code_cloud.fix_proposals (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 finding_id text NOT NULL,
 proposal_id text NOT NULL CHECK (public.zasp_valid_product_id(proposal_id)),
 version bigint NOT NULL CHECK (version BETWEEN 1 AND 1000000),
 category text NOT NULL CHECK (category IN ('dependencies','code','containers','cloud')),
 body jsonb NOT NULL CHECK (jsonb_typeof(body)='object' AND octet_length(body::text)<=20000),
 reviewer_id text CHECK (reviewer_id IS NULL OR public.zasp_valid_product_id(reviewer_id)),
 PRIMARY KEY (organization_id,workspace_id,environment_id,finding_id,proposal_id),
 FOREIGN KEY (organization_id,workspace_id,environment_id,finding_id)
  REFERENCES zasp_code_cloud.finding_groups (organization_id,workspace_id,environment_id,finding_id) ON DELETE RESTRICT,
 CHECK (coalesce(body->>'id'=proposal_id AND body->>'finding_id'=finding_id AND body->>'version'=version::text AND body->>'category'=category,false))
);
ALTER TABLE zasp_code_cloud.fix_proposals OWNER TO zasp_discovery_authority;
REVOKE ALL ON TABLE zasp_code_cloud.fix_proposals FROM PUBLIC;
ALTER TABLE zasp_code_cloud.fix_proposals ADD COLUMN IF NOT EXISTS producer_assessment_id text;
DO $fix_assessment_fk$
BEGIN
 IF NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid='zasp_code_cloud.fix_proposals'::regclass AND conname='fix_proposal_assessment') THEN
  ALTER TABLE zasp_code_cloud.fix_proposals ADD CONSTRAINT fix_proposal_assessment
   FOREIGN KEY (organization_id,workspace_id,environment_id,producer_assessment_id)
   REFERENCES zasp_code_cloud.github_assessments(organization_id,workspace_id,environment_id,id) ON DELETE RESTRICT;
 END IF;
END $fix_assessment_fk$;

-- Published only by a completed read-back of the separate GitHub Fix grant.
-- Discovery grants and API callers have no table privileges.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.fix_writer_bindings (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 repository_id text NOT NULL CHECK (public.zasp_valid_product_id(repository_id)),
 installation_id bigint NOT NULL CHECK (installation_id>0),
 github_repository_id bigint NOT NULL CHECK (github_repository_id>0),
 generation bigint NOT NULL CHECK (generation>0),
 revision text NOT NULL CHECK (revision ~ '^[0-9a-f]{40}$'),
 active boolean NOT NULL,
 observed_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY (organization_id,workspace_id,environment_id,repository_id),
 CHECK (expires_at>observed_at AND expires_at<=observed_at+interval '1 hour')
);
ALTER TABLE zasp_code_cloud.fix_writer_bindings OWNER TO zasp_discovery_authority;
REVOKE ALL ON TABLE zasp_code_cloud.fix_writer_bindings FROM PUBLIC;
DO $fix_binding_fk$
BEGIN
 IF NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid='zasp_code_cloud.fix_writer_bindings'::regclass AND conname='fix_writer_binding_repository') THEN
  ALTER TABLE zasp_code_cloud.fix_writer_bindings ADD CONSTRAINT fix_writer_binding_repository
   FOREIGN KEY (organization_id,workspace_id,environment_id,repository_id)
   REFERENCES public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id) ON DELETE RESTRICT;
 END IF;
END $fix_binding_fk$;

CREATE TABLE IF NOT EXISTS zasp_code_cloud.fix_attempts (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 finding_id text NOT NULL,
 proposal_id text NOT NULL,
 attempt_id text NOT NULL CHECK (public.zasp_valid_product_id(attempt_id)),
 actor_id text NOT NULL CHECK (public.zasp_valid_product_id(actor_id)),
 reviewer_id text CHECK (reviewer_id IS NULL OR public.zasp_valid_product_id(reviewer_id)),
 proposal_version bigint NOT NULL CHECK (proposal_version BETWEEN 1 AND 1000000),
 version bigint NOT NULL DEFAULT 1 CHECK (version BETWEEN 1 AND 1000000),
 revision text NOT NULL CHECK (revision ~ '^([0-9a-f]{40}|sha256:[0-9a-f]{64})$'),
 selection jsonb NOT NULL CHECK (jsonb_typeof(selection)='object' AND octet_length(selection::text)<=1600),
 preview jsonb NOT NULL CHECK (jsonb_typeof(preview)='object' AND octet_length(preview::text)<=24000),
 state text NOT NULL CHECK (state IN ('queued','awaiting_owner','changes_requested','approved','draft_opened','failed')),
 writer_generation bigint CHECK (writer_generation IS NULL OR writer_generation>0),
 delivery_lease text CHECK (delivery_lease IS NULL OR public.zasp_valid_product_id(delivery_lease)),
 delivery_deadline timestamptz,
 external_receipt text CHECK (external_receipt IS NULL OR length(external_receipt) BETWEEN 1 AND 256),
 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY (organization_id,workspace_id,environment_id,attempt_id),
 UNIQUE (organization_id,workspace_id,environment_id,finding_id,proposal_id,proposal_version,selection),
 FOREIGN KEY (organization_id,workspace_id,environment_id,finding_id,proposal_id)
  REFERENCES zasp_code_cloud.fix_proposals (organization_id,workspace_id,environment_id,finding_id,proposal_id) ON DELETE RESTRICT,
 CHECK ((delivery_lease IS NULL)=(delivery_deadline IS NULL)),
 CHECK (delivery_lease IS NULL OR (state='queued' AND writer_generation IS NOT NULL))
);
ALTER TABLE zasp_code_cloud.fix_attempts OWNER TO zasp_discovery_authority;
REVOKE ALL ON TABLE zasp_code_cloud.fix_attempts FROM PUBLIC;

CREATE TABLE IF NOT EXISTS zasp_code_cloud.fix_request_keys (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 actor_id text NOT NULL,
 request_key text NOT NULL CHECK (request_key ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$'),
 attempt_id text NOT NULL,
 PRIMARY KEY (organization_id,workspace_id,environment_id,actor_id,request_key),
 FOREIGN KEY (organization_id,workspace_id,environment_id,attempt_id)
  REFERENCES zasp_code_cloud.fix_attempts (organization_id,workspace_id,environment_id,attempt_id) ON DELETE RESTRICT
);
ALTER TABLE zasp_code_cloud.fix_request_keys OWNER TO zasp_discovery_authority;
REVOKE ALL ON TABLE zasp_code_cloud.fix_request_keys FROM PUBLIC;

CREATE TABLE IF NOT EXISTS zasp_code_cloud.fix_review_events (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 attempt_id text NOT NULL,
 version bigint NOT NULL CHECK (version>1),
 actor_id text NOT NULL CHECK (public.zasp_valid_product_id(actor_id)),
 request_key text NOT NULL CHECK (request_key ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$'),
 decision text NOT NULL CHECK (decision IN ('request_changes','resubmit','approve')),
 reason text NOT NULL CHECK (length(reason) >= 1 AND length(reason) <= 512 AND reason !~ '[[:cntrl:]]'),
 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY (organization_id,workspace_id,environment_id,attempt_id,version),
 UNIQUE (organization_id,workspace_id,environment_id,actor_id,request_key),
 FOREIGN KEY (organization_id,workspace_id,environment_id,attempt_id)
  REFERENCES zasp_code_cloud.fix_attempts (organization_id,workspace_id,environment_id,attempt_id) ON DELETE RESTRICT
);
ALTER TABLE zasp_code_cloud.fix_review_events OWNER TO zasp_discovery_authority;
REVOKE ALL ON TABLE zasp_code_cloud.fix_review_events FROM PUBLIC;
ALTER TABLE zasp_code_cloud.fix_review_events ADD COLUMN IF NOT EXISTS amendment jsonb;
ALTER TABLE zasp_code_cloud.fix_review_events ADD COLUMN IF NOT EXISTS reviewed_plan_version bigint;
-- Review events cannot be rewritten. The scoped source-retention purge may remove them.
CREATE OR REPLACE TRIGGER immutable_fix_review_events BEFORE UPDATE OR TRUNCATE ON zasp_code_cloud.fix_review_events
 FOR EACH STATEMENT EXECUTE FUNCTION zasp_temporal67.immutable();

DO $fix_ownership$
DECLARE relation_name text;
BEGIN
 FOREACH relation_name IN ARRAY ARRAY['fix_proposals','fix_writer_bindings','fix_attempts','fix_request_keys','fix_review_events'] LOOP
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I ENABLE ROW LEVEL SECURITY',relation_name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I FORCE ROW LEVEL SECURITY',relation_name);
  IF NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='zasp_code_cloud' AND tablename=relation_name AND policyname='authority') THEN
   EXECUTE format('CREATE POLICY authority ON zasp_code_cloud.%I TO zasp_discovery_authority USING (true) WITH CHECK (true)',relation_name);
  END IF;
 END LOOP;
END $fix_ownership$;

-- A complete native scan can propose the reviewed removal of a standalone
-- TLS peer-verification override. The producer never sends source snippets
-- other than that exact field and keeps all eligible locations in one proposal.
CREATE OR REPLACE FUNCTION zasp_code_cloud.github_native_fix_proposals(o text,w text,e text,j text,r text,
 revision_value text,receipt jsonb,observations jsonb) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $function$
DECLARE candidate record; proposal_id text; proposal_body jsonb;
BEGIN
 IF NOT coalesce(receipt#>>'{native_assessment,rule_pack}'='zasp-native-rules-1'
   AND receipt#>>'{native_assessment,code,engine}'='opengrep'
   AND receipt#>>'{native_assessment,code,version}'='2.1.0'
   AND receipt#>>'{native_assessment,code,coverage}'='complete'
   AND jsonb_typeof(receipt#>'{native_assessment,occurrences}')='array',false) THEN RETURN; END IF;
 FOR candidate IN
  WITH supplied AS MATERIALIZED (
   SELECT value->>'observation_key' observation_key,value->>'location' location,value->'fix_edit' edit
   FROM jsonb_array_elements(observations) AS observation(value)
   WHERE value->>'finding_type'='code' AND value->>'rule'='zasp.go.tls-peer-validation-disabled'
    AND value ? 'fix_edit'
  ), qualified AS (
   SELECT c.finding_id,c.occurrence_id,s.edit
   FROM supplied s JOIN zasp_code_cloud.finding_occurrences c
    ON (c.organization_id,c.workspace_id,c.environment_id,c.subject_kind,c.subject_id,c.surface,c.location,c.revision,c.evidence_id,c.observation_key)
      =(o,w,e,'tool',r,'repository',s.location,revision_value,j,s.observation_key)
   WHERE jsonb_typeof(s.edit)='object' AND octet_length(s.edit::text)<=1200
    AND s.edit-ARRAY['path','start_line','before_digest','before','after']='{}'::jsonb
    AND s.edit->>'path'=split_part(s.location,':',1) AND s.edit->>'path'~'[.]go$'
    AND exists(SELECT FROM jsonb_array_elements(receipt#>'{native_assessment,occurrences}') AS scanner(match)
      WHERE match->>'rule'='zasp.go.tls-peer-validation-disabled' AND match->>'engine'='opengrep' AND match->>'engine_version'='2.1.0'
       AND match->>'applicability'='source_only' AND match->>'path'=s.edit->>'path' AND match->>'line'=split_part(s.location,':',2))
    AND s.edit->>'before_digest'~'^sha256:[0-9a-f]{64}$' AND jsonb_typeof(s.edit->'start_line')='number' AND s.edit->>'start_line'~'^[1-9][0-9]{0,5}$'
    AND s.edit->'after'='[]'::jsonb AND s.edit->'before'=jsonb_build_array(s.edit#>>'{before,0}')
    AND btrim(s.edit#>>'{before,0}',E' \t')='InsecureSkipVerify: true,'
  )
  SELECT q.finding_id,jsonb_agg(jsonb_build_object('occurrence_id',q.occurrence_id,'edits',jsonb_build_array(q.edit)) ORDER BY q.occurrence_id) targets
  FROM qualified q GROUP BY q.finding_id
  HAVING count(*) BETWEEN 1 AND 32 AND count(*)=count(DISTINCT q.occurrence_id)
 LOOP
  proposal_id:=public.zasp_discovery_canonical_id(o,w,e,'github_native_fix',concat_ws(chr(31),r,candidate.finding_id,revision_value,encode(public.digest(candidate.targets::text,'sha256'),'hex')));
  proposal_body:=jsonb_build_object('id',proposal_id,'finding_id',candidate.finding_id,'category','code','version',1,'confidence','moderate',
   'reason','Restore standard TLS peer verification at selected locations',
   'source',jsonb_build_object('source',jsonb_build_object('repository_id',r,'revision',revision_value),
    'targets',candidate.targets,'validation','Confirm the selected Go files preserve required TLS trust and review normal CI and a same-revision rescan.'));
  INSERT INTO zasp_code_cloud.fix_proposals AS prior(organization_id,workspace_id,environment_id,finding_id,proposal_id,version,category,body,producer_assessment_id)
  VALUES(o,w,e,candidate.finding_id,proposal_id,1,'code',proposal_body,j)
  ON CONFLICT ON CONSTRAINT fix_proposals_pkey DO UPDATE SET producer_assessment_id=excluded.producer_assessment_id
  WHERE prior.body=excluded.body AND prior.producer_assessment_id IS NOT NULL;
 END LOOP;
END $function$;
ALTER FUNCTION zasp_code_cloud.github_native_fix_proposals(text,text,text,text,text,text,jsonb,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.github_native_fix_proposals(text,text,text,text,text,text,jsonb,jsonb) FROM PUBLIC;

-- Called only inside the current assessment worker lease and finding
-- publication transaction. Provider patches are scoped to an occurrence that
-- survived the observation's own chronology and scope checks.
CREATE OR REPLACE FUNCTION zasp_code_cloud.github_assessment_fix_proposals(o text,w text,e text,j text,r text,
 revision_value text,lock_path text,receipt jsonb,observations jsonb) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $function$
DECLARE observed jsonb; patch jsonb; dependency jsonb; edits jsonb; occurrence_id text; finding_id text;
 proposal_id text; proposal_body jsonb; manifest_path text:=regexp_replace(lock_path,'package-lock[.]json$','package.json');
BEGIN
 PERFORM zasp_code_cloud.github_native_fix_proposals(o,w,e,j,r,revision_value,receipt,observations);
 IF NOT coalesce(receipt->>'npm_coverage'='complete' AND receipt->>'advisory_snapshot'~'^sha256:[0-9a-f]{64}$'
  AND receipt->>'lockfile_digest'~'^sha256:[0-9a-f]{64}$',false) THEN RETURN; END IF;
 FOR observed IN SELECT x FROM jsonb_array_elements(observations) AS row(x)
  WHERE x->>'finding_type'='dependencies' AND x ? 'fix_patch' ORDER BY x->>'observation_key' LIMIT 32 LOOP
  patch:=observed->'fix_patch'; dependency:=patch->'dependency'; edits:=patch->'edits';
  IF NOT coalesce(jsonb_typeof(dependency)='object' AND octet_length(dependency::text)<=768
   AND dependency->>'advisory'=observed->>'rule' AND observed->>'title'='Dependency advisory for '||(dependency->>'package')
   AND dependency->'transitive_changes'='[]'::jsonb AND jsonb_typeof(edits)='array' AND octet_length(edits::text)<=6000,false)
  THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid npm fix evidence'; END IF;
  IF jsonb_array_length(edits)<>5 OR (SELECT count(*) FROM jsonb_array_elements(edits) AS value(edit) WHERE edit->>'path'=manifest_path)<>1
   OR (SELECT count(*) FROM jsonb_array_elements(edits) AS value(edit)
       WHERE edit->>'path'=lock_path AND edit->>'before_digest'=receipt->>'lockfile_digest')<>4
  THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid npm fix scope'; END IF;
  SELECT c.occurrence_id,c.finding_id INTO occurrence_id,finding_id FROM zasp_code_cloud.finding_occurrences c
  WHERE (c.organization_id,c.workspace_id,c.environment_id,c.subject_kind,c.subject_id,c.surface,c.location,c.revision,c.evidence_id,c.observation_key)
   =(o,w,e,'tool',r,'repository',lock_path,revision_value,j,observed->>'observation_key');
  IF NOT FOUND THEN CONTINUE; END IF;
  proposal_id:=public.zasp_discovery_canonical_id(o,w,e,'github_npm_fix',concat_ws(chr(31),r,occurrence_id,revision_value,encode(public.digest(patch::text,'sha256'),'hex')));
  proposal_body:=jsonb_build_object('id',proposal_id,'finding_id',finding_id,'category','dependencies','version',1,'confidence','high',
   'reason','Compatible pinned npm patch for '||(dependency->>'package'),'dependency',dependency,
   'source',jsonb_build_object('source',jsonb_build_object('repository_id',r,'revision',revision_value),
    'targets',jsonb_build_array(jsonb_build_object('occurrence_id',occurrence_id,'edits',edits)),
    'validation','Review the manifest and npm v3 lockfile, then confirm same-revision CI and package rescan.'));
  INSERT INTO zasp_code_cloud.fix_proposals AS prior(organization_id,workspace_id,environment_id,finding_id,proposal_id,version,category,body,producer_assessment_id)
  VALUES(o,w,e,finding_id,proposal_id,1,'dependencies',proposal_body,j)
  ON CONFLICT ON CONSTRAINT fix_proposals_pkey DO UPDATE SET producer_assessment_id=excluded.producer_assessment_id
  WHERE prior.body=excluded.body AND prior.producer_assessment_id IS NOT NULL;
 END LOOP;
END $function$;
ALTER FUNCTION zasp_code_cloud.github_assessment_fix_proposals(text,text,text,text,text,text,text,jsonb,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.github_assessment_fix_proposals(text,text,text,text,text,text,text,jsonb,jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.fix_proposal_current(p zasp_code_cloud.fix_proposals) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $function$
 SELECT p.producer_assessment_id IS NULL OR EXISTS (
  SELECT FROM zasp_code_cloud.github_assessments h
  WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id)=(p.organization_id,p.workspace_id,p.environment_id,p.producer_assessment_id)
   AND CASE p.category
    WHEN 'dependencies' THEN h.receipt->>'npm_coverage'='complete'
    WHEN 'code' THEN h.receipt#>>'{native_assessment,code,coverage}'='complete'
    ELSE false END
   AND zasp_code_cloud.github_scan_valid(h)
   AND NOT EXISTS(SELECT FROM zasp_code_cloud.github_assessments v
    WHERE (v.organization_id,v.workspace_id,v.environment_id,v.integration_id,v.repository_id)=
          (h.organization_id,h.workspace_id,h.environment_id,h.integration_id,h.repository_id)
     AND (p.category='code' OR v.lockfile_path=h.lockfile_path)
     AND (v.requested_at,v.id)>(h.requested_at,h.id)))
$function$;
ALTER FUNCTION zasp_code_cloud.fix_proposal_current(zasp_code_cloud.fix_proposals) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.fix_proposal_current(zasp_code_cloud.fix_proposals) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.fix_occurrences_visible(o text,w text,e text,f text,targets jsonb) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $function$
 SELECT coalesce(jsonb_typeof(targets)='array' AND jsonb_array_length(targets) BETWEEN 1 AND 32 AND NOT EXISTS (
  SELECT FROM jsonb_array_elements_text(targets) AS selected(id)
  WHERE NOT EXISTS (
   SELECT FROM zasp_code_cloud.finding_occurrences c
   WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id,c.occurrence_id)=(o,w,e,f,selected.id)
   AND zasp_code_cloud.occurrence_visible(o,w,e,c.occurrence_id)
  )
 ),false)
$function$;
ALTER FUNCTION zasp_code_cloud.fix_occurrences_visible(text,text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.fix_occurrences_visible(text,text,text,text,jsonb) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.fix_cloud_plan(v zasp_code_cloud.fix_attempts) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $function$
 SELECT (v.preview->'cloud_plan')||coalesce((
  SELECT r.amendment FROM zasp_code_cloud.fix_review_events r
  WHERE (r.organization_id,r.workspace_id,r.environment_id,r.attempt_id)=(v.organization_id,v.workspace_id,v.environment_id,v.attempt_id)
   AND r.amendment IS NOT NULL AND r.version<=v.version
  ORDER BY r.version DESC LIMIT 1
 ),'{}'::jsonb)
$function$;
ALTER FUNCTION zasp_code_cloud.fix_cloud_plan(zasp_code_cloud.fix_attempts) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.fix_cloud_plan(zasp_code_cloud.fix_attempts) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.fix_attempt_value(v zasp_code_cloud.fix_attempts,actor text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $function$
 SELECT jsonb_build_object('id',v.attempt_id,'finding_id',v.finding_id,'proposal_id',v.proposal_id,
  'proposal_version',v.proposal_version,'version',v.version,'actor_id',v.actor_id,'state',v.state,
  'revision',v.revision,'selection',v.selection,'external_receipt',v.external_receipt,
  'verification','pending','created_at',v.created_at,'updated_at',v.updated_at,
  'available_actions',CASE
   WHEN v.state='awaiting_owner' AND actor<>v.actor_id AND actor=v.reviewer_id THEN jsonb_build_array('request_changes','approve')
   WHEN v.state='changes_requested' AND actor=v.actor_id THEN jsonb_build_array('resubmit')
   ELSE '[]'::jsonb END)
  ||CASE WHEN v.preview ? 'cloud_plan' THEN jsonb_build_object('cloud_plan',zasp_code_cloud.fix_cloud_plan(v)) ELSE '{}'::jsonb END
  ||coalesce((SELECT jsonb_build_object('review_feedback',r.reason)
    FROM zasp_code_cloud.fix_review_events r
    WHERE (r.organization_id,r.workspace_id,r.environment_id,r.attempt_id,r.version)=(v.organization_id,v.workspace_id,v.environment_id,v.attempt_id,v.version)
     AND r.decision='request_changes' AND v.state='changes_requested' AND actor IN(v.actor_id,v.reviewer_id)),'{}'::jsonb)
$function$;
ALTER FUNCTION zasp_code_cloud.fix_attempt_value(zasp_code_cloud.fix_attempts,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.fix_attempt_value(zasp_code_cloud.fix_attempts,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_fix_work(o text,w text,e text,actor text,f text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $function$
DECLARE p jsonb; result jsonb;
BEGIN
 p:=zasp_authorization80.product_request(o,w,e,actor,'getFindingFix','view','finding',f,true,false,false,false);
 IF NOT zasp_code_cloud.finding_visible(o,w,e,f) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix finding authority unavailable';END IF;
 WITH visible AS MATERIALIZED (
  SELECT a.proposal_id,a.body,(CASE WHEN a.body ? 'source' THEN a.category<>'cloud' AND EXISTS(
   SELECT FROM zasp_code_cloud.fix_writer_bindings b
   WHERE (b.organization_id,b.workspace_id,b.environment_id,b.repository_id,b.revision)=
    (o,w,e,a.body#>>'{source,source,repository_id}',a.body#>>'{source,source,revision}')
   AND b.active AND b.observed_at<=transaction_timestamp() AND b.expires_at>transaction_timestamp()
  ) AND (a.category<>'containers' OR zasp_code_cloud.container_fix_source_current(o,w,e,f,a.body,transaction_timestamp()))
  ELSE a.reviewer_id IS NOT NULL AND a.reviewer_id<>actor END) AS qualified
  FROM zasp_code_cloud.fix_proposals a
  WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id)=(o,w,e,f)
  AND zasp_code_cloud.fix_proposal_current(a)
  AND zasp_code_cloud.fix_occurrences_visible(o,w,e,f,CASE WHEN a.body ? 'source' THEN (
   SELECT jsonb_agg(t->>'occurrence_id' ORDER BY t->>'occurrence_id') FROM jsonb_array_elements(a.body#>'{source,targets}') entries(t)
  ) ELSE jsonb_build_array(a.body#>>'{cloud,occurrence_id}') END)
  ORDER BY proposal_id LIMIT 32
 )
 SELECT jsonb_build_object(
  'items',COALESCE((SELECT jsonb_agg(body ORDER BY proposal_id) FROM visible),'[]'::jsonb),
  'writable_proposal_ids',COALESCE((SELECT jsonb_agg(proposal_id ORDER BY proposal_id) FROM visible WHERE qualified),'[]'::jsonb),
  'attempts',COALESCE((SELECT jsonb_agg(zasp_code_cloud.fix_attempt_value(row.attempt_row,actor) ORDER BY row.created_at DESC,row.attempt_id) FROM (
    SELECT a AS attempt_row,a.created_at,a.attempt_id FROM zasp_code_cloud.fix_attempts a
    WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id)=(o,w,e,f)
    AND zasp_code_cloud.fix_occurrences_visible(o,w,e,f,a.selection->'occurrence_ids')
    ORDER BY a.created_at DESC,a.attempt_id LIMIT 64
  ) row),'[]'::jsonb)
 ) INTO result;
 PERFORM zasp_authorization80.product_settled(p);
 RETURN result;
END $function$;
ALTER FUNCTION zasp_authorization80.finding_fix_work(text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_fix_work(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_fix_work(text,text,text,text,text) TO zasp_discovery_api;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_fix_replay(o text,w text,e text,actor text,f text,
 proposal_value text,expected bigint,request_value text,revision_value text,selection_value jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $function$
DECLARE p jsonb; attempt zasp_code_cloud.fix_attempts%ROWTYPE;
BEGIN
 p:=zasp_authorization80.product_request(o,w,e,actor,'submitFindingFix','manage_findings','finding',f,true,false,false,true);
 IF NOT zasp_code_cloud.finding_visible(o,w,e,f)
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix finding authority unavailable';END IF;
 SELECT a.* INTO attempt FROM zasp_code_cloud.fix_request_keys k JOIN zasp_code_cloud.fix_attempts a
 USING(organization_id,workspace_id,environment_id,attempt_id)
 WHERE (k.organization_id,k.workspace_id,k.environment_id,k.actor_id,k.request_key)=(o,w,e,actor,request_value);
 IF NOT FOUND THEN RETURN 'null'::jsonb;END IF;
 IF (attempt.finding_id,attempt.proposal_id,attempt.proposal_version,attempt.revision,attempt.selection)
 IS DISTINCT FROM (f,proposal_value,expected,revision_value,selection_value)
 THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix request replay conflict';END IF;
 IF NOT zasp_code_cloud.fix_occurrences_visible(o,w,e,f,attempt.selection->'occurrence_ids')
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix occurrence authority unavailable';END IF;
 PERFORM zasp_authorization80.product_settled(p);
 RETURN zasp_code_cloud.fix_attempt_value(attempt,actor);
END $function$;
ALTER FUNCTION zasp_authorization80.finding_fix_replay(text,text,text,text,text,text,bigint,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_fix_replay(text,text,text,text,text,text,bigint,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_fix_replay(text,text,text,text,text,text,bigint,text,text,jsonb) TO zasp_discovery_api;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_fix_submit(o text,w text,e text,actor text,f text,
 proposal_value text,expected bigint,attempt_value text,request_value text,preview_value jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $function$
DECLARE
 p jsonb; proposal zasp_code_cloud.fix_proposals%ROWTYPE; attempt zasp_code_cloud.fix_attempts%ROWTYPE;
 key_attempt text; body_source jsonb; selected jsonb; revision_value text; binding_generation bigint;
 target text; occurrence_revision text; attempt_state text; result jsonb; expected_edits jsonb;
BEGIN
 p:=zasp_authorization80.product_request(o,w,e,actor,'submitFindingFix','manage_findings','finding',f,true,false,false,true);
 IF NOT zasp_code_cloud.finding_visible(o,w,e,f) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix finding authority unavailable';END IF;
 IF NOT COALESCE(public.zasp_valid_product_id(proposal_value) AND public.zasp_valid_product_id(attempt_value)
  AND request_value ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$' AND expected BETWEEN 1 AND 1000000
  AND jsonb_typeof(preview_value)='object' AND octet_length(preview_value::text)<=24000
  AND preview_value->>'finding_id'=f AND preview_value->>'proposal_id'=proposal_value
  AND preview_value->>'version'=expected::text,false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fix submission';END IF;
 selected:=preview_value->'selection';
 revision_value:=preview_value->>'revision';
 IF NOT COALESCE(jsonb_typeof(selected->'occurrence_ids')='array' AND revision_value ~ '^([0-9a-f]{40}|sha256:[0-9a-f]{64})$',false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fix selection';END IF;
 IF jsonb_array_length(selected->'occurrence_ids') NOT BETWEEN 1 AND 32 OR selected->'occurrence_ids' IS DISTINCT FROM (
  SELECT jsonb_agg(DISTINCT item ORDER BY item) FROM jsonb_array_elements(selected->'occurrence_ids') AS items(item))
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fix selection';END IF;
 IF NOT zasp_code_cloud.fix_occurrences_visible(o,w,e,f,selected->'occurrence_ids')
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix occurrence authority unavailable';END IF;
 -- Lock the public replay identity before the logical proposal. Same-key
 -- callers cannot reserve work in another proposal, even concurrently.
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),o,w,e,actor,'fix',request_value),0));
 SELECT k.attempt_id INTO key_attempt FROM zasp_code_cloud.fix_request_keys k
 WHERE (k.organization_id,k.workspace_id,k.environment_id,k.actor_id,k.request_key)=(o,w,e,actor,request_value);
 IF key_attempt IS NOT NULL THEN
  SELECT a.* INTO attempt FROM zasp_code_cloud.fix_attempts a
  WHERE (a.organization_id,a.workspace_id,a.environment_id,a.attempt_id)=(o,w,e,key_attempt);
  IF (attempt.finding_id,attempt.proposal_id,attempt.proposal_version,attempt.preview) IS DISTINCT FROM (f,proposal_value,expected,preview_value)
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix request replay conflict';END IF;
  PERFORM zasp_authorization80.product_settled(p);
  RETURN zasp_code_cloud.fix_attempt_value(attempt,actor);
 END IF;

 SELECT a.* INTO proposal FROM zasp_code_cloud.fix_proposals a
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.proposal_id)=(o,w,e,f,proposal_value)
 AND zasp_code_cloud.fix_proposal_current(a)
 FOR UPDATE;
 IF NOT FOUND OR (proposal.version,proposal.category) IS DISTINCT FROM (expected,preview_value->>'category')
 THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix proposal changed';END IF;
 PERFORM 1 FROM public.zasp_risk_findings a
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.id)=(o,w,e,f)
 AND a.status IN ('open','under_review') FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix finding changed';END IF;

 body_source:=proposal.body->'source';
 IF body_source IS NULL THEN
  IF NOT COALESCE(proposal.category='cloud' AND revision_value=proposal.body#>>'{cloud,revision}'
   AND jsonb_array_length(selected->'occurrence_ids')=1 AND selected#>>'{occurrence_ids,0}'=proposal.body#>>'{cloud,occurrence_id}'
   AND proposal.reviewer_id IS NOT NULL AND proposal.reviewer_id<>actor
   AND (NOT (preview_value ? 'cloud_plan') OR preview_value->'cloud_plan'=proposal.body->'cloud'),false)
  THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix cloud owner authority unavailable';END IF;
  attempt_state:='awaiting_owner';
  expected_edits:='[]'::jsonb;
 ELSE
  IF proposal.category='cloud' OR preview_value ? 'cloud_plan'
  THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='mapped cloud source writer unqualified';END IF;
  IF revision_value IS DISTINCT FROM body_source#>>'{source,revision}'
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix source revision changed';END IF;
  SELECT b.generation INTO binding_generation FROM zasp_code_cloud.fix_writer_bindings b
  WHERE (b.organization_id,b.workspace_id,b.environment_id,b.repository_id,b.revision)=(o,w,e,body_source#>>'{source,repository_id}',revision_value)
   AND b.active AND b.observed_at<=transaction_timestamp() AND b.expires_at>transaction_timestamp()
  FOR SHARE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix writer authority unavailable';END IF;
  attempt_state:='queued';
  IF proposal.category='containers' THEN
   PERFORM zasp_code_cloud.lock_container_fix_source(o,w,e,f,proposal.body);
   SELECT jsonb_build_array(candidate->'edit') INTO expected_edits
   FROM jsonb_array_elements(proposal.body#>'{container,candidates}') AS choices(candidate)
   WHERE candidate->>'id'=selected->>'candidate_id';
  ELSE
   SELECT coalesce(jsonb_agg(edit ORDER BY (edit->>'path') COLLATE "C",(edit->>'start_line')::int),'[]'::jsonb) INTO expected_edits
   FROM jsonb_array_elements(body_source->'targets') AS targets(item)
   CROSS JOIN LATERAL jsonb_array_elements(item->'edits') AS edits(edit)
   WHERE selected->'occurrence_ids' ? (item->>'occurrence_id');
  END IF;
 END IF;
 IF expected_edits IS NULL OR preview_value->'edits' IS DISTINCT FROM expected_edits OR
  (proposal.category<>'containers' AND selected ? 'candidate_id')
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='unsupported fix edits';END IF;

 FOR target IN SELECT jsonb_array_elements_text(selected->'occurrence_ids') ORDER BY 1 LOOP
  IF NOT public.zasp_valid_product_id(target) THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fix occurrence';END IF;
  IF body_source IS NOT NULL AND NOT EXISTS (
   SELECT FROM jsonb_array_elements(body_source->'targets') AS targets(item) WHERE item->>'occurrence_id'=target
  ) THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fix occurrence';
  END IF;
  SELECT c.revision INTO occurrence_revision FROM zasp_code_cloud.finding_occurrences c
  WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id,c.occurrence_id)=(o,w,e,f,target)
   AND c.disposition='active'
   AND (body_source IS NULL OR c.subject_id=body_source#>>'{source,repository_id}')
  FOR SHARE;
  IF NOT FOUND OR occurrence_revision IS DISTINCT FROM revision_value
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix occurrence changed';END IF;
 END LOOP;

 SELECT a.* INTO attempt FROM zasp_code_cloud.fix_attempts a
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.proposal_id,a.proposal_version,a.selection)=(o,w,e,f,proposal_value,expected,selected);
 IF NOT FOUND THEN
  INSERT INTO zasp_code_cloud.fix_attempts
   (organization_id,workspace_id,environment_id,finding_id,proposal_id,attempt_id,actor_id,reviewer_id,proposal_version,revision,selection,preview,state,writer_generation)
  VALUES (o,w,e,f,proposal_value,attempt_value,actor,proposal.reviewer_id,expected,revision_value,selected,preview_value,attempt_state,binding_generation)
  RETURNING * INTO attempt;
 ELSE
  IF attempt.preview-'cloud_plan' IS DISTINCT FROM preview_value-'cloud_plan' OR
   (attempt.preview ? 'cloud_plan' AND preview_value ? 'cloud_plan' AND attempt.preview->'cloud_plan' IS DISTINCT FROM preview_value->'cloud_plan')
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix request replay conflict';END IF;
 END IF;
 INSERT INTO zasp_code_cloud.fix_request_keys (organization_id,workspace_id,environment_id,actor_id,request_key,attempt_id)
 VALUES(o,w,e,actor,request_value,attempt.attempt_id);
 result:=zasp_code_cloud.fix_attempt_value(attempt,actor);
 PERFORM zasp_authorization80.product_settled(p);
 RETURN result;
END $function$;
ALTER FUNCTION zasp_authorization80.finding_fix_submit(text,text,text,text,text,text,bigint,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_fix_submit(text,text,text,text,text,text,bigint,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_fix_submit(text,text,text,text,text,text,bigint,text,text,jsonb) TO zasp_discovery_api;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_fix_review(o text,w text,e text,actor text,f text,
 attempt_value text,expected bigint,request_value text,decision_value text,reason_value text,amendment_value jsonb,reviewed_plan_version bigint) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $function$
DECLARE
 p jsonb; attempt zasp_code_cloud.fix_attempts%ROWTYPE; prior zasp_code_cloud.fix_review_events%ROWTYPE;
 proposal zasp_code_cloud.fix_proposals%ROWTYPE; next_state text; current_plan jsonb;
BEGIN
 p:=zasp_authorization80.product_request(o,w,e,actor,'reviewFindingFix','manage_findings','finding',f,true,false,false,true);
 IF NOT zasp_code_cloud.finding_visible(o,w,e,f) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix finding authority unavailable';END IF;
 IF NOT COALESCE(public.zasp_valid_product_id(attempt_value) AND expected BETWEEN 1 AND 999999
  AND request_value ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$'
  AND decision_value IN ('request_changes','resubmit','approve')
  AND octet_length(reason_value) BETWEEN 1 AND 512 AND reason_value !~ '[[:cntrl:]]'
  AND btrim(reason_value)=reason_value
  AND (reviewed_plan_version IS NULL OR decision_value='approve' AND reviewed_plan_version=expected),false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fix review';END IF;
 IF amendment_value IS NOT NULL AND NOT COALESCE(decision_value='resubmit' AND jsonb_typeof(amendment_value)='object'
  AND amendment_value-ARRAY['rollback','read_back']='{}'::jsonb
  AND jsonb_typeof(amendment_value->'rollback')='string' AND jsonb_typeof(amendment_value->'read_back')='string'
  AND octet_length(amendment_value->>'rollback') BETWEEN 1 AND 512 AND octet_length(amendment_value->>'read_back') BETWEEN 1 AND 512
  AND btrim(amendment_value->>'rollback')=amendment_value->>'rollback' AND btrim(amendment_value->>'read_back')=amendment_value->>'read_back'
  AND amendment_value->>'rollback' !~ '[[:cntrl:]]' AND amendment_value->>'read_back' !~ '[[:cntrl:]]',false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fix amendment';END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),o,w,e,actor,'fix-review',request_value),0));
 SELECT a.* INTO attempt FROM zasp_code_cloud.fix_attempts a
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.attempt_id)=(o,w,e,f,attempt_value) FOR UPDATE;
 IF NOT FOUND OR attempt.reviewer_id IS NULL OR
  NOT zasp_code_cloud.fix_occurrences_visible(o,w,e,f,attempt.selection->'occurrence_ids')
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix reviewer authority unavailable';END IF;
 IF decision_value='resubmit' AND actor<>attempt.actor_id OR
  decision_value<>'resubmit' AND (actor<>attempt.reviewer_id OR actor=attempt.actor_id)
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix reviewer authority unavailable';END IF;
 SELECT v.* INTO prior FROM zasp_code_cloud.fix_review_events v
 WHERE (v.organization_id,v.workspace_id,v.environment_id,v.actor_id,v.request_key)=(o,w,e,actor,request_value);
 IF FOUND THEN
  IF (prior.attempt_id,prior.version,prior.decision,prior.reason,prior.amendment,prior.reviewed_plan_version)
   IS DISTINCT FROM (attempt_value,expected+1,decision_value,reason_value,amendment_value,reviewed_plan_version)
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix review replay conflict';END IF;
  PERFORM zasp_authorization80.product_settled(p);
  RETURN zasp_code_cloud.fix_attempt_value(attempt,actor);
 END IF;
 SELECT a.* INTO proposal FROM zasp_code_cloud.fix_proposals a
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.proposal_id,a.version)=(o,w,e,f,attempt.proposal_id,attempt.proposal_version)
  AND a.category='cloud' AND NOT (a.body ? 'source')
  AND a.body#>>'{cloud,revision}'=attempt.revision
  AND a.reviewer_id=attempt.reviewer_id
  AND (NOT (attempt.preview ? 'cloud_plan') OR a.body->'cloud'=attempt.preview->'cloud_plan')
 FOR SHARE;
 IF NOT FOUND OR attempt.version<>expected THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix review changed';END IF;
 PERFORM 1 FROM public.zasp_risk_findings a
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.id)=(o,w,e,f)
 AND a.status IN ('open','under_review') FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix finding changed';END IF;
 PERFORM 1 FROM zasp_code_cloud.finding_occurrences c
 WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id,c.occurrence_id)=(o,w,e,f,proposal.body#>>'{cloud,occurrence_id}')
 AND c.disposition='active' AND c.revision=attempt.revision FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix occurrence changed';END IF;
 next_state:=CASE
  WHEN decision_value='resubmit' AND attempt.state='changes_requested' THEN 'awaiting_owner'
  WHEN decision_value='approve' AND attempt.state='awaiting_owner' THEN 'approved'
  WHEN decision_value='request_changes' AND attempt.state='awaiting_owner' THEN 'changes_requested'
 END;
 IF next_state IS NULL THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix review changed';END IF;
 IF decision_value='approve' AND reviewed_plan_version IS NULL AND EXISTS (
  SELECT FROM zasp_code_cloud.fix_review_events v
  WHERE (v.organization_id,v.workspace_id,v.environment_id,v.attempt_id)=(o,w,e,attempt_value) AND v.amendment IS NOT NULL
 ) THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix review needs the current amended plan';END IF;
 IF amendment_value IS NOT NULL THEN
  current_plan:=zasp_code_cloud.fix_cloud_plan(attempt);
  IF current_plan IS NULL OR current_plan @> amendment_value
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix review amendment changed';END IF;
 END IF;
 UPDATE zasp_code_cloud.fix_attempts a SET state=next_state,version=a.version+1,updated_at=transaction_timestamp()
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.attempt_id)=(o,w,e,attempt_value)
 RETURNING * INTO attempt;
 INSERT INTO zasp_code_cloud.fix_review_events (organization_id,workspace_id,environment_id,attempt_id,version,actor_id,request_key,decision,reason,amendment,reviewed_plan_version)
 VALUES(o,w,e,attempt.attempt_id,attempt.version,actor,request_value,decision_value,reason_value,amendment_value,reviewed_plan_version);
 PERFORM zasp_authorization80.product_settled(p);
 RETURN zasp_code_cloud.fix_attempt_value(attempt,actor);
END $function$;
ALTER FUNCTION zasp_authorization80.finding_fix_review(text,text,text,text,text,text,bigint,text,text,text,jsonb,bigint) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_fix_review(text,text,text,text,text,text,bigint,text,text,text,jsonb,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_fix_review(text,text,text,text,text,text,bigint,text,text,text,jsonb,bigint) TO zasp_discovery_api;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_fix_review(o text,w text,e text,actor text,f text,
 attempt_value text,expected bigint,request_value text,decision_value text,reason_value text) RETURNS jsonb
LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog,public AS $legacy$
 SELECT zasp_authorization80.finding_fix_review(o,w,e,actor,f,attempt_value,expected,request_value,decision_value,reason_value,NULL::jsonb,NULL::bigint)-ARRAY['cloud_plan','review_feedback']
$legacy$;
ALTER FUNCTION zasp_authorization80.finding_fix_review(text,text,text,text,text,text,bigint,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_fix_review(text,text,text,text,text,text,bigint,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_fix_review(text,text,text,text,text,text,bigint,text,text,text) TO zasp_discovery_api;

-- A proposal's reserved branch survives edits to its version. Once a Code
-- attempt settles, every later delivery must preserve its recorded draft.
CREATE OR REPLACE FUNCTION zasp_code_cloud.fix_recorded_code_draft(v zasp_code_cloud.fix_attempts) RETURNS jsonb
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,public AS $recorded$
DECLARE receipt text; consistent boolean; locations jsonb;
BEGIN
 WITH prior AS MATERIALIZED (
  SELECT a.proposal_version,a.revision,a.preview,a.external_receipt,a.selection->'occurrence_ids' AS occurrences
  FROM zasp_code_cloud.fix_attempts a
  WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.proposal_id,a.state)=
   (v.organization_id,v.workspace_id,v.environment_id,v.finding_id,v.proposal_id,'draft_opened')
 )
 SELECT min(a.external_receipt),coalesce(bool_and(coalesce(
   (a.proposal_version,a.revision,a.preview->>'category')=(v.proposal_version,v.revision,'code')
   AND a.external_receipt ~ '^https://github[.]com/[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}/pull/[1-9][0-9]{0,18}$'
   AND zasp_code_cloud.fix_occurrences_visible(v.organization_id,v.workspace_id,v.environment_id,v.finding_id,a.occurrences),false)),true)
  AND count(DISTINCT a.external_receipt)<=1,
  (SELECT jsonb_agg(DISTINCT occurrence.id ORDER BY occurrence.id) FROM prior row
   CROSS JOIN LATERAL jsonb_array_elements_text(row.occurrences) AS occurrence(id))
 INTO receipt,consistent,locations FROM prior a;
 IF NOT consistent OR coalesce(jsonb_array_length(locations),0)>32
 THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix code draft evidence changed';END IF;
 IF receipt IS NULL THEN RETURN NULL;END IF;
 RETURN jsonb_build_object('pull_request_url',receipt,'occurrence_ids',locations);
END $recorded$;
ALTER FUNCTION zasp_code_cloud.fix_recorded_code_draft(zasp_code_cloud.fix_attempts) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.fix_recorded_code_draft(zasp_code_cloud.fix_attempts) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_fix_claim(o text,w text,e text,actor text,f text,
 attempt_value text,lease_value text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $function$
DECLARE
 p jsonb; attempt zasp_code_cloud.fix_attempts%ROWTYPE; proposal zasp_code_cloud.fix_proposals%ROWTYPE;
 binding zasp_code_cloud.fix_writer_bindings%ROWTYPE; selected jsonb; selectors jsonb; recorded jsonb;
BEGIN
 p:=zasp_authorization80.product_request(o,w,e,actor,'submitFindingFix','manage_findings','finding',f,true,false,false,true);
 IF NOT zasp_code_cloud.finding_visible(o,w,e,f)
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix finding authority unavailable';END IF;
 IF NOT coalesce(public.zasp_valid_product_id(attempt_value) AND public.zasp_valid_product_id(lease_value),false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fix delivery';END IF;
 SELECT a.* INTO attempt FROM zasp_code_cloud.fix_attempts a
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.attempt_id)=(o,w,e,f,attempt_value)
 AND EXISTS (SELECT FROM zasp_code_cloud.fix_request_keys k
  WHERE (k.organization_id,k.workspace_id,k.environment_id,k.attempt_id,k.actor_id)=(o,w,e,attempt_value,actor))
 FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix delivery authority unavailable';END IF;
 IF attempt.state<>'queued' OR attempt.delivery_deadline>clock_timestamp()
 THEN RETURN 'null'::jsonb;END IF;
 SELECT a.* INTO proposal FROM zasp_code_cloud.fix_proposals a
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.proposal_id,a.version)=(o,w,e,f,attempt.proposal_id,attempt.proposal_version)
 AND a.category IN ('dependencies','code','containers')
 AND zasp_code_cloud.fix_proposal_current(a)
 AND a.body#>>'{source,source,revision}'=attempt.revision
 FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix proposal changed';END IF;
 PERFORM 1 FROM public.zasp_risk_findings a
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.id)=(o,w,e,f) AND a.status IN ('open','under_review') FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix finding changed';END IF;
 SELECT b.* INTO binding FROM zasp_code_cloud.fix_writer_bindings b
 WHERE (b.organization_id,b.workspace_id,b.environment_id,b.repository_id,b.revision,b.generation)
  =(o,w,e,proposal.body#>>'{source,source,repository_id}',attempt.revision,attempt.writer_generation)
  AND b.active AND b.observed_at<=clock_timestamp() AND b.expires_at>clock_timestamp()
 FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix writer authority unavailable';END IF;
 IF proposal.category='containers' THEN
  PERFORM zasp_code_cloud.lock_container_fix_source(o,w,e,f,proposal.body);
  IF NOT EXISTS(SELECT FROM jsonb_array_elements(proposal.body#>'{container,candidates}') item
   WHERE item->>'id'=attempt.selection->>'candidate_id' AND jsonb_build_array(item->'edit')=attempt.preview->'edits')
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='container fix selection changed';END IF;
 END IF;
 selected:=attempt.selection->'occurrence_ids';
 IF NOT zasp_code_cloud.fix_occurrences_visible(o,w,e,f,selected)
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix occurrence authority unavailable';END IF;
 SELECT coalesce(jsonb_agg(x.occurrence_id ORDER BY x.occurrence_id),'[]'::jsonb) INTO selectors FROM (
  SELECT c.occurrence_id FROM zasp_code_cloud.finding_occurrences c
  WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id,c.subject_id,c.revision)
    =(o,w,e,f,binding.repository_id,attempt.revision) AND c.disposition='active'
   AND EXISTS (SELECT FROM jsonb_array_elements(proposal.body#>'{source,targets}') AS targets(t) WHERE t->>'occurrence_id'=c.occurrence_id)
   AND zasp_code_cloud.occurrence_visible(o,w,e,c.occurrence_id)
  ORDER BY c.occurrence_id FOR SHARE
 ) x;
 IF NOT selectors @> selected THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix occurrence changed';END IF;
 IF proposal.category='code' THEN
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),o,w,e,f,proposal.proposal_id,'code-fix-delivery'),0));
  IF EXISTS(SELECT FROM zasp_code_cloud.fix_attempts a
   WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.proposal_id,a.state)=(o,w,e,f,proposal.proposal_id,'queued')
   AND a.delivery_deadline>clock_timestamp()) THEN RETURN 'null'::jsonb;END IF;
  recorded:=zasp_code_cloud.fix_recorded_code_draft(attempt);
  IF recorded IS NOT NULL AND NOT selectors @> (recorded->'occurrence_ids')
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix code draft scope changed';END IF;
 END IF;
 UPDATE zasp_code_cloud.fix_attempts a SET delivery_lease=lease_value,delivery_deadline=clock_timestamp()+interval '4 minutes'
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.attempt_id)=(o,w,e,attempt_value);
 PERFORM zasp_authorization80.product_settled(p);
 RETURN jsonb_build_object('proposal',proposal.body,'selection',attempt.selection,'eligible',selectors,
  'repository_id',binding.repository_id,'installation_id',binding.installation_id,'github_repository_id',binding.github_repository_id,'generation',binding.generation,
  'recorded_draft',recorded);
END $function$;
ALTER FUNCTION zasp_authorization80.finding_fix_claim(text,text,text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_fix_claim(text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_fix_claim(text,text,text,text,text,text,text) TO zasp_discovery_api;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_fix_finish(o text,w text,e text,actor text,f text,
 attempt_value text,lease_value text,receipt_value text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $function$
DECLARE p jsonb; attempt zasp_code_cloud.fix_attempts%ROWTYPE;
BEGIN
 p:=zasp_authorization80.product_request(o,w,e,actor,'submitFindingFix','manage_findings','finding',f,true,false,false,true);
 IF NOT zasp_code_cloud.finding_visible(o,w,e,f)
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix finding authority unavailable';END IF;
 IF NOT coalesce(public.zasp_valid_product_id(attempt_value) AND public.zasp_valid_product_id(lease_value),false)
  OR (receipt_value IS NOT NULL AND receipt_value !~ '^https://github[.]com/[A-Za-z0-9-]{1,39}/[A-Za-z0-9_.-]{1,100}/pull/[1-9][0-9]{0,18}$')
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid fix delivery receipt';END IF;
 UPDATE zasp_code_cloud.fix_attempts a SET delivery_lease=NULL,delivery_deadline=NULL,
  state=CASE WHEN receipt_value IS NULL THEN a.state ELSE 'draft_opened' END,
  external_receipt=receipt_value,version=CASE WHEN receipt_value IS NULL THEN a.version ELSE a.version+1 END,
  updated_at=clock_timestamp()
 WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.attempt_id,a.delivery_lease)=(o,w,e,f,attempt_value,lease_value)
  AND a.delivery_deadline>clock_timestamp() AND a.state='queued'
  AND zasp_code_cloud.fix_occurrences_visible(o,w,e,f,a.selection->'occurrence_ids')
  AND CASE WHEN receipt_value IS NOT NULL AND a.preview->>'category'='code' THEN
   coalesce(zasp_code_cloud.fix_recorded_code_draft(a)->>'pull_request_url',receipt_value)=receipt_value ELSE true END
  AND EXISTS (SELECT FROM zasp_code_cloud.fix_request_keys k
    WHERE (k.organization_id,k.workspace_id,k.environment_id,k.attempt_id,k.actor_id)=(o,w,e,attempt_value,actor))
 RETURNING * INTO attempt;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='fix delivery lease changed';END IF;
 PERFORM zasp_authorization80.product_settled(p);
 RETURN zasp_code_cloud.fix_attempt_value(attempt,actor);
END $function$;
ALTER FUNCTION zasp_authorization80.finding_fix_finish(text,text,text,text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_fix_finish(text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_fix_finish(text,text,text,text,text,text,text,text) TO zasp_discovery_api;
