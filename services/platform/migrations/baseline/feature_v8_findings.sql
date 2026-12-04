CREATE SCHEMA IF NOT EXISTS zasp_code_cloud AUTHORIZATION zasp_discovery_authority;
REVOKE ALL ON SCHEMA zasp_code_cloud FROM PUBLIC;

ALTER TABLE public.zasp_risk_findings DROP CONSTRAINT IF EXISTS zasp_risk_findings_source_check;
ALTER TABLE public.zasp_risk_findings ADD CONSTRAINT zasp_risk_findings_source_check CHECK (source IN ('posture','prowler','code_cloud'));
ALTER TABLE public.zasp_risk_findings DROP CONSTRAINT IF EXISTS zasp_risk_findings_code_cloud_status_check;
ALTER TABLE public.zasp_risk_findings ADD CONSTRAINT zasp_risk_findings_code_cloud_status_check
 CHECK (source<>'code_cloud' OR status IN('open','under_review'));

CREATE TABLE IF NOT EXISTS zasp_code_cloud.applications (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 application_id text NOT NULL CHECK (public.zasp_valid_product_id(application_id)),
 name text NOT NULL CHECK (char_length(name) BETWEEN 1 AND 128),
 owner text CHECK (char_length(owner) BETWEEN 1 AND 128),
 version bigint NOT NULL DEFAULT 1 CHECK (version>0),
 created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY (organization_id,workspace_id,environment_id,application_id),
 FOREIGN KEY (organization_id,workspace_id,environment_id) REFERENCES public.zasp_environments(organization_id,workspace_id,id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.application_assets (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 application_id text NOT NULL,
 subject_kind text NOT NULL CHECK (subject_kind IN ('asset','tool','agent','runtime')),
 subject_id text NOT NULL CHECK (public.zasp_valid_product_id(subject_id)),
 evidence_id text NOT NULL CHECK (public.zasp_valid_product_id(evidence_id)),
 observed_at timestamptz NOT NULL,
 PRIMARY KEY (organization_id,workspace_id,environment_id,application_id,subject_kind,subject_id),
 FOREIGN KEY (organization_id,workspace_id,environment_id,application_id) REFERENCES zasp_code_cloud.applications ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.finding_groups (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 finding_id text NOT NULL,
 group_key text NOT NULL CHECK (octet_length(group_key) BETWEEN 1 AND 512),
 finding_type text NOT NULL CHECK (finding_type IN ('code','dependencies','containers','cloud','ai_tools')),
 anchor_kind text NOT NULL CHECK (anchor_kind IN ('asset','tool','agent','runtime','environment')),
 anchor_id text NOT NULL CHECK (public.zasp_valid_product_id(anchor_id)),
 owner text CHECK (char_length(owner) BETWEEN 1 AND 128),
 application_id text,
 first_seen timestamptz NOT NULL,
 PRIMARY KEY (organization_id,workspace_id,environment_id,finding_id),
 UNIQUE (organization_id,workspace_id,environment_id,group_key,anchor_kind,anchor_id),
 FOREIGN KEY (organization_id,workspace_id,environment_id,finding_id) REFERENCES public.zasp_risk_findings ON DELETE CASCADE,
 FOREIGN KEY (organization_id,workspace_id,environment_id,application_id) REFERENCES zasp_code_cloud.applications
);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.finding_occurrences (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 occurrence_id text NOT NULL CHECK (public.zasp_valid_product_id(occurrence_id)),
 finding_id text NOT NULL,
 observation_key text NOT NULL CHECK (octet_length(observation_key) BETWEEN 1 AND 512),
 subject_kind text NOT NULL CHECK (subject_kind IN ('asset','tool','agent','runtime','environment')),
 subject_id text NOT NULL CHECK (public.zasp_valid_product_id(subject_id)),
 severity text NOT NULL CHECK (severity IN ('critical','high','medium','low')),
 original_severity text NOT NULL CHECK (char_length(original_severity) BETWEEN 1 AND 32),
 surface text NOT NULL CHECK (surface IN ('repository','image','runtime','cloud','ci','external','agent')),
 location text NOT NULL CHECK (char_length(location) BETWEEN 1 AND 1024),
 revision text CHECK (char_length(revision) BETWEEN 1 AND 128),
 evidence_id text NOT NULL CHECK (public.zasp_valid_product_id(evidence_id)),
 first_seen timestamptz NOT NULL,
 last_seen timestamptz NOT NULL CHECK (last_seen>=first_seen),
 sla_due timestamptz NOT NULL CHECK (sla_due>=first_seen),
 disposition text NOT NULL DEFAULT 'active' CHECK (disposition IN ('active','auto_ignored','accepted_exception','verified')),
 rule_version text CHECK (char_length(rule_version) BETWEEN 1 AND 128),
 expires_at timestamptz,
 verified_at timestamptz,
 PRIMARY KEY (organization_id,workspace_id,environment_id,occurrence_id),
 CONSTRAINT finding_occurrences_verified_time CHECK ((disposition='verified')=(verified_at IS NOT NULL)),
 FOREIGN KEY (organization_id,workspace_id,environment_id,finding_id) REFERENCES zasp_code_cloud.finding_groups ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS finding_occurrences_group ON zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,finding_id,occurrence_id);

CREATE TABLE IF NOT EXISTS zasp_code_cloud.finding_membership_history (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 occurrence_id text NOT NULL,
 finding_id text NOT NULL,
 joined_at timestamptz NOT NULL,
 left_at timestamptz CHECK (left_at>=joined_at),
 PRIMARY KEY (organization_id,workspace_id,environment_id,occurrence_id,joined_at),
 FOREIGN KEY (organization_id,workspace_id,environment_id,occurrence_id) REFERENCES zasp_code_cloud.finding_occurrences ON DELETE CASCADE,
 FOREIGN KEY (organization_id,workspace_id,environment_id,finding_id) REFERENCES zasp_code_cloud.finding_groups ON DELETE CASCADE
);
CREATE UNIQUE INDEX IF NOT EXISTS finding_membership_history_active ON zasp_code_cloud.finding_membership_history(organization_id,workspace_id,environment_id,occurrence_id) WHERE left_at IS NULL;

CREATE TABLE IF NOT EXISTS zasp_code_cloud.finding_projection_outbox (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 finding_id text NOT NULL,
 occurrence_id text NOT NULL,
 evidence_id text NOT NULL,
 observed_at timestamptz NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY (organization_id,workspace_id,environment_id,occurrence_id,observed_at,evidence_id),
 FOREIGN KEY (organization_id,workspace_id,environment_id,occurrence_id) REFERENCES zasp_code_cloud.finding_occurrences ON DELETE CASCADE,
 FOREIGN KEY (organization_id,workspace_id,environment_id,finding_id) REFERENCES zasp_code_cloud.finding_groups ON DELETE CASCADE
);

DO $ownership$
DECLARE relation_name text;
BEGIN
 FOREACH relation_name IN ARRAY ARRAY['applications','application_assets','finding_groups','finding_occurrences','finding_membership_history','finding_projection_outbox'] LOOP
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I OWNER TO zasp_discovery_authority',relation_name);
  EXECUTE format('REVOKE ALL ON TABLE zasp_code_cloud.%I FROM PUBLIC',relation_name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I ENABLE ROW LEVEL SECURITY',relation_name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I FORCE ROW LEVEL SECURITY',relation_name);
  IF NOT EXISTS(SELECT 1 FROM pg_policies WHERE schemaname='zasp_code_cloud' AND tablename=relation_name AND policyname='authority') THEN
   EXECUTE format('CREATE POLICY authority ON zasp_code_cloud.%I TO zasp_discovery_authority USING (true) WITH CHECK (true)',relation_name);
  END IF;
 END LOOP;
END $ownership$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.subject_exists(o text,w text,e text,k text,i text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $subject$
 SELECT CASE WHEN k='environment' THEN i=e AND EXISTS(SELECT 1 FROM public.zasp_environments x WHERE (x.organization_id,x.workspace_id,x.id)=(o,w,e))
 ELSE EXISTS(SELECT 1 FROM public.zasp_inventory_entities x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.product_kind,x.id,x.state)=(o,w,e,k,i,'active')) END
$subject$;
ALTER FUNCTION zasp_code_cloud.subject_exists(text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.subject_exists(text,text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.apply_observations(o text,w text,e text,observations jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $apply$
DECLARE item jsonb; finding_value text; occurrence_value text; subject_kind text; subject_value text; anchor_kind text; anchor_value text;
 observed timestamptz; due timestamptz; group_row zasp_code_cloud.finding_groups%ROWTYPE;
 occurrence_row zasp_code_cloud.finding_occurrences%ROWTYPE; answer jsonb[]:=ARRAY[]::jsonb[];
 changed boolean; group_created boolean; reevaluate boolean;
BEGIN
 IF NOT COALESCE(public.zasp_valid_product_id(o) AND public.zasp_valid_product_id(w) AND public.zasp_valid_product_id(e)
 AND jsonb_typeof(observations)='array' AND jsonb_array_length(observations)<=10000 AND octet_length(observations::text)<=16777216,false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='finding assessment rejected'; END IF;
 FOR item IN SELECT value FROM jsonb_array_elements(observations)
  ORDER BY value->>'group_key', coalesce(value->>'anchor_kind',value->>'subject_kind'), coalesce(value->>'anchor_id',value->>'subject_id'),
  (coalesce(value->>'anchor_kind',value->>'subject_kind')=value->>'subject_kind'
   AND coalesce(value->>'anchor_id',value->>'subject_id')=value->>'subject_id') DESC,value->>'observation_key' LOOP
  subject_kind:=item->>'subject_kind';subject_value:=item->>'subject_id';
  anchor_kind:=coalesce(item->>'anchor_kind',subject_kind);anchor_value:=coalesce(item->>'anchor_id',subject_value);
  observed:=(item->>'observed_at')::timestamptz;
  IF NOT COALESCE(jsonb_typeof(item)='object' AND item ?& ARRAY['group_key','observation_key','finding_type','title','severity','surface','location','observed_at','evidence_id','subject_kind','subject_id']
   AND item-ARRAY['group_key','observation_key','finding_type','title','severity','surface','location','observed_at','evidence_id','subject_kind','subject_id','original_severity','owner','application_id','revision','rule','anchor_kind','anchor_id']='{}'::jsonb
   AND octet_length(item->>'group_key') BETWEEN 1 AND 512 AND octet_length(item->>'observation_key') BETWEEN 1 AND 512
   AND octet_length(item->>'title') BETWEEN 1 AND 256 AND char_length(item->>'location') BETWEEN 1 AND 1024
   AND item->>'title' !~ '[[:cntrl:]]' AND item->>'location' !~ '[[:cntrl:]]'
   AND observed<=transaction_timestamp() AND isfinite(observed) AND public.zasp_valid_product_id(item->>'evidence_id')
   AND subject_kind IN('asset','tool','agent','runtime','environment') AND anchor_kind IN('asset','tool','agent','runtime','environment')
   AND public.zasp_valid_product_id(subject_value) AND public.zasp_valid_product_id(anchor_value)
   AND ((item ? 'anchor_kind')=(item ? 'anchor_id'))
   AND zasp_code_cloud.subject_exists(o,w,e,subject_kind,subject_value) AND zasp_code_cloud.subject_exists(o,w,e,anchor_kind,anchor_value),false)
  THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='finding observation rejected'; END IF;
  finding_value:=public.zasp_discovery_canonical_id(o,w,e,'code_cloud_finding',concat_ws(chr(31),anchor_kind,anchor_value,item->>'group_key'));
  occurrence_value:=public.zasp_discovery_canonical_id(o,w,e,'code_cloud_occurrence',concat_ws(chr(31),subject_kind,subject_value,item->>'observation_key'));
  -- Each scanner record keeps its initial clock across replay and later assessments.
  due:=observed+CASE item->>'severity' WHEN 'critical' THEN interval '1 day' WHEN 'high' THEN interval '7 days' WHEN 'medium' THEN interval '30 days' ELSE interval '90 days' END;

  INSERT INTO public.zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,rule,title,severity,status,created_at,updated_at)
  VALUES(o,w,e,finding_value,'code_cloud',item->>'rule',item->>'title',item->>'severity','open',observed,observed)
  ON CONFLICT (organization_id,workspace_id,environment_id,id) DO NOTHING RETURNING true INTO group_created;
  IF group_created AND (subject_kind,subject_value)<>(anchor_kind,anchor_value) THEN
   RAISE EXCEPTION USING ERRCODE='23514',MESSAGE='group owning source must be recorded first';
  END IF;
  -- Keep the row order shared by assessment and occurrence actions.
  PERFORM 1 FROM public.zasp_risk_findings f
  WHERE (f.organization_id,f.workspace_id,f.environment_id,f.id,f.source)=(o,w,e,finding_value,'code_cloud') FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='finding identity conflict'; END IF;

  INSERT INTO zasp_code_cloud.finding_groups(organization_id,workspace_id,environment_id,finding_id,group_key,finding_type,anchor_kind,anchor_id,owner,application_id,first_seen)
  VALUES(o,w,e,finding_value,item->>'group_key',item->>'finding_type',anchor_kind,anchor_value,item->>'owner',item->>'application_id',observed)
  ON CONFLICT (organization_id,workspace_id,environment_id,finding_id) DO NOTHING;
  SELECT * INTO STRICT group_row FROM zasp_code_cloud.finding_groups g
   WHERE (g.organization_id,g.workspace_id,g.environment_id,g.finding_id)=(o,w,e,finding_value) FOR UPDATE;
  IF (group_row.group_key,group_row.finding_type,group_row.anchor_kind,group_row.anchor_id,group_row.application_id)
   IS DISTINCT FROM (item->>'group_key',item->>'finding_type',anchor_kind,anchor_value,item->>'application_id')
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='finding group conflict'; END IF;
  -- A base finding references its own first evidence. Additional evidence is
  -- exposed by the v8 projection only after checking its source endpoint.
  INSERT INTO public.zasp_risk_finding_evidence(organization_id,workspace_id,environment_id,finding_id,position,evidence_id)
  VALUES(o,w,e,finding_value,1,item->>'evidence_id') ON CONFLICT DO NOTHING;

  IF NOT EXISTS(SELECT 1 FROM zasp_code_cloud.finding_occurrences x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.occurrence_id)=(o,w,e,occurrence_value))
   AND EXISTS(SELECT 1 FROM zasp_code_cloud.finding_occurrences x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.finding_id)=(o,w,e,finding_value) LIMIT 1 OFFSET 999)
  THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='finding group occurrence bound exceeded'; END IF;

  INSERT INTO zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id,finding_id,observation_key,subject_kind,subject_id,severity,original_severity,surface,location,revision,evidence_id,first_seen,last_seen,sla_due)
  VALUES(o,w,e,occurrence_value,finding_value,item->>'observation_key',subject_kind,subject_value,item->>'severity',coalesce(item->>'original_severity',item->>'severity'),item->>'surface',item->>'location',item->>'revision',item->>'evidence_id',observed,observed,due)
  ON CONFLICT (organization_id,workspace_id,environment_id,occurrence_id) DO NOTHING;
  SELECT * INTO STRICT occurrence_row FROM zasp_code_cloud.finding_occurrences x
   WHERE (x.organization_id,x.workspace_id,x.environment_id,x.occurrence_id)=(o,w,e,occurrence_value) FOR UPDATE;
  IF (occurrence_row.finding_id,occurrence_row.observation_key,occurrence_row.subject_kind,occurrence_row.subject_id,occurrence_row.surface)
   IS DISTINCT FROM (finding_value,item->>'observation_key',subject_kind,subject_value,item->>'surface')
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='finding observation identity conflict'; END IF;
  IF observed=occurrence_row.last_seen AND (occurrence_row.evidence_id,occurrence_row.location,occurrence_row.revision,occurrence_row.severity,occurrence_row.original_severity)
   IS DISTINCT FROM (item->>'evidence_id',item->>'location',item->>'revision',item->>'severity',coalesce(item->>'original_severity',item->>'severity'))
  THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='finding evidence conflicts with observed version'; END IF;
  reevaluate:=occurrence_row.revision IS DISTINCT FROM item->>'revision'
   OR occurrence_row.disposition IN('auto_ignored','accepted_exception') AND occurrence_row.evidence_id IS DISTINCT FROM item->>'evidence_id';
  UPDATE zasp_code_cloud.finding_occurrences x SET
   severity=item->>'severity',original_severity=coalesce(item->>'original_severity',item->>'severity'),
   location=item->>'location',revision=item->>'revision',evidence_id=item->>'evidence_id',last_seen=observed,
   disposition=CASE WHEN reevaluate THEN 'active' ELSE x.disposition END,
   rule_version=CASE WHEN reevaluate THEN NULL ELSE x.rule_version END,
   expires_at=CASE WHEN reevaluate THEN NULL ELSE x.expires_at END,
   verified_at=CASE WHEN reevaluate THEN NULL ELSE x.verified_at END
   WHERE (x.organization_id,x.workspace_id,x.environment_id,x.occurrence_id)=(o,w,e,occurrence_value) AND x.last_seen<observed;
  INSERT INTO zasp_code_cloud.finding_membership_history(organization_id,workspace_id,environment_id,occurrence_id,finding_id,joined_at)
  VALUES(o,w,e,occurrence_value,finding_value,occurrence_row.first_seen) ON CONFLICT DO NOTHING;
  INSERT INTO zasp_code_cloud.finding_projection_outbox(organization_id,workspace_id,environment_id,finding_id,occurrence_id,evidence_id,observed_at)
  VALUES(o,w,e,finding_value,occurrence_value,item->>'evidence_id',observed) ON CONFLICT DO NOTHING RETURNING true INTO changed;
  IF changed AND NOT coalesce(group_created,false) THEN
   UPDATE public.zasp_risk_findings f SET updated_at=greatest(f.updated_at,observed),version=f.version+1
    WHERE (f.organization_id,f.workspace_id,f.environment_id,f.id)=(o,w,e,finding_value);
  END IF;
  answer:=array_append(answer,jsonb_build_object('finding_id',finding_value,'occurrence_id',occurrence_value));
 END LOOP;
 RETURN to_jsonb(answer);
END $apply$;
ALTER FUNCTION zasp_code_cloud.apply_observations(text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.apply_observations(text,text,text,jsonb) FROM PUBLIC;

-- Product code supplies a sealed authorization proof. Routing metadata never
-- grants access to the group's owning subject or an attached occurrence.
CREATE OR REPLACE FUNCTION zasp_code_cloud.finding_visible(o text,w text,e text,f text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $visible$
 SELECT zasp_authorization80.allowed(o,w,e,'finding',f)
 AND EXISTS(SELECT 1 FROM public.zasp_risk_findings x
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.id)=(o,w,e,f)
 AND (x.source<>'code_cloud' OR EXISTS(
  SELECT 1 FROM zasp_code_cloud.finding_groups g
  WHERE (g.organization_id,g.workspace_id,g.environment_id,g.finding_id)=(o,w,e,f)
   AND zasp_code_cloud.subject_exists(o,w,e,g.anchor_kind,g.anchor_id)
   AND zasp_authorization80.allowed(o,w,e,g.anchor_kind,g.anchor_id)
   AND EXISTS(SELECT 1 FROM zasp_code_cloud.finding_occurrences c
    WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id)=(o,w,e,f)
     AND zasp_code_cloud.subject_exists(o,w,e,c.subject_kind,c.subject_id)
     AND zasp_authorization80.allowed(o,w,e,c.subject_kind,c.subject_id)))))
$visible$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.occurrence_visible(o text,w text,e text,i text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $visible$
 SELECT EXISTS(SELECT 1 FROM zasp_code_cloud.finding_occurrences x JOIN zasp_code_cloud.finding_groups g
   ON (x.organization_id,x.workspace_id,x.environment_id,x.finding_id)=(g.organization_id,g.workspace_id,g.environment_id,g.finding_id)
  WHERE (x.organization_id,x.workspace_id,x.environment_id,x.occurrence_id)=(o,w,e,i)
   AND zasp_authorization80.allowed(o,w,e,'finding',x.finding_id)
   AND zasp_code_cloud.subject_exists(o,w,e,g.anchor_kind,g.anchor_id)
   AND zasp_authorization80.allowed(o,w,e,g.anchor_kind,g.anchor_id)
   AND zasp_code_cloud.subject_exists(o,w,e,x.subject_kind,x.subject_id)
   AND zasp_authorization80.allowed(o,w,e,x.subject_kind,x.subject_id))
$visible$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.finding_subject_targets(o text,w text,e text,f text,readonly boolean,selected_occurrence text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $targets$
 WITH scoped_groups AS MATERIALIZED (
  SELECT * FROM zasp_code_cloud.finding_groups g
  WHERE (g.organization_id,g.workspace_id,g.environment_id)=(o,w,e) AND (f IS NULL OR g.finding_id=f)
 ), endpoints AS (
  SELECT anchor_kind kind,anchor_id id FROM scoped_groups
  UNION SELECT x.subject_kind,x.subject_id FROM scoped_groups g JOIN zasp_code_cloud.finding_occurrences x
   USING(organization_id,workspace_id,environment_id,finding_id)
   WHERE selected_occurrence IS NULL OR x.occurrence_id=selected_occurrence
 ), resolved AS (
  SELECT target FROM endpoints n CROSS JOIN LATERAL jsonb_array_elements(zasp_authorization80.resolve_inner(o,w,e,n.kind,n.id,NULL)) AS values(target)
 )
 SELECT coalesce(jsonb_agg(target||jsonb_build_object('auxiliary',readonly) ORDER BY target->>'kind',target->>'id'),'[]'::jsonb) FROM resolved
$targets$;

ALTER FUNCTION zasp_code_cloud.finding_visible(text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.occurrence_visible(text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.finding_subject_targets(text,text,text,text,boolean,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.finding_visible(text,text,text,text),zasp_code_cloud.occurrence_visible(text,text,text,text),
 zasp_code_cloud.finding_subject_targets(text,text,text,text,boolean,text) FROM PUBLIC;

-- Keep the existing resolver admission check, source parser, and signed proof.
-- Source-target discovery remains limited to exact IDs and current versions.
CREATE OR REPLACE FUNCTION zasp_authorization80.resolve(o text,w text,e text,k text,i text DEFAULT NULL,selector text DEFAULT NULL) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $resolve$
DECLARE result jsonb; selected_occurrence text; occurrence_selector constant text:='code_cloud_occurrence_write:';
BEGIN
 IF NOT zasp_authorization79.reader() OR NOT zasp_authorization80.ready('d7fbda32a2b3b9ea0ffbd4f7c7a7967a9d4fba2f6573f49e8386e9586a18a1fd') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='authorization resolver rejected';END IF;
 result:=zasp_authorization80.resolve_inner(o,w,e,k,i,selector);
 IF k='finding' AND starts_with(selector,occurrence_selector) THEN
  selected_occurrence:=substr(selector,length(occurrence_selector)+1);
  IF i IS NULL OR NOT coalesce(public.zasp_valid_product_id(selected_occurrence),false)
  THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='finding occurrence target rejected'; END IF;
 END IF;
 IF k='finding' AND (selector IN('code_cloud_read_subjects','code_cloud_write_subjects') OR selected_occurrence IS NOT NULL) THEN
  result:=result||zasp_code_cloud.finding_subject_targets(o,w,e,i,selector='code_cloud_read_subjects',selected_occurrence);
  IF jsonb_array_length(result)>10000 THEN RAISE EXCEPTION USING ERRCODE='54000',MESSAGE='authorization candidates exceed bound'; END IF;
 END IF;
 RETURN result;
END $resolve$;
DROP FUNCTION IF EXISTS zasp_code_cloud.finding_subject_targets(text,text,text,text,boolean);
