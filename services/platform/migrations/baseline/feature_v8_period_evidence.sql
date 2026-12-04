CREATE TABLE IF NOT EXISTS zasp_code_cloud.period_exports (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 id text NOT NULL CHECK(public.zasp_valid_product_id(id)),
 actor text NOT NULL CHECK(public.zasp_valid_product_id(actor)), request_key text NOT NULL,
 start_at timestamptz NOT NULL, end_at timestamptz NOT NULL CHECK(end_at>start_at),
 captured_at timestamptz NOT NULL, expires_at timestamptz NOT NULL CHECK(expires_at>captured_at),
 payload jsonb NOT NULL CHECK(jsonb_typeof(payload)='object' AND octet_length(payload::text)<=3145728),
 PRIMARY KEY(organization_id,workspace_id,environment_id,id),
 UNIQUE(organization_id,workspace_id,environment_id,actor,request_key),
 FOREIGN KEY(organization_id,workspace_id,environment_id) REFERENCES public.zasp_environments(organization_id,workspace_id,id) ON DELETE CASCADE
);
ALTER TABLE zasp_code_cloud.period_exports OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_code_cloud.period_exports FROM PUBLIC;

-- Capture changes as they are recorded. A historical report never borrows the
-- owner or disposition from the current row when a dated record is missing.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.period_owner_history (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 finding_id text NOT NULL, event_id bigint GENERATED ALWAYS AS IDENTITY,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(), owner text,
 PRIMARY KEY(organization_id,workspace_id,environment_id,finding_id,recorded_at,event_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,finding_id) REFERENCES zasp_code_cloud.finding_groups ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS zasp_code_cloud.period_occurrence_history (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 occurrence_id text NOT NULL, event_id bigint GENERATED ALWAYS AS IDENTITY,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(), evidence_id text NOT NULL,
 disposition text NOT NULL CHECK(disposition IN('active','auto_ignored','accepted_exception','verified')),
 expires_at timestamptz, verified_at timestamptz,
 PRIMARY KEY(organization_id,workspace_id,environment_id,occurrence_id,recorded_at,event_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,occurrence_id) REFERENCES zasp_code_cloud.finding_occurrences ON DELETE CASCADE
);
ALTER TABLE zasp_code_cloud.period_owner_history OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.period_occurrence_history OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_code_cloud.period_owner_history,zasp_code_cloud.period_occurrence_history FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.record_period_owner() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $owner$
BEGIN
 IF TG_OP='INSERT' OR NEW.owner IS DISTINCT FROM OLD.owner THEN
  INSERT INTO zasp_code_cloud.period_owner_history(organization_id,workspace_id,environment_id,finding_id,owner)
  VALUES(NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.finding_id,NEW.owner);
 END IF;
 RETURN NULL;
END $owner$;
CREATE OR REPLACE FUNCTION zasp_code_cloud.record_period_occurrence() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $occurrence$
BEGIN
 IF TG_OP='INSERT' OR (NEW.evidence_id,NEW.disposition,NEW.expires_at,NEW.verified_at)
   IS DISTINCT FROM (OLD.evidence_id,OLD.disposition,OLD.expires_at,OLD.verified_at) THEN
  INSERT INTO zasp_code_cloud.period_occurrence_history(organization_id,workspace_id,environment_id,occurrence_id,evidence_id,disposition,expires_at,verified_at)
  VALUES(NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.occurrence_id,NEW.evidence_id,NEW.disposition,NEW.expires_at,NEW.verified_at);
 END IF;
 RETURN NULL;
END $occurrence$;
ALTER FUNCTION zasp_code_cloud.record_period_owner() OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.record_period_occurrence() OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.record_period_owner(),zasp_code_cloud.record_period_occurrence() FROM PUBLIC;
DROP TRIGGER IF EXISTS zasp_period_owner_history ON zasp_code_cloud.finding_groups;
CREATE TRIGGER zasp_period_owner_history AFTER INSERT OR UPDATE OF owner ON zasp_code_cloud.finding_groups
 FOR EACH ROW EXECUTE FUNCTION zasp_code_cloud.record_period_owner();
DROP TRIGGER IF EXISTS zasp_period_occurrence_history ON zasp_code_cloud.finding_occurrences;
CREATE TRIGGER zasp_period_occurrence_history AFTER INSERT OR UPDATE OF evidence_id,disposition,expires_at,verified_at ON zasp_code_cloud.finding_occurrences
 FOR EACH ROW EXECUTE FUNCTION zasp_code_cloud.record_period_occurrence();

CREATE OR REPLACE FUNCTION zasp_code_cloud.period_sla_at(occ zasp_code_cloud.finding_occurrences,cutoff timestamptz) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $sla$
 SELECT jsonb_strip_nulls(jsonb_build_object(
  'finding_id',membership.finding_id,'owner',routing.owner,'owner_recorded_at',routing.recorded_at,
  'owner_state',CASE WHEN routing.recorded_at IS NULL THEN 'unknown' WHEN routing.owner IS NULL THEN 'unassigned' ELSE 'assigned' END,
  'sla_state',CASE WHEN occ.first_seen>=cutoff THEN 'not_observed' WHEN event.recorded_at IS NULL THEN 'unknown'
   WHEN event.disposition='verified' AND event.verified_at<cutoff THEN CASE WHEN event.verified_at<=occ.sla_due THEN 'verified_on_time' ELSE 'verified_late' END
   WHEN occ.sla_due<cutoff THEN 'overdue' ELSE 'within_sla' END,
  'disposition',CASE WHEN event.expires_at<cutoff THEN 'active' ELSE event.disposition END,
  'disposition_recorded_at',event.recorded_at,'evidence_id',event.evidence_id,
  'exception_expires_at',CASE WHEN event.disposition='accepted_exception' AND event.expires_at>=cutoff THEN event.expires_at END))
 FROM (SELECT 1) singleton
 LEFT JOIN LATERAL (
   SELECT m.finding_id,m.joined_at FROM zasp_code_cloud.finding_membership_history m
   WHERE (m.organization_id,m.workspace_id,m.environment_id,m.occurrence_id)=(occ.organization_id,occ.workspace_id,occ.environment_id,occ.occurrence_id)
    AND occ.first_seen<cutoff AND m.joined_at<cutoff AND (m.left_at IS NULL OR m.left_at>=cutoff)
   ORDER BY m.joined_at DESC LIMIT 1
 ) original ON true
 LEFT JOIN LATERAL (
   SELECT original.finding_id,original.joined_at WHERE zasp_code_cloud.finding_visible(occ.organization_id,occ.workspace_id,occ.environment_id,original.finding_id)
 ) membership ON true
 LEFT JOIN LATERAL (
   SELECT h.owner,h.recorded_at FROM zasp_code_cloud.period_owner_history h
   WHERE (h.organization_id,h.workspace_id,h.environment_id,h.finding_id)=(occ.organization_id,occ.workspace_id,occ.environment_id,membership.finding_id)
    AND h.recorded_at<cutoff ORDER BY h.recorded_at DESC,h.event_id DESC LIMIT 1
 ) routing ON true
 LEFT JOIN LATERAL (
   SELECT h.disposition,h.expires_at,h.verified_at,h.evidence_id,h.recorded_at FROM zasp_code_cloud.period_occurrence_history h
   WHERE (h.organization_id,h.workspace_id,h.environment_id,h.occurrence_id)=(occ.organization_id,occ.workspace_id,occ.environment_id,occ.occurrence_id)
    AND h.recorded_at>=membership.joined_at AND h.recorded_at<cutoff
   ORDER BY h.recorded_at DESC,h.event_id DESC LIMIT 1
 ) event ON true
$sla$;
ALTER FUNCTION zasp_code_cloud.period_sla_at(zasp_code_cloud.finding_occurrences,timestamptz) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.period_sla_at(zasp_code_cloud.finding_occurrences,timestamptz) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.period_export_visible(o text,w text,e text,payload jsonb) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $visible$
 SELECT NOT EXISTS (
  SELECT FROM jsonb_array_elements(payload->'assets') datum
  WHERE NOT zasp_authorization80.allowed(o,w,e,datum->>'resource_kind',datum->>'id')
 ) AND NOT EXISTS (
  SELECT FROM jsonb_array_elements(payload->'occurrences') datum
  WHERE NOT zasp_code_cloud.occurrence_visible(o,w,e,datum->>'id')
   OR EXISTS(SELECT FROM jsonb_array_elements(coalesce(datum->'owner_history','[]'::jsonb)) event
      WHERE NOT zasp_code_cloud.finding_visible(o,w,e,event->>'finding_id'))
   OR EXISTS(SELECT FROM jsonb_array_elements(jsonb_build_array(datum->'sla_at_start',datum->'sla_at_end')) state
      WHERE state ? 'finding_id' AND NOT zasp_code_cloud.finding_visible(o,w,e,state->>'finding_id'))
 )
$visible$;

CREATE OR REPLACE FUNCTION zasp_authorization80.create_code_cloud_period_export(o text,w text,e text,a text,rid text,k text,from_at timestamptz,to_at timestamptz)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $capture$
DECLARE saved zasp_code_cloud.period_exports%ROWTYPE; assets jsonb; evidence jsonb; reports jsonb; control jsonb; body jsonb;
 captured timestamptz:=transaction_timestamp(); lifetime interval:=interval '7 days';
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['createCodeCloudPeriodExport'],'view_compliance',true,a);
 IF NOT coalesce(zasp_authorization80.allowed(o,w,e,'environment',e) AND zasp_authorization80.context()->>'fresh_auth'='true',false)
 THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 IF NOT coalesce(public.zasp_valid_product_id(rid) AND k~'^[a-zA-Z0-9_.:-]{16,128}$' AND isfinite(from_at) AND isfinite(to_at) AND
  to_at>from_at AND to_at-from_at<=interval '366 days' AND to_at<=captured,false)
 THEN RAISE EXCEPTION USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'zasp-code-cloud-export',o,w,e,a),0));
 DELETE FROM zasp_code_cloud.period_exports x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.actor)=(o,w,e,a) AND x.expires_at<=captured;
 SELECT * INTO saved FROM zasp_code_cloud.period_exports x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.actor,x.request_key)=(o,w,e,a,k);
 IF FOUND THEN
  IF NOT zasp_code_cloud.period_export_visible(o,w,e,saved.payload) THEN RETURN 'null'; END IF;
  IF (saved.start_at,saved.end_at) IS DISTINCT FROM (from_at,to_at) THEN RETURN '"conflict"'; END IF;
  RETURN saved.payload;
 END IF;
 IF (SELECT count(*) FROM zasp_code_cloud.period_exports x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.actor)=(o,w,e,a))>=100 THEN RETURN '"capacity"'; END IF;
 WITH visible AS MATERIALIZED (
  SELECT i.id,i.product_kind,i.display_name,i.first_seen_at,
   CASE WHEN i.kind='github_repository' THEN 'repository'
        WHEN i.kind IN('aws_ecr_image','kubernetes_container_image') THEN 'image'
        WHEN i.product_kind='runtime' THEN 'workload'
        WHEN i.product_kind='agent' THEN 'agent' ELSE 'cloud' END AS category
  FROM public.zasp_inventory_entities i
  WHERE (i.organization_id,i.workspace_id,i.environment_id,i.state)=(o,w,e,'active') AND i.first_seen_at<to_at
   AND (i.kind IN('github_repository','aws_ecr_image','kubernetes_container_image') OR i.product_kind IN('runtime','agent') OR (i.product_kind='asset' AND i.winning_provider='aws'))
   AND zasp_authorization80.allowed(o,w,e,i.product_kind,i.id)
  ORDER BY i.id LIMIT 1001
 )
 SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id',v.id,'resource_kind',v.product_kind,'kind',v.category,'name',v.display_name,
  'first_seen',v.first_seen_at,'assessment_status',coalesce(result.status,'unknown'),'assessed_at',result.finished_at,
  'assessment_id',result.id,'revision',result.revision)) ORDER BY v.id),'[]'::jsonb) INTO assets
 FROM visible v LEFT JOIN LATERAL (
  SELECT h.status,h.finished_at,h.id,h.revision FROM zasp_code_cloud.github_assessments h
  WHERE v.category='repository' AND (h.organization_id,h.workspace_id,h.environment_id,h.repository_id)=(o,w,e,v.id)
   AND h.finished_at>=from_at AND h.finished_at<to_at
  ORDER BY h.finished_at DESC,h.id DESC LIMIT 1
 ) result ON true;
 SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id',datum.occurrence_id,'finding_id',datum.finding_id,
  'first_seen',datum.first_seen,'last_seen',datum.last_seen,'sla_due',datum.sla_due,'surface',datum.surface,
  'disposition_at_capture',datum.disposition,'expires_at',datum.expires_at,'evidence_id',datum.evidence_id,
  'sla_at_start',datum.sla_at_start,'sla_at_end',datum.sla_at_end,
  'owner_history',owner_changes.items)) ORDER BY datum.occurrence_id),'[]'::jsonb)
 INTO evidence FROM (
  SELECT c.*,zasp_code_cloud.period_sla_at(c,from_at) sla_at_start,zasp_code_cloud.period_sla_at(c,to_at) sla_at_end
  FROM zasp_code_cloud.finding_occurrences c WHERE (c.organization_id,c.workspace_id,c.environment_id)=(o,w,e)
  AND c.first_seen<to_at AND zasp_code_cloud.occurrence_visible(o,w,e,c.occurrence_id)
  ORDER BY c.occurrence_id LIMIT 2001
 ) datum LEFT JOIN LATERAL (
  SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('finding_id',entry.finding_id,'recorded_at',entry.recorded_at,
   'owner_state',CASE WHEN entry.owner IS NULL THEN 'unassigned' ELSE 'assigned' END,'owner',entry.owner))
   ORDER BY entry.recorded_at,entry.event_id),'[]'::jsonb) items
  FROM (
   SELECT h.finding_id,h.recorded_at,h.event_id,h.owner
   FROM zasp_code_cloud.finding_membership_history m JOIN zasp_code_cloud.period_owner_history h USING(organization_id,workspace_id,environment_id,finding_id)
   WHERE (m.organization_id,m.workspace_id,m.environment_id,m.occurrence_id)=(o,w,e,datum.occurrence_id)
    AND h.recorded_at>=greatest(from_at,m.joined_at) AND h.recorded_at<least(to_at,coalesce(m.left_at,to_at))
    AND zasp_code_cloud.finding_visible(o,w,e,h.finding_id)
   ORDER BY h.recorded_at,h.event_id LIMIT 51
  ) entry
 ) owner_changes ON true;
 IF jsonb_array_length(assets)>1000 OR jsonb_array_length(evidence)>2000 OR EXISTS(
  SELECT FROM jsonb_array_elements(evidence) datum WHERE jsonb_array_length(datum->'owner_history')>50)
 THEN RETURN '"capacity"'; END IF;
 SELECT coalesce(jsonb_agg(jsonb_strip_nulls(to_jsonb(totals)) ORDER BY totals.cutoff DESC,totals.owner_state,totals.owner COLLATE "C"),'[]'::jsonb)
 INTO reports FROM (
  SELECT mark.cutoff,mark.state->>'owner_state' owner_state,mark.state->>'owner' owner,count(*) occurrences,
   count(*) FILTER(WHERE mark.state->>'sla_state'='overdue') overdue,
   count(*) FILTER(WHERE mark.state->>'sla_state'='within_sla') within_sla,
   count(*) FILTER(WHERE mark.state->>'sla_state'='verified_on_time') verified_on_time,
   count(*) FILTER(WHERE mark.state->>'sla_state'='verified_late') verified_late,
   count(*) FILTER(WHERE mark.state->>'sla_state'='unknown') unknown,
   count(*) FILTER(WHERE mark.state->>'disposition'='accepted_exception') scoped_exceptions
  FROM jsonb_array_elements(evidence) datum
  CROSS JOIN LATERAL (VALUES('start',datum->'sla_at_start'),('end',datum->'sla_at_end')) mark(cutoff,state)
  WHERE mark.state->>'sla_state'<>'not_observed'
  GROUP BY mark.cutoff,mark.state->>'owner_state',mark.state->>'owner'
 ) totals;
 SELECT jsonb_build_object('framework',m.framework,'control_id',m.control_id,'label',m.label,
  'evidence_scope','assessment_coverage_for_finding_review','as_of',to_at)
 INTO control FROM public.zasp_compliance_mappings() m WHERE m.framework='soc2_security' AND m.control_id='soc2_security-findings';
 body:=jsonb_build_object('schema','code-cloud-period.v1','id',rid,'organization_id',o,'workspace_id',w,'environment_id',e,'export_actor',a,
  'period_start',from_at,'period_end',to_at,'captured_at',captured,'expires_at',captured+lifetime,'assets',assets,'occurrences',evidence,
  'sla_by_owner',reports,'control_review',control,
  'remediation_reliability',zasp_code_cloud.period_remediation_reliability(o,w,e,from_at,to_at,assets,evidence),
  'eligible_assets',jsonb_array_length(assets),'assessed_assets',(SELECT count(*) FROM jsonb_array_elements(assets) x WHERE x->>'assessment_status'='complete'),
  'unknown_assets',(SELECT count(*) FROM jsonb_array_elements(assets) x WHERE x->>'assessment_status'<>'complete'),
  'scoped_exceptions',(SELECT count(*) FROM jsonb_array_elements(evidence) x WHERE x->>'disposition_at_capture'='accepted_exception'));
 IF octet_length(body::text)>3145728 THEN RETURN '"capacity"'; END IF;
 INSERT INTO zasp_code_cloud.period_exports VALUES(o,w,e,rid,a,k,from_at,to_at,captured,captured+lifetime,body);
 RETURN body;
END $capture$;

CREATE OR REPLACE FUNCTION zasp_authorization80.get_code_cloud_period_export(o text,w text,e text,a text,rid text)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $retrieve$
DECLARE body jsonb;
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['getCodeCloudPeriodExport'],'view_compliance',true,a);
 IF NOT zasp_authorization80.allowed(o,w,e,'environment',e) OR zasp_authorization80.context()#>>'{path_parameters,id}' IS DISTINCT FROM rid
 THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 SELECT x.payload INTO body FROM zasp_code_cloud.period_exports x
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.actor,x.id)=(o,w,e,a,rid) AND x.expires_at>statement_timestamp();
 IF NOT FOUND OR NOT zasp_code_cloud.period_export_visible(o,w,e,body) THEN RETURN 'null'; END IF;
 RETURN body;
END $retrieve$;

ALTER FUNCTION zasp_code_cloud.period_export_visible(text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.period_export_visible(text,text,text,jsonb) FROM PUBLIC;
ALTER FUNCTION zasp_authorization80.create_code_cloud_period_export(text,text,text,text,text,text,timestamptz,timestamptz) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.get_code_cloud_period_export(text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.create_code_cloud_period_export(text,text,text,text,text,text,timestamptz,timestamptz),zasp_authorization80.get_code_cloud_period_export(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.create_code_cloud_period_export(text,text,text,text,text,text,timestamptz,timestamptz),zasp_authorization80.get_code_cloud_period_export(text,text,text,text,text) TO zasp_discovery_api;
