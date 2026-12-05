-- A source retirement preserves only scoped lifecycle metadata. GitHub
-- repository assessment inputs and their projections expire under the owning
-- environment's existing Data & Retention controls.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.github_source_retirements (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 integration_id text NOT NULL CHECK(public.zasp_valid_product_id(integration_id)),
 disconnected_at timestamptz NOT NULL,
 purged_at timestamptz, policy_version bigint CHECK(policy_version>0),
 assessments_removed bigint CHECK(assessments_removed>=0), occurrences_removed bigint CHECK(occurrences_removed>=0),
 PRIMARY KEY(organization_id,workspace_id,environment_id,integration_id),
 CHECK((purged_at IS NULL AND policy_version IS NULL AND assessments_removed IS NULL AND occurrences_removed IS NULL)
   OR (purged_at>=disconnected_at AND policy_version IS NOT NULL AND assessments_removed IS NOT NULL AND occurrences_removed IS NOT NULL))
);
ALTER TABLE zasp_code_cloud.github_source_retirements OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.github_source_retirements ENABLE ROW LEVEL SECURITY;
ALTER TABLE zasp_code_cloud.github_source_retirements FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE zasp_code_cloud.github_source_retirements FROM PUBLIC;
DROP POLICY IF EXISTS authority ON zasp_code_cloud.github_source_retirements;
CREATE POLICY authority ON zasp_code_cloud.github_source_retirements TO zasp_discovery_authority USING(true) WITH CHECK(true);

CREATE OR REPLACE FUNCTION zasp_code_cloud.disconnect_github_source() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $disconnect$
BEGIN
 -- The connector writes its public revoking state before the typed row
 -- enters degraded. Other degraded states remain eligible for recovery.
 IF NEW.kind<>'github' OR NOT (NEW.state='deleted' OR NEW.state='degraded' AND EXISTS(
  SELECT FROM public.zasp_workflow_records r
  WHERE (r.organization_id,r.workspace_id,r.environment_id,r.kind,r.id)=(NEW.organization_id,NEW.workspace_id,NEW.environment_id,'integration',NEW.id)
    AND r.deleted_at IS NULL AND r.body->>'status'='revoking')) THEN RETURN NULL; END IF;
 INSERT INTO zasp_code_cloud.github_source_retirements(organization_id,workspace_id,environment_id,integration_id,disconnected_at)
 VALUES(NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.id,clock_timestamp()) ON CONFLICT DO NOTHING;
 WITH cancellable AS MATERIALIZED (
  SELECT h.id FROM zasp_code_cloud.github_assessments h
  WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.id)
    AND h.status IN('queued','running') FOR UPDATE SKIP LOCKED
 ) UPDATE zasp_code_cloud.github_assessments h SET status='unknown',lease=NULL,lease_expires_at=NULL,
   finished_at=clock_timestamp(),receipt='{"reason":"source_disconnected"}'::jsonb
   WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.id)
     AND h.id IN(SELECT id FROM cancellable);
 RETURN NULL;
END $disconnect$;
ALTER FUNCTION zasp_code_cloud.disconnect_github_source() OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.disconnect_github_source() FROM PUBLIC;
CREATE OR REPLACE TRIGGER zasp_v8_disconnect_github_source AFTER UPDATE OF state ON public.zasp_integrations
 FOR EACH ROW EXECUTE FUNCTION zasp_code_cloud.disconnect_github_source();

-- Existing deployments can have already completed the connector deletion.
INSERT INTO zasp_code_cloud.github_source_retirements(organization_id,workspace_id,environment_id,integration_id,disconnected_at)
 SELECT organization_id,workspace_id,environment_id,id,deleted_at FROM public.zasp_integrations
 WHERE kind='github' AND state='deleted' AND deleted_at IS NOT NULL ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION zasp_code_cloud.fence_disconnected_github_assessment() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $assessment$
BEGIN
 IF NEW.status<>'unknown' AND EXISTS(SELECT FROM zasp_code_cloud.github_source_retirements r
  WHERE (r.organization_id,r.workspace_id,r.environment_id,r.integration_id)=(NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.integration_id)) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='GitHub assessment source retired';
 END IF;
 RETURN NEW;
END $assessment$;
ALTER FUNCTION zasp_code_cloud.fence_disconnected_github_assessment() OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.fence_disconnected_github_assessment() FROM PUBLIC;
CREATE OR REPLACE TRIGGER zasp_v8_fence_disconnected_github_assessment BEFORE INSERT OR UPDATE OF status ON zasp_code_cloud.github_assessments
 FOR EACH ROW EXECUTE FUNCTION zasp_code_cloud.fence_disconnected_github_assessment();

CREATE OR REPLACE FUNCTION zasp_code_cloud.fence_retired_github_delivery() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $delivery$
BEGIN
 IF TG_TABLE_NAME='zasp_finding_ticket_deliveries' THEN
  -- A mixed-source finding can still route work on its independently
  -- retained occurrences. A retired-only finding cannot start a delivery.
  IF NEW.state='reserved' AND coalesce((SELECT bool_and(retired.integration_id IS NOT NULL)
   FROM zasp_code_cloud.finding_occurrences c LEFT JOIN zasp_code_cloud.github_assessments h
    ON (h.organization_id,h.workspace_id,h.environment_id,h.id)=(c.organization_id,c.workspace_id,c.environment_id,c.evidence_id) AND c.surface='repository'
   LEFT JOIN zasp_code_cloud.github_source_retirements retired
    ON (retired.organization_id,retired.workspace_id,retired.environment_id,retired.integration_id)=(h.organization_id,h.workspace_id,h.environment_id,h.integration_id)
   WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id)=(NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.finding_id)),false)
  THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='finding ticket source retired'; END IF;
 ELSIF NEW.state='queued' AND EXISTS(
  SELECT FROM zasp_code_cloud.fix_proposals p JOIN zasp_code_cloud.github_assessments h
   ON (h.organization_id,h.workspace_id,h.environment_id,h.id)=(p.organization_id,p.workspace_id,p.environment_id,p.producer_assessment_id)
  JOIN zasp_code_cloud.github_source_retirements retired
   ON (retired.organization_id,retired.workspace_id,retired.environment_id,retired.integration_id)=(h.organization_id,h.workspace_id,h.environment_id,h.integration_id)
  WHERE (p.organization_id,p.workspace_id,p.environment_id,p.finding_id,p.proposal_id)=(NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.finding_id,NEW.proposal_id))
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='finding Fix source retired'; END IF;
 RETURN NEW;
END $delivery$;
ALTER FUNCTION zasp_code_cloud.fence_retired_github_delivery() OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.fence_retired_github_delivery() FROM PUBLIC;
CREATE OR REPLACE TRIGGER zasp_v8_fence_retired_ticket BEFORE INSERT OR UPDATE OF state ON public.zasp_finding_ticket_deliveries
 FOR EACH ROW EXECUTE FUNCTION zasp_code_cloud.fence_retired_github_delivery();
CREATE OR REPLACE TRIGGER zasp_v8_fence_retired_fix BEFORE INSERT OR UPDATE OF state,delivery_lease ON zasp_code_cloud.fix_attempts
 FOR EACH ROW EXECUTE FUNCTION zasp_code_cloud.fence_retired_github_delivery();

-- A locked job can outlive the disconnect update. Its old lease and pending
-- check runs lose admission at the next scoped boundary.
CREATE OR REPLACE FUNCTION zasp_code_cloud.github_scan_valid(job zasp_code_cloud.github_assessments)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $valid$
 SELECT NOT EXISTS(SELECT FROM zasp_code_cloud.github_source_retirements retired
   WHERE (retired.organization_id,retired.workspace_id,retired.environment_id,retired.integration_id)=
         (job.organization_id,job.workspace_id,job.environment_id,job.integration_id))
  AND EXISTS(SELECT FROM zasp_code_cloud.github_selections s
   JOIN LATERAL zasp_code_cloud.github_repositories(job.organization_id,job.workspace_id,job.environment_id,job.integration_id) r ON r.id=s.repository_id
   WHERE (s.organization_id,s.workspace_id,s.environment_id,s.integration_id,s.repository_id,s.enabled)=(job.organization_id,job.workspace_id,job.environment_id,job.integration_id,job.repository_id,true)
    AND (r.active,r.native_id,r.installation_id,r.owner_id,r.credential_id)=(true,job.provider_repository_id,job.installation_id,job.owner_id,job.credential_id))
$valid$;

-- Run using the installed owner connection, scoped to one retired GitHub
-- integration. Policy remains authoritative through the transaction. The
-- tombstone contains neither file locations nor provider receipt payloads.
CREATE OR REPLACE FUNCTION zasp_code_cloud.purge_retired_github_source(o text,w text,e text,i text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $purge$
DECLARE retired zasp_code_cloud.github_source_retirements%ROWTYPE; policy public.zasp_data_controls%ROWTYPE;
 job_ids text[]; occurrence_ids text[]; empty_groups text[]; proposal record; attempt_ids text[];
 at_value timestamptz:=clock_timestamp(); assessments bigint; occurrences bigint;
BEGIN
 IF session_user<>'zasp_operator' OR NOT EXISTS(SELECT FROM pg_catalog.pg_database WHERE datname=current_database() AND datdba=session_user::regrole)
 THEN RAISE insufficient_privilege; END IF;
 IF NOT coalesce(public.zasp_valid_product_id(o) AND public.zasp_valid_product_id(w) AND public.zasp_valid_product_id(e) AND public.zasp_valid_product_id(i),false)
 THEN RAISE invalid_parameter_value; END IF;
 SELECT * INTO retired FROM zasp_code_cloud.github_source_retirements r
 WHERE (r.organization_id,r.workspace_id,r.environment_id,r.integration_id)=(o,w,e,i) FOR UPDATE;
 IF NOT FOUND THEN RETURN 'null'::jsonb; END IF;
 IF retired.purged_at IS NOT NULL THEN RETURN to_jsonb(retired); END IF;
 SELECT * INTO policy FROM public.zasp_data_controls c WHERE (c.organization_id,c.workspace_id,c.environment_id)=(o,w,e) FOR SHARE;
 IF NOT FOUND OR NOT policy.deletion_enabled OR retired.disconnected_at+make_interval(days=>policy.retention_days)>at_value
 THEN RETURN jsonb_build_object('state','retained'); END IF;
 -- A pending provider acknowledgement fences work but cannot authorize purge.
 PERFORM 1 FROM public.zasp_integrations r WHERE (r.organization_id,r.workspace_id,r.environment_id,r.id,r.kind,r.state)=(o,w,e,i,'github','deleted') FOR SHARE;
 IF NOT FOUND THEN RETURN jsonb_build_object('state','provider_revocation_pending'); END IF;

 SELECT coalesce(array_agg(h.id),ARRAY[]::text[]) INTO job_ids FROM zasp_code_cloud.github_assessments h
 WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i);
 SELECT coalesce(array_agg(c.occurrence_id),ARRAY[]::text[]) INTO occurrence_ids FROM zasp_code_cloud.finding_occurrences c
 WHERE (c.organization_id,c.workspace_id,c.environment_id,c.surface)=(o,w,e,'repository') AND c.evidence_id=ANY(job_ids);
 SELECT coalesce(array_agg(DISTINCT gone.finding_id),ARRAY[]::text[]) INTO empty_groups
 FROM zasp_code_cloud.finding_occurrences gone
 WHERE (gone.organization_id,gone.workspace_id,gone.environment_id)=(o,w,e) AND gone.occurrence_id=ANY(occurrence_ids)
 AND NOT EXISTS(SELECT FROM zasp_code_cloud.finding_occurrences remaining
  WHERE (remaining.organization_id,remaining.workspace_id,remaining.environment_id,remaining.finding_id)=(o,w,e,gone.finding_id)
   AND NOT remaining.occurrence_id=ANY(occurrence_ids));

 FOR proposal IN SELECT p.finding_id,p.proposal_id FROM zasp_code_cloud.fix_proposals p
  WHERE (p.organization_id,p.workspace_id,p.environment_id)=(o,w,e) AND
  (p.producer_assessment_id=ANY(job_ids) OR p.finding_id=ANY(empty_groups) OR p.body#>>'{cloud,occurrence_id}'=ANY(occurrence_ids) OR EXISTS(
   SELECT FROM jsonb_array_elements(coalesce(p.body#>'{source,targets}','[]'::jsonb)) target WHERE target->>'occurrence_id'=ANY(occurrence_ids)))
 LOOP
  SELECT coalesce(array_agg(a.attempt_id),ARRAY[]::text[]) INTO attempt_ids FROM zasp_code_cloud.fix_attempts a
  WHERE (a.organization_id,a.workspace_id,a.environment_id,a.finding_id,a.proposal_id)=(o,w,e,proposal.finding_id,proposal.proposal_id);
  DELETE FROM zasp_code_cloud.fix_review_events a WHERE (a.organization_id,a.workspace_id,a.environment_id)=(o,w,e) AND a.attempt_id=ANY(attempt_ids);
  DELETE FROM zasp_code_cloud.fix_request_keys a WHERE (a.organization_id,a.workspace_id,a.environment_id)=(o,w,e) AND a.attempt_id=ANY(attempt_ids);
  DELETE FROM zasp_code_cloud.fix_attempts a WHERE (a.organization_id,a.workspace_id,a.environment_id)=(o,w,e) AND a.attempt_id=ANY(attempt_ids);
  DELETE FROM zasp_code_cloud.fix_proposals p WHERE (p.organization_id,p.workspace_id,p.environment_id,p.finding_id,p.proposal_id)=(o,w,e,proposal.finding_id,proposal.proposal_id);
 END LOOP;

 DELETE FROM zasp_code_cloud.period_exports x WHERE (x.organization_id,x.workspace_id,x.environment_id)=(o,w,e) AND (
  EXISTS(SELECT FROM jsonb_array_elements(x.payload->'assets') item WHERE item->>'assessment_id'=ANY(job_ids)) OR
  EXISTS(SELECT FROM jsonb_array_elements(x.payload->'occurrences') item WHERE item->>'evidence_id'=ANY(job_ids) OR item->>'id'=ANY(occurrence_ids)));
 DELETE FROM zasp_code_cloud.period_occurrence_history h WHERE (h.organization_id,h.workspace_id,h.environment_id)=(o,w,e) AND h.evidence_id=ANY(job_ids);
 DELETE FROM zasp_code_cloud.finding_projection_outbox h WHERE (h.organization_id,h.workspace_id,h.environment_id)=(o,w,e) AND h.evidence_id=ANY(job_ids);
 -- Expired evidence tied to a surviving group cannot remain as its legacy
 -- first evidence. Use the earliest remaining authoritative observation.
 UPDATE public.zasp_risk_finding_evidence h SET evidence_id=(SELECT c.evidence_id FROM zasp_code_cloud.finding_occurrences c
  WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id)=(o,w,e,h.finding_id)
    AND NOT c.occurrence_id=ANY(occurrence_ids) ORDER BY c.first_seen,c.occurrence_id LIMIT 1)
 WHERE (h.organization_id,h.workspace_id,h.environment_id)=(o,w,e) AND h.evidence_id=ANY(job_ids)
  AND NOT h.finding_id=ANY(empty_groups) AND EXISTS(SELECT FROM zasp_code_cloud.finding_occurrences c
   WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id)=(o,w,e,h.finding_id) AND NOT c.occurrence_id=ANY(occurrence_ids));
 DELETE FROM zasp_code_cloud.finding_occurrences c WHERE (c.organization_id,c.workspace_id,c.environment_id)=(o,w,e) AND c.occurrence_id=ANY(occurrence_ids);
 GET DIAGNOSTICS occurrences=ROW_COUNT;
 DELETE FROM public.zasp_finding_ticket_deliveries d WHERE (d.organization_id,d.workspace_id,d.environment_id)=(o,w,e) AND d.finding_id=ANY(empty_groups);
 DELETE FROM public.zasp_inventory_evidence d WHERE (d.organization_id,d.workspace_id,d.environment_id)=(o,w,e) AND d.finding_id=ANY(empty_groups);
 DELETE FROM public.zasp_risk_findings f WHERE (f.organization_id,f.workspace_id,f.environment_id,f.source)=(o,w,e,'code_cloud') AND f.id=ANY(empty_groups);

 DELETE FROM zasp_code_cloud.github_assessment_requests h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i);
 DELETE FROM zasp_code_cloud.github_assessments h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i);
 GET DIAGNOSTICS assessments=ROW_COUNT;
 DELETE FROM zasp_code_cloud.github_check_journal h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i);
 DELETE FROM zasp_code_cloud.github_check_jobs h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i);
 DELETE FROM zasp_code_cloud.github_check_bindings h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i);
 DELETE FROM zasp_code_cloud.github_selections h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i);
 DELETE FROM zasp_code_cloud.github_installation_events h WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i);
 UPDATE zasp_code_cloud.github_source_retirements r SET purged_at=at_value,policy_version=policy.version,
  assessments_removed=assessments,occurrences_removed=occurrences
 WHERE (r.organization_id,r.workspace_id,r.environment_id,r.integration_id)=(o,w,e,i) RETURNING * INTO retired;
 RETURN to_jsonb(retired);
END $purge$;
ALTER FUNCTION zasp_code_cloud.purge_retired_github_source(text,text,text,text) OWNER TO zasp_operator;
REVOKE ALL ON FUNCTION zasp_code_cloud.purge_retired_github_source(text,text,text,text) FROM PUBLIC;
