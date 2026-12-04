-- One countable claim per provider delivery lease. Browser replays that reuse
-- an existing draft receipt do not open another lease or count as provider work.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.fix_delivery_claim_history (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 attempt_id text NOT NULL, lease_id text NOT NULL CHECK(public.zasp_valid_product_id(lease_id)),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(organization_id,workspace_id,environment_id,attempt_id,lease_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,attempt_id) REFERENCES zasp_code_cloud.fix_attempts ON DELETE CASCADE
);
ALTER TABLE zasp_code_cloud.fix_delivery_claim_history OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_code_cloud.fix_delivery_claim_history FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.record_fix_delivery_claim() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $lease$
BEGIN
 IF NEW.delivery_lease IS NOT NULL AND NEW.delivery_lease IS DISTINCT FROM OLD.delivery_lease THEN
  INSERT INTO zasp_code_cloud.fix_delivery_claim_history(organization_id,workspace_id,environment_id,attempt_id,lease_id)
  VALUES(NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.attempt_id,NEW.delivery_lease) ON CONFLICT DO NOTHING;
 END IF;
 RETURN NULL;
END $lease$;
ALTER FUNCTION zasp_code_cloud.record_fix_delivery_claim() OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.record_fix_delivery_claim() FROM PUBLIC;
CREATE OR REPLACE TRIGGER zasp_code_cloud_fix_delivery_claim AFTER UPDATE OF delivery_lease ON zasp_code_cloud.fix_attempts
 FOR EACH ROW EXECUTE FUNCTION zasp_code_cloud.record_fix_delivery_claim();

CREATE OR REPLACE FUNCTION zasp_code_cloud.period_remediation_reliability(o text,w text,e text,from_at timestamptz,to_at timestamptz,assets jsonb,evidence jsonb)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $report$
 WITH visible AS MATERIALIZED (
  SELECT c,c.finding_id,c.occurrence_id,c.first_seen,row.value
  FROM jsonb_array_elements(evidence) row(value) JOIN zasp_code_cloud.finding_occurrences c
   ON (c.organization_id,c.workspace_id,c.environment_id,c.occurrence_id)=(o,w,e,row.value->>'id')
  WHERE zasp_code_cloud.occurrence_visible(o,w,e,c.occurrence_id)
 ), visible_assets AS MATERIALIZED (
  SELECT row->>'id' id FROM jsonb_array_elements(assets) row
  WHERE zasp_authorization80.allowed(o,w,e,row->>'resource_kind',row->>'id')
 ), attempts AS MATERIALIZED (
  SELECT a.attempt_id,a.created_at,a.updated_at,a.external_receipt,a.state
  FROM zasp_code_cloud.fix_attempts a
  WHERE (a.organization_id,a.workspace_id,a.environment_id)=(o,w,e) AND a.created_at<to_at
   AND EXISTS(SELECT FROM visible v WHERE v.finding_id=a.finding_id)
   AND zasp_code_cloud.fix_occurrences_visible(o,w,e,a.finding_id,a.selection->'occurrence_ids')
   AND NOT EXISTS(SELECT FROM jsonb_array_elements_text(a.selection->'occurrence_ids') selected
    WHERE NOT EXISTS(SELECT FROM visible WHERE occurrence_id=selected))
 ), drafts AS (
  SELECT DISTINCT ON (a.external_receipt) a.created_at,a.updated_at
  FROM attempts a WHERE a.state='draft_opened' AND a.external_receipt IS NOT NULL
   AND a.updated_at>=from_at AND a.updated_at<to_at AND a.updated_at>=a.created_at
  ORDER BY a.external_receipt,a.updated_at,a.attempt_id
 ), claims AS (
  SELECT count(*) FILTER(WHERE h.recorded_at>=from_at) sample_count,
   count(*) FILTER(WHERE h.recorded_at>=from_at AND h.sequence>1) reclaims,
   count(DISTINCT h.attempt_id) FILTER(WHERE h.recorded_at>=from_at) attempts
  FROM (
   SELECT a.attempt_id,h.recorded_at,row_number() OVER(PARTITION BY a.attempt_id ORDER BY h.recorded_at,h.lease_id) sequence
   FROM attempts a JOIN zasp_code_cloud.fix_delivery_claim_history h
   ON(h.organization_id,h.workspace_id,h.environment_id,h.attempt_id)=(o,w,e,a.attempt_id)
   WHERE h.recorded_at<to_at
  ) h
 ), deployments AS MATERIALIZED (
  SELECT v.occurrence_id,p.ingested_at,p.observed_at,p.cursor_value,
   p.observed_at+make_interval(secs => (t.target->>'freshness_ns')::double precision/1000000000) fresh_until,
   p.payload->>'complete'='true' AND instances.replacement AND instances.affected mixed
  FROM visible v JOIN zasp_code_cloud.rollout_targets t
   ON (t.organization_id,t.workspace_id,t.environment_id,t.finding_id,t.occurrence_id)=(o,w,e,v.finding_id,v.occurrence_id)
  JOIN zasp_code_cloud.rollout_observations p
   ON (p.organization_id,p.workspace_id,p.environment_id,p.finding_id,p.occurrence_id,p.kind)=(o,w,e,v.finding_id,v.occurrence_id,'deployment')
  CROSS JOIN LATERAL (
   SELECT bool_or(i->>'digest'=t.target->>'replacement_digest') replacement,bool_or(i->>'digest'=t.target->>'affected_digest') affected
   FROM jsonb_array_elements(CASE WHEN jsonb_typeof(p.payload->'instances')='array' THEN p.payload->'instances' ELSE '[]'::jsonb END) i
   WHERE i->>'eligible'='true'
  ) instances
  WHERE p.ingested_at<to_at
 ), latest_deployments AS (
  SELECT DISTINCT ON (d.occurrence_id) d.* FROM deployments d ORDER BY d.occurrence_id,d.cursor_value DESC
 ), transitions AS MATERIALIZED (
  SELECT v.occurrence_id,v.first_seen,(r.receipt->>'recorded_at')::timestamptz recorded_at,r.receipt->>'disposition' disposition
  FROM visible v JOIN zasp_code_cloud.rollout_receipts r
   ON (r.organization_id,r.workspace_id,r.environment_id,r.finding_id,r.occurrence_id)=(o,w,e,v.finding_id,v.occurrence_id)
  WHERE (r.receipt->>'recorded_at')::timestamptz>=from_at AND (r.receipt->>'recorded_at')::timestamptz<to_at
   AND r.receipt->>'disposition' IN('verified','reopened')
 ), activity AS (
  SELECT occurrence_id,ingested_at at,false verified FROM deployments WHERE ingested_at>=from_at
  UNION ALL SELECT occurrence_id,recorded_at,disposition='verified' FROM transitions
 ), weekly AS (
  SELECT date_trunc('week',a.at AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' week_start,
   count(DISTINCT owner.value->>'owner') active_routing_owners,count(*) FILTER(WHERE a.verified) verified,
   count(*) FILTER(WHERE a.verified AND owner.value ? 'owner') verified_with_owner
  FROM activity a JOIN visible v USING(occurrence_id)
  LEFT JOIN LATERAL (
   SELECT state.value FROM (SELECT zasp_code_cloud.period_sla_at(v.c,a.at+interval '1 microsecond') value) state
   WHERE state.value->>'finding_id' IN (v.value#>>'{sla_at_start,finding_id}',v.value#>>'{sla_at_end,finding_id}')
    OR EXISTS(SELECT FROM jsonb_array_elements(v.value->'owner_history') event WHERE event->>'finding_id'=state.value->>'finding_id')
  ) owner ON true
  GROUP BY 1
 ), assessments AS MATERIALIZED (
  SELECT h.id,h.repository_id,h.requested_at,h.finished_at FROM zasp_code_cloud.github_assessments h
  JOIN visible_assets r ON r.id=h.repository_id
  WHERE (h.organization_id,h.workspace_id,h.environment_id,h.status)=(o,w,e,'complete')
   AND h.finished_at>=from_at AND h.finished_at<to_at AND h.finished_at>=h.requested_at
 ), assessment_applications AS MATERIALIZED (
  SELECT h.id assessment_id,a.application_id FROM assessments h JOIN zasp_code_cloud.application_assets a
   ON (a.organization_id,a.workspace_id,a.environment_id,a.subject_id)=(o,w,e,h.repository_id)
  WHERE a.subject_kind IN('tool','asset') AND a.observed_at<=h.finished_at
 ), assessed_apps AS (
  SELECT application_id FROM assessment_applications
  UNION
  SELECT r.normalized#>>'{claim,application_id}' FROM zasp_code_cloud.assessment_reports r
  WHERE (r.organization_id,r.workspace_id,r.environment_id)=(o,w,e) AND r.recorded_at>=from_at AND r.recorded_at<to_at
   AND r.normalized->>'coverage'='complete' AND EXISTS(SELECT FROM jsonb_array_elements(r.observation_ids) item
    JOIN visible v ON (v.finding_id,v.occurrence_id)=(item->>'finding_id',item->>'occurrence_id'))
 ), pull_checks AS MATERIALIZED (
  SELECT j.observed_at,j.assessed_at,j.required_conclusion,j.enforcement,j.base_branch,j.required_run,b.required_branches
  FROM zasp_code_cloud.github_check_jobs j JOIN visible_assets a ON a.id=j.repository_id
  JOIN zasp_code_cloud.github_check_bindings b USING(organization_id,workspace_id,environment_id,integration_id,repository_id,generation)
  WHERE (j.organization_id,j.workspace_id,j.environment_id)=(o,w,e) AND j.state IN('complete','partial')
   AND j.advisory_run IS NOT NULL AND j.assessed_at>=greatest(j.observed_at,from_at) AND j.assessed_at<to_at
   AND zasp_code_cloud.github_check_binding_valid(b)
 )
 SELECT jsonb_build_object(
  'draft_links',(SELECT count(*) FROM drafts),
  'draft_link_latency_seconds_p95',(SELECT percentile_disc(0.95) WITHIN GROUP(ORDER BY floor(extract(epoch FROM updated_at-created_at))) FROM drafts),
  'delivery_claims',claims.sample_count,'delivery_reclaims',claims.reclaims,'attempts_with_delivery_claim',claims.attempts,
  'deployment_observations',(SELECT count(*) FROM deployments WHERE ingested_at>=from_at),
  'mixed_rollout_observations',(SELECT count(*) FROM deployments WHERE ingested_at>=from_at AND mixed),
  'verified_occurrences',(SELECT count(*) FROM transitions WHERE disposition='verified'),
  'reopened_occurrences',(SELECT count(*) FROM transitions WHERE disposition='reopened'),
  'time_to_verify_seconds_p95',(SELECT percentile_disc(0.95) WITHIN GROUP(ORDER BY floor(extract(epoch FROM recorded_at-first_seen)))
   FROM transitions WHERE disposition='verified' AND recorded_at>=first_seen),
  'time_to_verify_samples',(SELECT count(*) FROM transitions WHERE disposition='verified' AND recorded_at>=first_seen),
  'deployment_targets_with_evidence',(SELECT count(*) FROM latest_deployments),
  'stale_deployment_targets',(SELECT count(*) FROM latest_deployments WHERE fresh_until<=to_at),
  'stale_deployment_age_seconds_p95',(SELECT percentile_disc(0.95) WITHIN GROUP(ORDER BY floor(extract(epoch FROM to_at-fresh_until)))
   FROM latest_deployments WHERE fresh_until<=to_at),
  'fresh_mixed_deployment_targets',(SELECT count(*) FROM latest_deployments WHERE mixed AND fresh_until>to_at),
  'mixed_observation_age_seconds_p95',(SELECT percentile_disc(0.95) WITHIN GROUP(ORDER BY floor(extract(epoch FROM to_at-observed_at)))
   FROM latest_deployments WHERE mixed AND fresh_until>to_at),
  'completed_github_assessments',(SELECT count(*) FROM assessments),
  'unattributed_github_assessments',(SELECT count(*) FROM assessments h WHERE NOT EXISTS(SELECT FROM assessment_applications a WHERE a.assessment_id=h.id)),
  'github_assessment_turnaround_seconds_p95',(SELECT percentile_disc(0.95) WITHIN GROUP(ORDER BY floor(extract(epoch FROM finished_at-requested_at))) FROM assessments),
  'assessed_applications',(SELECT count(application_id) FROM assessed_apps),
  'check_publication_samples',(SELECT count(*) FROM pull_checks),
  'check_publication_latency_seconds_p95',(SELECT percentile_disc(0.95) WITHIN GROUP(ORDER BY floor(extract(epoch FROM assessed_at-observed_at))) FROM pull_checks),
  'required_failure_checks',(SELECT count(*) FROM pull_checks WHERE enforcement='required' AND required_run IS NOT NULL
   AND required_conclusion='failure' AND base_branch=ANY(required_branches)),
  'weekly_rollout_activity',(SELECT coalesce(jsonb_agg(to_jsonb(s) ORDER BY s.week_start),'[]'::jsonb) FROM weekly s),
  'unmeasured',jsonb_strip_nulls(jsonb_build_object('pr_merges','qualified_merge_receipt_unavailable',
   'check_latency_p95',CASE WHEN NOT EXISTS(SELECT FROM pull_checks) THEN 'qualified_check_sample_unavailable' END,
   'false_blocks','independent_block_labels_unavailable','cost_per_assessed_application','attributed_cost_unavailable')))
 FROM claims
$report$;
ALTER FUNCTION zasp_code_cloud.period_remediation_reliability(text,text,text,timestamptz,timestamptz,jsonb,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.period_remediation_reliability(text,text,text,timestamptz,timestamptz,jsonb,jsonb) FROM PUBLIC;
