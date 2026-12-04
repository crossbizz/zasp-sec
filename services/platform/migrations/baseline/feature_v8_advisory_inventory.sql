CREATE INDEX IF NOT EXISTS rollout_targets_workload_advisory ON zasp_code_cloud.rollout_targets
 (organization_id,workspace_id,environment_id,workload_id,(target->>'advisory'));

-- An advisory view starts at inventory. Receipt enrollment is evidence for an
-- exact workload and container, never an eligibility condition for the list.
CREATE OR REPLACE FUNCTION zasp_authorization80.advisory_inventory(o text,w text,e text,advisory text,after_id text,n integer) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $impact$
DECLARE result jsonb;
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['listAdvisoryImpact'],'view');
 IF NOT coalesce(zasp_authorization80.context()->'collection'='true'::jsonb
  AND advisory~'^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$' AND n BETWEEN 1 AND 100
  AND (after_id IS NULL OR public.zasp_valid_product_id(after_id)),false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid advisory inventory query'; END IF;

 WITH candidates AS MATERIALIZED (
  SELECT v.id,v.display_name,v.product_kind FROM public.zasp_inventory_entities v
  WHERE (v.organization_id,v.workspace_id,v.environment_id,v.state,v.winning_provider)=(o,w,e,'active','kubernetes')
   AND v.product_kind IN('runtime','asset') AND (after_id IS NULL OR v.id>after_id)
   AND zasp_authorization80.allowed(o,w,e,v.product_kind,v.id)
   AND EXISTS(SELECT 1 FROM public.zasp_inventory_source_observations s
    WHERE (s.organization_id,s.workspace_id,s.environment_id,s.entity_id,s.integration_id,s.source)=(o,w,e,v.id,v.winning_integration_id,v.winning_source)
     AND s.source_kind='kubernetes_workload' AND s.source_state='present')
  ORDER BY v.id LIMIT n+1
 ), page AS MATERIALIZED (
  SELECT x.* FROM candidates x ORDER BY x.id LIMIT n
 ), items AS (
  SELECT v.id,jsonb_strip_nulls(jsonb_build_object('workload_id',v.id,'workload_name',v.display_name,'workload_kind',v.product_kind,
   'impact',CASE WHEN proof.impact='affected' THEN 'affected' ELSE 'unknown' END,'evidence',proof.value,
   'source_link',zasp_code_cloud.advisory_source_link(o,w,e,v.id))) AS data
  FROM page v LEFT JOIN LATERAL (
   SELECT assessed.impact,jsonb_build_object('finding_id',t.finding_id,'occurrence_id',t.occurrence_id,
    'container_name',t.target->>'container_name','digest',t.target->>'replacement_digest','impact',assessed.impact,
    'deployment_observed_at',t.checkpoint#>>'{deployment,observed_at}',
    'assessment_observed_at',report.observed_at,
    'fresh_until',least(t.deployment_fresh_until,t.assessment_fresh_until,p.expires_at,credential.expires_at)) AS value
   FROM zasp_code_cloud.rollout_targets t JOIN zasp_code_cloud.finding_occurrences c
    ON (c.organization_id,c.workspace_id,c.environment_id,c.finding_id,c.occurrence_id,c.subject_kind,c.subject_id)=
     (o,w,e,t.finding_id,t.occurrence_id,v.product_kind,v.id)
   JOIN zasp_code_cloud.assessment_producers p
    ON (p.organization_id,p.workspace_id,p.environment_id,p.producer_id)=(o,w,e,t.target->>'assessment_reader_id')
    AND p.revoked_at IS NULL AND p.expires_at>transaction_timestamp()
    AND p.subject->>'image_digest'=t.target->>'replacement_digest'
   JOIN public.zasp_product_api_tokens credential
    ON (credential.organization_id,credential.workspace_id,credential.environment_id,credential.id)=(o,w,e,p.credential_id)
    AND credential.revoked_at IS NULL AND credential.expires_at>transaction_timestamp()
    AND credential.permissions='["submit_assessment_reports"]'::jsonb
   JOIN LATERAL (
    SELECT r.receipt,r.normalized->>'coverage' AS coverage,(r.normalized#>>'{claim,observed_at}')::timestamptz AS observed_at
    FROM zasp_code_cloud.assessment_reports r
    WHERE (r.organization_id,r.workspace_id,r.environment_id,r.producer_id,r.producer_version)=(o,w,e,p.producer_id,p.version)
     AND r.normalized#>>'{claim,application_id}'=p.application_id AND r.normalized#>>'{claim,format}'='cyclonedx'
     AND r.normalized#>'{claim,subject}'=p.subject
    ORDER BY (r.normalized#>>'{claim,observed_at}')::timestamptz DESC,r.recorded_at DESC,r.replay_key LIMIT 1
   ) report ON true
   -- The stored deployment and SBOM are for one container. A positive match
   -- can establish workload impact. A no-match covers just that container and
   -- its assessed digest. The enrollment's original digest is only a target.
   CROSS JOIN LATERAL (SELECT CASE WHEN t.checkpoint#>>'{assessment,affected}'='true'
    OR (t.checkpoint#>'{assessment,versions}') ? (t.target->>'affected_version')
    THEN 'affected' ELSE 'assessed_without_match' END AS impact) assessed
   WHERE (t.organization_id,t.workspace_id,t.environment_id,t.workload_id,t.target->>'advisory')=(o,w,e,v.id,advisory)
    AND c.surface='runtime' AND zasp_code_cloud.occurrence_visible(o,w,e,t.occurrence_id)
    AND t.deployment_fresh_until>transaction_timestamp() AND t.checkpoint#>>'{deployment,complete}'='true'
    AND (t.status->>'eligible')::integer>0 AND (t.status->>'on_replacement')::integer>0
    AND t.assessment_fresh_until>transaction_timestamp()
    AND t.checkpoint#>>'{assessment,digest}'=t.target->>'replacement_digest'
    AND t.checkpoint#>>'{assessment,report_receipt}'=report.receipt
    AND t.checkpoint#>>'{assessment,complete}'='true' AND report.coverage='complete' AND report.observed_at<=transaction_timestamp()
   ORDER BY (assessed.impact='affected') DESC,t.deployment_fresh_until DESC,t.finding_id,t.occurrence_id LIMIT 1
  ) proof ON true
 )
 SELECT jsonb_build_object('items',coalesce((SELECT jsonb_agg(data ORDER BY id) FROM items),'[]'::jsonb),
  'next_id',CASE WHEN (SELECT count(*) FROM candidates)>n THEN (SELECT max(id) FROM page) END) INTO result;
 RETURN result;
END $impact$;

ALTER FUNCTION zasp_authorization80.advisory_inventory(text,text,text,text,text,integer) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.advisory_inventory(text,text,text,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.advisory_inventory(text,text,text,text,text,integer) TO zasp_discovery_api;
