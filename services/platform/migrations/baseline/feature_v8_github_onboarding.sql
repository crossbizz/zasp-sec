CREATE OR REPLACE FUNCTION zasp_authorization80.github_onboarding_sources(o text,w text,e text,i text)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $metrics$
DECLARE attempts jsonb; assessments jsonb;
 until_at timestamptz:=statement_timestamp(); from_at timestamptz:=until_at-interval '720 hours';
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['listGitHubRepositories'],'view');
 IF zasp_authorization80.context()#>>'{path_parameters,id}' IS DISTINCT FROM i OR NOT zasp_authorization80.allowed(o,w,e,'integration',i) THEN
  RAISE EXCEPTION USING ERRCODE='42501';
 END IF;
 SELECT coalesce(jsonb_agg(value ORDER BY value->>'id'),'[]'::jsonb) INTO attempts FROM (
  SELECT jsonb_build_object('id',a.id,'state',a.status,'started_at',a.created_at,
   'grant_confirmed_at',CASE WHEN a.status='succeeded' THEN a.completed_at END,
   'approval_requested_at',admin_request.occurred_at) AS value
  FROM public.zasp_connector_oauth_attempts a
  LEFT JOIN LATERAL (
   SELECT min(event.occurred_at) AS occurred_at FROM public.zasp_connector_audit event
   WHERE (event.organization_id,event.workspace_id,event.environment_id,event.integration_id,event.oauth_attempt_id,event.event_kind,event.reason_code)=
    (o,w,e,i,a.id,'effect_unknown','installation_approval_pending') AND event.occurred_at>=a.created_at
  ) admin_request ON true
  WHERE (a.organization_id,a.workspace_id,a.environment_id,a.integration_id,a.provider)=(o,w,e,i,'github')
   AND a.created_at>=from_at AND a.created_at<until_at
  ORDER BY a.id LIMIT 257
 ) scoped_attempts;
 SELECT coalesce(jsonb_agg(value ORDER BY value->>'id'),'[]'::jsonb) INTO assessments FROM (
  SELECT jsonb_build_object('id',h.id,'repository_id',h.repository_id,'grant_confirmed_at',c.created_at,
   'requested_at',h.requested_at,'finished_at',h.finished_at,'coverage',h.status,
   'entered_owned_queue',coalesce(h.receipt->'entered_owned_queue'='true'::jsonb,false)) AS value
  FROM zasp_code_cloud.github_assessments h
  JOIN public.zasp_connector_credentials c ON
   (c.organization_id,c.workspace_id,c.environment_id,c.integration_id,c.id,c.provider,c.credential_class)=
   (o,w,e,i,h.credential_id,'github','github_installation_reference')
  JOIN zasp_code_cloud.github_repositories(o,w,e,i) repo ON repo.id=h.repository_id
  WHERE (h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i) AND repo.active
   AND (zasp_authorization80.allowed(o,w,e,'tool',h.repository_id) OR zasp_authorization80.allowed(o,w,e,'asset',h.repository_id))
   AND c.created_at>=from_at
   AND h.requested_at>=c.created_at AND h.finished_at<until_at AND h.status IN('complete','partial','unknown')
  ORDER BY h.id LIMIT 2001
 ) scoped_assessments;
 IF jsonb_array_length(attempts)>256 OR jsonb_array_length(assessments)>2000 THEN RETURN 'null'; END IF;
 RETURN jsonb_build_object('from',from_at,'until',until_at,'attempts',attempts,'assessments',assessments);
END $metrics$;

ALTER FUNCTION zasp_authorization80.github_onboarding_sources(text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.github_onboarding_sources(text,text,text,text) FROM PUBLIC,zasp_discovery_api;
