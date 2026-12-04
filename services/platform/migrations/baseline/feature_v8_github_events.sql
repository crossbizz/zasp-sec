-- The provider HTTP boundary authenticates the exact body before it calls
-- this fixed admission function. Provider identity is checked again here.
CREATE OR REPLACE FUNCTION zasp_code_cloud.record_github_installation_event(app bigint,installation bigint,account bigint,delivery uuid,body_digest_value text,action_value text,observed timestamptz,removed bigint[])
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $event$
DECLARE scope_row record; schedule_row zasp_temporal72.schedules%ROWTYPE; inserted integer; seed text;
BEGIN
 IF app IS NULL OR app NOT BETWEEN 1 AND 9007199254740991 OR installation IS NULL OR installation NOT BETWEEN 1 AND 9007199254740991
  OR account IS NULL OR account NOT BETWEEN 1 AND 9007199254740991 OR delivery IS NULL OR body_digest_value IS NULL OR body_digest_value!~'^[0-9a-f]{64}$'
  OR action_value IS NULL OR action_value NOT IN('created','deleted','suspend','unsuspend','new_permissions_accepted','added','removed')
  OR observed IS NULL OR observed<clock_timestamp()-interval '15 minutes' OR observed>clock_timestamp()+interval '1 minute'
  OR removed IS NULL OR cardinality(removed)>10000 OR EXISTS(SELECT FROM unnest(removed) n WHERE n IS NULL OR n NOT BETWEEN 1 AND 9007199254740991) THEN
  RETURN false;
 END IF;
 WITH matches AS MATERIALIZED (
  SELECT c.organization_id,c.workspace_id,c.environment_id,c.integration_id,c.id AS credential_id FROM public.zasp_connector_credentials c
  WHERE c.provider='github' AND c.credential_class='github_installation_reference' AND c.status='active' AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
   AND c.metadata->>'source'='nango' AND c.metadata->>'app_id'=app::text AND c.metadata->>'installation_id'=installation::text AND c.metadata->>'account_id'=account::text
   AND EXISTS(SELECT FROM public.zasp_integration_connections x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.integration_id,x.provider,x.state,x.connection_reference)=
     (c.organization_id,c.workspace_id,c.environment_id,c.integration_id,'github','verified',c.credential_reference)) FOR SHARE)
 SELECT * INTO scope_row FROM matches WHERE (SELECT count(*) FROM matches)=1;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('/',scope_row.organization_id,scope_row.workspace_id,scope_row.environment_id,scope_row.integration_id,'github-delivery'),0));
 INSERT INTO zasp_code_cloud.github_installation_events(app_id,installation_id,account_id,delivery_id,body_digest,organization_id,workspace_id,environment_id,integration_id,credential_id,action,observed_at,removed_repository_ids)
 VALUES(app,installation,account,delivery,body_digest_value,scope_row.organization_id,scope_row.workspace_id,scope_row.environment_id,scope_row.integration_id,scope_row.credential_id,action_value,observed,removed)
 ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS inserted=ROW_COUNT;
 IF inserted=0 THEN RETURN false; END IF;

 -- Reuse the enabled schedule's product admission and transactional outbox.
 -- The event never edits the schedule anchor, changes grants, or asserts a
 -- repository is present. Fresh provider inventory clears a stale signal.
 SELECT * INTO schedule_row FROM zasp_temporal72.schedules s WHERE (s.organization_id,s.workspace_id,s.environment_id,s.integration_id,s.state)=
  (scope_row.organization_id,scope_row.workspace_id,scope_row.environment_id,scope_row.integration_id,'enabled') FOR SHARE;
 IF FOUND AND NOT EXISTS(SELECT FROM zasp_temporal72.runs r WHERE (r.organization_id,r.workspace_id,r.environment_id,r.integration_id)=
  (scope_row.organization_id,scope_row.workspace_id,scope_row.environment_id,scope_row.integration_id) AND r.state IN('admitted','collecting','applying') AND r.deadline>clock_timestamp()) THEN
  seed:=concat_ws(chr(31),schedule_row.id,scope_row.integration_id,body_digest_value);
  BEGIN
   PERFORM zasp_temporal72.admit(scope_row.organization_id,scope_row.workspace_id,scope_row.environment_id,schedule_row.id,scope_row.integration_id,
    public.zasp_discovery_canonical_id(scope_row.organization_id,scope_row.workspace_id,scope_row.environment_id,'github_delivery_sync',seed),
    public.zasp_discovery_canonical_id(scope_row.organization_id,scope_row.workspace_id,scope_row.environment_id,'github_delivery_job',seed),
    public.zasp_discovery_canonical_id(scope_row.organization_id,scope_row.workspace_id,scope_row.environment_id,'github_delivery_outbox',seed),
    body_digest_value,decode(body_digest_value,'hex'),'schedule',schedule_row.parser_version,schedule_row.tool_version,schedule_row.id,observed);
  EXCEPTION WHEN insufficient_privilege THEN
   -- A provider grant can move while the event is being recorded. Preserve
   -- the verified freshness signal; periodic discovery remains independent.
   NULL;
  END;
 END IF;
 RETURN true;
END $event$;

ALTER FUNCTION zasp_code_cloud.record_github_installation_event(bigint,bigint,bigint,uuid,text,text,timestamptz,bigint[]) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.record_github_installation_event(bigint,bigint,bigint,uuid,text,text,timestamptz,bigint[]) FROM PUBLIC;
GRANT USAGE ON SCHEMA zasp_code_cloud TO zasp_discovery_api;
GRANT EXECUTE ON FUNCTION zasp_code_cloud.record_github_installation_event(bigint,bigint,bigint,uuid,text,text,timestamptz,bigint[]) TO zasp_discovery_api;
