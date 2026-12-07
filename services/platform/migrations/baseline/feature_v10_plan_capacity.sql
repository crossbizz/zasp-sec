-- A source is one integration in an environment. A pending setup holds its
-- slot until the associated OAuth work and credential cleanup have settled.
-- All increases in counted capacity take the grant's organization lock.
CREATE TABLE IF NOT EXISTS zasp_org_plan.connection_holds (
 organization_id text NOT NULL,
 workspace_id text NOT NULL,
 environment_id text NOT NULL,
 integration_id text NOT NULL,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(organization_id,workspace_id,environment_id,integration_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,integration_id)
  REFERENCES public.zasp_integrations(organization_id,workspace_id,environment_id,id) ON DELETE CASCADE
);
ALTER TABLE zasp_org_plan.connection_holds OWNER TO zasp_discovery_authority;
REVOKE ALL ON TABLE zasp_org_plan.connection_holds FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_org_plan.discovery_kind(kind_value text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
 SELECT kind_value IN('aws','kubernetes','github','okta','microsoft','salesforce','saas','gcp')
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.source_occupies_slot(o text,w text,e text,i text,s text) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $$
 SELECT s IN('active','authorizing','degraded') OR s IN('pending','disabled') AND (
  s='pending' AND NOT EXISTS(
   SELECT 1 FROM public.zasp_connector_effects x
   WHERE(x.organization_id,x.workspace_id,x.environment_id,x.integration_id)=(o,w,e,i)
     AND x.operation IN('authorize','pkce_cleanup'))
  AND NOT EXISTS(
   SELECT 1 FROM public.zasp_saas_connection_releases r
   WHERE(r.organization_id,r.workspace_id,r.environment_id,r.integration_id)=(o,w,e,i)
     AND r.reason='plan_required')
  OR EXISTS(
   SELECT 1 FROM public.zasp_connector_effects x
   WHERE(x.organization_id,x.workspace_id,x.environment_id,x.integration_id)=(o,w,e,i)
     AND x.operation IN('authorize','pkce_cleanup','revoke') AND x.status IN('pending','unknown'))
  OR EXISTS(
   SELECT 1 FROM public.zasp_connector_oauth_attempts a
   WHERE(a.organization_id,a.workspace_id,a.environment_id,a.integration_id)=(o,w,e,i)
     AND a.status IN('pending','consuming'))
  OR EXISTS(
   SELECT 1 FROM public.zasp_connector_credentials c
   WHERE(c.organization_id,c.workspace_id,c.environment_id,c.integration_id)=(o,w,e,i)
     AND c.status='active')
  OR EXISTS(
   SELECT 1 FROM public.zasp_integration_connections c
   WHERE(c.organization_id,c.workspace_id,c.environment_id,c.integration_id)=(o,w,e,i)
     AND c.state='verified')
  OR EXISTS(
   SELECT 1 FROM public.zasp_saas_connection_releases r
   WHERE(r.organization_id,r.workspace_id,r.environment_id,r.integration_id)=(o,w,e,i)
     AND r.status<>'released')
  OR EXISTS(
   SELECT 1 FROM public.zasp_saas_sign_in_attempts a
   WHERE(a.organization_id,a.workspace_id,a.environment_id,a.integration_id)=(o,w,e,i)
    AND a.status IN('pending','consumed','completed')
    AND NOT EXISTS(SELECT 1 FROM public.zasp_saas_connection_releases r
     WHERE(r.organization_id,r.workspace_id,r.environment_id,r.connection_reference)=(o,w,e,a.connection_reference)
       AND r.status='released'))
  OR s='pending' AND EXISTS(
   SELECT 1 FROM zasp_org_plan.connection_holds h
   WHERE(h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,i)
     AND h.expires_at>statement_timestamp())
 )
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.connection_usage(o text) RETURNS TABLE(active_connections bigint,reserved_connections bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $$
 SELECT count(*) FILTER(WHERE i.state IN('active','degraded')),
        count(*) FILTER(WHERE i.state NOT IN('active','degraded'))
 FROM public.zasp_integrations i
 WHERE i.organization_id=o AND i.deleted_at IS NULL AND zasp_org_plan.discovery_kind(i.kind)
 AND zasp_org_plan.source_occupies_slot(i.organization_id,i.workspace_id,i.environment_id,i.id,i.state)
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.require_capacity(o text,resource_value text,additional boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE plan record;used_value bigint;limit_value integer;
BEGIN
 PERFORM zasp_org_plan.lock_organization(o);
 SELECT * INTO STRICT plan FROM zasp_org_plan.effective(o);
 IF resource_value='discovery_connections' AND NOT plan.discovery_enabled THEN
  RAISE EXCEPTION USING ERRCODE='ZP001',MESSAGE='organization plan required';
 END IF;
 IF NOT additional THEN RETURN; END IF;
 CASE resource_value
 WHEN 'discovery_connections' THEN
  limit_value:=plan.discovery_connections;
  SELECT active_connections+reserved_connections INTO STRICT used_value FROM zasp_org_plan.connection_usage(o);
 WHEN 'workspaces' THEN
  limit_value:=plan.workspaces;
  SELECT count(*) INTO used_value FROM public.zasp_workspaces WHERE organization_id=o;
 WHEN 'environments' THEN
  limit_value:=plan.environments;
  SELECT count(*) INTO used_value FROM public.zasp_environments WHERE organization_id=o;
 ELSE
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid organization plan resource';
 END CASE;
 IF used_value>=limit_value THEN
  RAISE EXCEPTION USING ERRCODE='ZP002',MESSAGE='organization plan limit reached',
   DETAIL=jsonb_build_object('resource',resource_value,'limit',limit_value,'use',used_value)::text;
 END IF;
END $$;

-- The connector's native attempt and effect records own cleanup. A
-- short hold protects a renewed pending slot before any external call
-- can run and before the newly staged effects themselves hold the slot.
CREATE OR REPLACE FUNCTION zasp_org_plan.require_source(o text,w text,e text,i text,renew boolean) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE source public.zasp_integrations%ROWTYPE;occupied boolean;
BEGIN
 PERFORM zasp_org_plan.lock_organization(o);
 SELECT * INTO source FROM public.zasp_integrations x
 WHERE(x.organization_id,x.workspace_id,x.environment_id,x.id)=(o,w,e,i)
  AND x.state IN('pending','active','authorizing','degraded') AND x.deleted_at IS NULL;
 IF NOT FOUND THEN
  RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='integration unavailable';
 END IF;
 IF NOT zasp_org_plan.discovery_kind(source.kind) THEN
  PERFORM zasp_org_plan.require_capability(o,'delivery');
  RETURN;
 END IF;
 occupied:=zasp_org_plan.source_occupies_slot(o,w,e,i,source.state);
 PERFORM zasp_org_plan.require_capacity(o,'discovery_connections',NOT occupied AND renew);
 IF occupied THEN RETURN; END IF;
 IF NOT renew THEN
  RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='discovery source reservation expired';
 END IF;
 INSERT INTO zasp_org_plan.connection_holds(organization_id,workspace_id,environment_id,integration_id,expires_at)
 VALUES(o,w,e,i,clock_timestamp()+interval '10 minutes')
 ON CONFLICT(organization_id,workspace_id,environment_id,integration_id) DO UPDATE SET expires_at=EXCLUDED.expires_at;
END $$;

CREATE OR REPLACE FUNCTION zasp_org_plan.hierarchy_capacity_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 IF TG_OP='UPDATE' AND NEW.organization_id=OLD.organization_id THEN RETURN NEW; END IF;
 PERFORM zasp_org_plan.require_capacity(NEW.organization_id,TG_ARGV[0],true);
 RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION zasp_org_plan.integration_capacity_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE occupied boolean:=false;
BEGIN
 IF NEW.state NOT IN('pending','authorizing','active','degraded') THEN RETURN NEW; END IF;
 IF TG_OP='UPDATE' AND (NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.id,NEW.kind)=
  (OLD.organization_id,OLD.workspace_id,OLD.environment_id,OLD.id,OLD.kind) THEN
  -- Revocation, quarantine and cleanup must remain available on Free. A
  -- transition to enabled, or from disabled to pending, is an admission.
  IF NEW.state=OLD.state OR (NEW.state IN('pending','degraded') AND OLD.state<>'disabled') THEN RETURN NEW; END IF;
  IF zasp_org_plan.discovery_kind(NEW.kind) THEN
   PERFORM zasp_org_plan.lock_organization(NEW.organization_id);
   occupied:=zasp_org_plan.source_occupies_slot(OLD.organization_id,OLD.workspace_id,OLD.environment_id,OLD.id,OLD.state);
  END IF;
 END IF;
 IF zasp_org_plan.discovery_kind(NEW.kind) THEN
  PERFORM zasp_org_plan.require_capacity(NEW.organization_id,'discovery_connections',NOT occupied);
 ELSE
  PERFORM zasp_org_plan.require_capability(NEW.organization_id,'delivery');
 END IF;
 RETURN NEW;
END $$;

ALTER FUNCTION zasp_org_plan.discovery_kind(text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_org_plan.source_occupies_slot(text,text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_org_plan.require_capacity(text,text,boolean) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_org_plan.require_source(text,text,text,text,boolean) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_org_plan.hierarchy_capacity_guard() OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_org_plan.integration_capacity_guard() OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_org_plan.discovery_kind(text),zasp_org_plan.source_occupies_slot(text,text,text,text,text),
 zasp_org_plan.require_capacity(text,text,boolean),zasp_org_plan.require_source(text,text,text,text,boolean),
 zasp_org_plan.hierarchy_capacity_guard(),zasp_org_plan.integration_capacity_guard() FROM PUBLIC;

CREATE OR REPLACE TRIGGER zasp_org_plan_workspace_capacity BEFORE INSERT OR UPDATE OF organization_id ON public.zasp_workspaces
 FOR EACH ROW EXECUTE FUNCTION zasp_org_plan.hierarchy_capacity_guard('workspaces');
CREATE OR REPLACE TRIGGER zasp_org_plan_environment_capacity BEFORE INSERT OR UPDATE OF organization_id ON public.zasp_environments
 FOR EACH ROW EXECUTE FUNCTION zasp_org_plan.hierarchy_capacity_guard('environments');
CREATE OR REPLACE TRIGGER zasp_org_plan_integration_capacity BEFORE INSERT OR UPDATE OF state,kind,organization_id,workspace_id,environment_id,id ON public.zasp_integrations
 FOR EACH ROW EXECUTE FUNCTION zasp_org_plan.integration_capacity_guard();

ALTER TABLE public.zasp_saas_connection_releases DROP CONSTRAINT zasp_saas_connection_releases_reason_check;
ALTER TABLE public.zasp_saas_connection_releases ADD CONSTRAINT zasp_saas_connection_releases_reason_check
 CHECK(reason IN('integration_deleted','reference_replaced','plan_required'));

-- The installed wrappers come from completion.sql and the sealed source
-- migration. Preserve their ownership, authorization proofs, idempotency
-- checks and side effects, inserting admissions before native locks or
-- before a response that permits the handler to contact a provider.
DO $edits$
DECLARE edit record;definition text;replacement text;
BEGIN
 FOR edit IN SELECT * FROM (VALUES
  ('zasp_authorization80.fence(text)',
   ' PERFORM zasp_authorization80.identity_fence(p);',
   $lock$ IF p->>'operation_id' IN('createWorkspace','createEnvironment','createIntegration','updateIntegration','deleteIntegration',
  'authorizeIntegration','authorizeIntegrationReference','completeIntegrationOAuthCallback','remediateIntegrationAuthorization',
  'syncIntegration','putIntegrationSchedule','deleteIntegrationSchedule')
  OR zasp_org_plan.operation_capability(p->>'operation_id') IS NOT NULL
 THEN PERFORM zasp_org_plan.lock_organization(p->>'organization_id'); END IF;$lock$),
  ('zasp_authorization80.integration_mutate(text,text,text,text,text,text,text,text,text,bigint,jsonb,jsonb,text,text,text)',
   ' input:=intent_value->''body'';',
   ' PERFORM zasp_org_plan.lock_organization(o);'),
  ('zasp_authorization80.integration_replay(text,text,text,text,text,text,jsonb)',
   ' IF NOT FOUND THEN RETURN jsonb_build_object(''found'',false);END IF;',
   $preflight$ IF NOT FOUND AND operation_value='createIntegration' THEN
  IF zasp_org_plan.discovery_kind(intent_value#>>'{body,connector_key}') THEN
   PERFORM zasp_org_plan.require_capacity(o,'discovery_connections',true);
  ELSE
   PERFORM zasp_org_plan.require_capability(o,'delivery');
  END IF;
  RETURN jsonb_build_object('found',false);
 END IF;$preflight$),
  ('zasp_authorization80.integration_reference_value(text,text,text,text)',
   ' RETURN result;',
   ' PERFORM zasp_org_plan.require_source(o,w,e,id_value,true);'),
  ('zasp_authorization80.integration_reference_complete(text,text,text,text,text,text,text,text,text,bigint,jsonb,jsonb,text,text,text,text,text)',
   ' SELECT * INTO STRICT workflow_row FROM public.zasp_workflow_records',
   ' PERFORM zasp_org_plan.require_source(o,w,e,id_value,false);'),
  ('zasp_authorization80.connector_stage_pkce_cleanup(text,text,text,text,text,text,text,text,text,bytea,timestamptz,text)',
   '  result:=public.zasp_connector_stage_pkce_cleanup(',
   '  PERFORM zasp_org_plan.require_source(o,w,e,integration_value,true);'),
  ('zasp_authorization80.connector_integration(text,text,text,text,text)',
   '  PERFORM zasp_authorization80.product_settled(p);',
   $connector$  IF p->>'operation_id'='authorizeIntegration' THEN
   PERFORM zasp_org_plan.require_source(o,w,e,integration_value,true);
  END IF;$connector$),
  ('zasp_authorization80.connector_stage_pkce_cleanup(text,text,text,text,text,text,text,text,text,bytea,timestamptz,text)',
   '  PERFORM zasp_authorization80.product_settled(p);',
   $stage$  DELETE FROM zasp_org_plan.connection_holds h
  WHERE(h.organization_id,h.workspace_id,h.environment_id,h.integration_id)=(o,w,e,integration_value);$stage$),
  ('zasp_authorization80.connector_start_oauth(text,text,text,text,text,text,text,bytea,bytea,text,bytea,jsonb,timestamptz,bigint,jsonb,text,text)',
   '  result:=public.zasp_connector_start_oauth(',
   '  PERFORM zasp_org_plan.require_source(o,w,e,integration_value,false);'),
  ('public.zasp_connector_consume_oauth(text,text,text,bytea,text,bytea)',
   '  SELECT * INTO cleanup_row FROM zasp_connector_effects',
   '  PERFORM zasp_org_plan.lock_organization(organization_value);'),
  ('public.zasp_connector_consume_oauth(text,text,text,bytea,text,bytea)',
   '  UPDATE zasp_connector_oauth_attempts SET status=''consuming''',
   '  PERFORM zasp_org_plan.require_source(organization_value,workspace_value,environment_value,row_value.integration_id,false);'),
  ('public.zasp_connector_complete_oauth(text,text,text,text,text,text,text,text,text,text,jsonb,bytea)',
   '  SELECT * INTO attempt_row FROM zasp_connector_oauth_attempts',
   $complete$  PERFORM 1 FROM zasp_authorization79.organizations WHERE organization_id=organization_value FOR UPDATE;
  PERFORM zasp_org_plan.lock_organization(organization_value);$complete$),
  ('public.zasp_connector_complete_oauth(text,text,text,text,text,text,text,text,text,text,jsonb,bytea)',
   '  SELECT * INTO workflow_row FROM zasp_workflow_records',
   '  PERFORM zasp_org_plan.require_source(organization_value,workspace_value,environment_value,attempt_row.integration_id,false);'),
  ('public.zasp_connector_complete_reconciliation(text,text,text,text,text,text,text,text,text,text,text,text,jsonb,bytea)',
   '  SELECT * INTO effect_row FROM zasp_connector_effects',
   $reconcile$  PERFORM 1 FROM zasp_authorization79.organizations WHERE organization_id=organization_value FOR UPDATE;
  PERFORM zasp_org_plan.lock_organization(organization_value);$reconcile$),
  ('zasp_authorization80.saas_sign_in_integration(text,text,text,text,text)',
   '  RETURN jsonb_build_object(''found'',true,''platform''',
   '  PERFORM zasp_org_plan.require_source(organization_value,workspace_value,environment_value,integration_value,true);'),
  ('zasp_authorization80.saas_sign_in_start(text,text,text,text,text,text,bytea,bytea,timestamptz,bigint)',
   '  SELECT * INTO workflow_row FROM zasp_workflow_records',
   '  PERFORM zasp_org_plan.require_source(organization_value,workspace_value,environment_value,integration_value,false);'),
  ('zasp_authorization80.saas_sign_in_consume(text,text,text,text,bytea,bytea)',
   '  SELECT * INTO row_value FROM zasp_saas_sign_in_attempts',
   '  PERFORM zasp_org_plan.lock_organization(organization_value);'),
  ('zasp_authorization80.saas_sign_in_consume(text,text,text,text,bytea,bytea)',
   '  UPDATE zasp_saas_sign_in_attempts a SET status=''consumed''',
   '  PERFORM zasp_org_plan.require_source(organization_value,workspace_value,environment_value,row_value.integration_id,false);'),
  ('zasp_authorization80.saas_sign_in_finish(text,text,text,text,text,text,text)',
   '  SELECT * INTO row_value FROM zasp_saas_sign_in_attempts',
   '  PERFORM zasp_org_plan.lock_organization(organization_value);'),
  ('zasp_authorization80.saas_sign_in_finish(text,text,text,text,text,text,text)',
   '   UPDATE zasp_saas_sign_in_attempts a SET status=''completed''',
   $finish$   BEGIN
    PERFORM zasp_org_plan.require_source(organization_value,workspace_value,environment_value,row_value.integration_id,false);
   EXCEPTION WHEN SQLSTATE 'ZP001' THEN
    -- The paid plan ended during the external exchange. Persist cleanup of
    -- the exact provider result without making the connection usable.
    INSERT INTO public.zasp_saas_connection_releases(organization_id,workspace_id,environment_id,connection_reference,integration_id,platform,reason)
    VALUES(organization_value,workspace_value,environment_value,reference_value,row_value.integration_id,row_value.platform,'plan_required')
    ON CONFLICT(organization_id,workspace_id,environment_id,connection_reference) DO NOTHING;
    UPDATE public.zasp_saas_sign_in_attempts a SET status='failed',failure_code='plan_required',finished_at=transaction_timestamp()
    WHERE(a.organization_id,a.workspace_id,a.environment_id,a.id)=(organization_value,workspace_value,environment_value,attempt_value);
    RETURN jsonb_build_object('id',row_value.id,'integration_id',row_value.integration_id,'status','plan_required');
   END;$finish$)
 ) x(signature,prior,addition) LOOP
  definition:=pg_get_functiondef(edit.signature::regprocedure);
  replacement:=edit.addition||chr(10)||edit.prior;
  IF strpos(definition,replacement)>0 THEN CONTINUE; END IF;
  IF length(definition)-length(replace(definition,edit.prior,''))<>length(edit.prior) THEN
   RAISE EXCEPTION 'organization capacity source changed: %',edit.signature;
  END IF;
  EXECUTE replace(definition,edit.prior,replacement);
 END LOOP;
 definition:=pg_get_functiondef('zasp_authorization80.fence(text)'::regprocedure);
 replacement:=$hook$ PERFORM set_config('zasp.authorization80_seal',zasp_authorization80.context_seal(p),true);
 PERFORM zasp_org_plan.require_operation_capability(p);$hook$;
 IF strpos(definition,replacement)=0 THEN
  IF length(definition)-length(replace(definition,split_part(replacement,chr(10),1),''))<>length(split_part(replacement,chr(10),1)) THEN
   RAISE EXCEPTION 'organization capability fence source changed';
  END IF;
  EXECUTE replace(definition,split_part(replacement,chr(10),1),replacement);
 END IF;
END $edits$;
ALTER FUNCTION zasp_authorization80.saas_sign_in_integration(text,text,text,text,text) VOLATILE;

-- The reconciler may always release existing credentials. Recovering or
-- binding a provider grant is restricted to a live, exact effect lease.
CREATE OR REPLACE FUNCTION zasp_authorization80.connector_plan_admission(o text,w text,e text,effect_value text,owner_value text,token_value text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE source_value text;
BEGIN
 SELECT x.integration_id INTO source_value FROM public.zasp_connector_effects x
 WHERE(x.organization_id,x.workspace_id,x.environment_id,x.id)=(o,w,e,effect_value)
 AND x.status='unknown' AND x.operation='authorize' AND x.last_error_code<>'cleanup_pending'
 AND x.lease_owner=owner_value AND x.lease_token=token_value AND x.lease_expires_at>clock_timestamp();
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='connector lease unavailable'; END IF;
 PERFORM zasp_org_plan.require_source(o,w,e,source_value,false);
 RETURN 'true'::jsonb;
END $$;
ALTER FUNCTION zasp_authorization80.connector_plan_admission(text,text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.connector_plan_admission(text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.connector_plan_admission(text,text,text,text,text,text) TO zasp_discovery_api;
