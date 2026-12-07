-- Bootstrap a verified signup through the existing hierarchy owner and identity
-- write guard. Only this module's outer, proof-bound function reaches the helper.
CREATE OR REPLACE FUNCTION zasp_discovery_signup.insert_owner(o text,p text,provider_org text,provider_member text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 PERFORM zasp_authorization80_identity.set_permit(jsonb_build_object(
  'purpose','member_accept','organization_id',o,'principal_id',p,
  'organization_reference',provider_org,'member_reference',provider_member,'role','organization_admin'));
 INSERT INTO public.zasp_identity_memberships(principal_id,organization_id,organization_reference,member_reference,role)
 VALUES(p,o,provider_org,provider_member,'organization_admin');
 PERFORM zasp_authorization80_identity.clear_permit();
END $$;
ALTER FUNCTION zasp_discovery_signup.insert_owner(text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_discovery_signup.insert_owner(text,text,text,text) FROM PUBLIC,zasp_discovery_api;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.finalize(
 handle_value text,lease_value text,fingerprint_value text,provider_org text,provider_member text,
 envelope text,store_value text,model_value text
) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE
 proof jsonb;
 intent zasp_discovery_signup.intents%ROWTYPE;
 reservation zasp_discovery_signup.reservations%ROWTYPE;
 login zasp_authorization80_identity.attempts%ROWTYPE;
 organization_value text;
 workspace_value text;
 principal_value text;
 environment_value text;
 layout record;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() OR NOT EXISTS(
  SELECT 1 FROM zasp_authorization80_identity.verifiers
  WHERE purpose='session' AND api_principal=session_user AND organization_pin=''
 ) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup authority unavailable'; END IF;
 proof:=zasp_authorization80_identity.verify(envelope,'session');
 SELECT * INTO intent FROM zasp_discovery_signup.intents
 WHERE handle=handle_value AND lease=lease_value AND fingerprint=fingerprint_value
 AND mode='signup' AND phase='completing' AND expires_at>clock_timestamp() AND leased_until>clock_timestamp() FOR UPDATE;
 IF NOT FOUND OR (intent.attempt_id,provider_org,provider_member)
 IS DISTINCT FROM (proof->>'attempt_id',proof->>'organization',proof->>'member') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup proof rejected';
 END IF;
 SELECT * INTO login FROM zasp_authorization80_identity.attempts
 WHERE state_digest=decode(proof->>'state_digest','hex') AND attempt_id=intent.attempt_id AND phase='consumed' FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup attempt unavailable'; END IF;
 SELECT * INTO reservation FROM zasp_discovery_signup.reservations WHERE fingerprint=fingerprint_value FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup reservation unavailable'; END IF;
 PERFORM zasp_authorization80_identity.require_session_time(proof,least(intent.expires_at,login.expires_at));
 organization_value:=reservation.organization_id;
 IF reservation.provider_organization IS NOT NULL THEN
  IF (reservation.provider_organization,reservation.provider_member) IS DISTINCT FROM (provider_org,provider_member)
  OR NOT EXISTS(SELECT 1 FROM public.zasp_identity_memberships m
   WHERE (m.organization_id,m.organization_reference,m.member_reference)=(organization_value,provider_org,provider_member) AND m.active) THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup reservation binding changed';
  END IF;
 ELSE
  IF (reservation.creation_handle,reservation.creation_lease) IS DISTINCT FROM (handle_value,lease_value)
   OR reservation.creation_leased_until<=clock_timestamp() THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup reservation lease unavailable';
  END IF;
  -- Serialize against operator bootstrap of the same provider organization.
  PERFORM pg_advisory_xact_lock(hashtextextended('zasp-bootstrap:'||provider_org,0));
  IF EXISTS(SELECT 1 FROM public.zasp_identity_memberships WHERE organization_reference=provider_org)
   OR EXISTS(SELECT 1 FROM public.zasp_organizations WHERE id=organization_value) THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup organization already bound';
  END IF;
  -- Reuse the rollout's operator-configured projection generation. A caller
  -- cannot introduce a store or model into the product while enrolling a tenant.
  IF NOT EXISTS(SELECT 1 FROM zasp_authorization79.organizations r
   WHERE (r.store_id,r.model_id)=(store_value,model_value) AND r.generation>0 AND r.applied>0) THEN
   RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup projection unavailable';
  END IF;
  workspace_value:='pid_'||gen_random_uuid()::text;
  principal_value:='pid_'||gen_random_uuid()::text;
  INSERT INTO public.zasp_organizations(id,name,domain)
  VALUES(organization_value,reservation.organization_name,substring(organization_value FROM 5)||'.invalid');
  PERFORM zasp_org_plan.initialize_free(organization_value);
  INSERT INTO public.zasp_workspaces(id,organization_id,name)
  VALUES(workspace_value,organization_value,'Default');
  PERFORM zasp_discovery_signup.insert_owner(organization_value,principal_value,provider_org,provider_member);
  FOR layout IN SELECT * FROM (VALUES
   ('Production','production',true),('Staging','staging',false),('Development','development',false)
  ) AS defaults(name,class,is_default) LOOP
   environment_value:='pid_'||gen_random_uuid()::text;
   INSERT INTO public.zasp_environments(id,organization_id,workspace_id,name,environment_class)
   VALUES(environment_value,organization_value,workspace_value,layout.name,layout.class);
   INSERT INTO public.zasp_data_controls(organization_id,workspace_id,environment_id,environment_class,collection_mode,retention_days,deletion_enabled)
   VALUES(organization_value,workspace_value,environment_value,layout.class,'metadata_only',30,true);
   INSERT INTO public.zasp_authorized_scopes(principal_id,organization_id,workspace_id,environment_id,label,permissions,is_default)
   VALUES(principal_value,organization_value,workspace_value,environment_value,layout.name,'[]',layout.is_default);
  END LOOP;
  -- The hierarchy and identity triggers have registered each source change.
  -- Collapse the uncommitted revisions of this newly created tenant into the
  -- single latest request the reconciler will process.
  UPDATE zasp_authorization79.organizations
  SET generation=1,store_id=store_value,model_id=model_value,blocked_reason='pending'
  WHERE organization_id=organization_value AND generation=0;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup projection unavailable'; END IF;
  DELETE FROM zasp_authorization79.outbox q
  WHERE q.organization_id=organization_value AND q.revision<
   (SELECT r.desired FROM zasp_authorization79.organizations r WHERE r.organization_id=organization_value);
  UPDATE zasp_discovery_signup.reservations
  SET provider_organization=provider_org,provider_member=finalize.provider_member
  WHERE fingerprint=fingerprint_value;
 END IF;
 PERFORM zasp_authorization80_identity.require_session_time(proof,least(intent.expires_at,login.expires_at));
 IF intent.leased_until<=clock_timestamp() THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='signup lease expired'; END IF;
 RETURN jsonb_build_object('organization_id',organization_value,'ready',EXISTS(
  SELECT 1 FROM zasp_authorization79.organizations r WHERE r.organization_id=organization_value
   AND r.generation>0 AND r.desired=r.applied AND (r.store_id,r.model_id)=(store_value,model_value)
 ));
END $$;
ALTER FUNCTION zasp_discovery_signup.finalize(text,text,text,text,text,text,text,text) OWNER TO zasp_operator;
REVOKE ALL ON FUNCTION zasp_discovery_signup.finalize(text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_discovery_signup.finalize(text,text,text,text,text,text,text,text) TO zasp_discovery_api;
