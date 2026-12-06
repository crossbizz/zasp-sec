-- Managed group approval is separate from device credentials. Operators register
-- one bootstrap verifier key and may assign a read-only MDM synchronization login.
CREATE TABLE public.zasp_managed_endpoint_authority (
 singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
 verifier_key bytea NOT NULL CHECK (octet_length(verifier_key)=32)
);
CREATE TABLE public.zasp_managed_endpoint_groups (
 id text PRIMARY KEY CHECK (public.zasp_valid_product_id(id)),
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 cohort text NOT NULL CHECK (cohort~'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
 provider text NOT NULL CHECK (provider IN ('jamf','intune')),
 provider_tenant text NOT NULL CHECK (provider_tenant~'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 provider_group text NOT NULL CHECK (provider_group~'^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 sponsor_id text NOT NULL CHECK (public.zasp_valid_product_id(sponsor_id)),
 certificate_authority bytea NOT NULL CHECK (octet_length(certificate_authority) BETWEEN 1 AND 8192),
 revocation_list bytea NOT NULL CHECK (octet_length(revocation_list) BETWEEN 1 AND 32768),
 policy_key text NOT NULL CHECK (policy_key~'^[A-Za-z0-9+/]{43}=$'),
 mcp_policy_key text NOT NULL CHECK (mcp_policy_key~'^[A-Za-z0-9+/]{43}=$' AND mcp_policy_key<>policy_key),
 roster_principal name, roster_version bigint NOT NULL DEFAULT 0 CHECK (roster_version BETWEEN 0 AND 9007199254740991),
 roster_refreshed_at timestamptz, active boolean NOT NULL DEFAULT true,
 UNIQUE (organization_id,workspace_id,environment_id,id),
 UNIQUE (organization_id,workspace_id,environment_id,cohort),
 UNIQUE (organization_id,workspace_id,environment_id,provider,provider_tenant,provider_group)
);
CREATE TABLE public.zasp_managed_endpoint_roster (
 group_id text NOT NULL REFERENCES public.zasp_managed_endpoint_groups(id),
 identity_digest text NOT NULL CHECK (identity_digest~'^[0-9a-f]{64}$'),
 PRIMARY KEY (group_id,identity_digest)
);
CREATE TABLE public.zasp_managed_endpoint_identities (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 group_id text NOT NULL, device_id text NOT NULL,
 identity_digest text NOT NULL CHECK (identity_digest~'^[0-9a-f]{64}$'),
 certificate_serial_digest text NOT NULL CHECK (certificate_serial_digest~'^[0-9a-f]{64}$'),
 PRIMARY KEY (organization_id,workspace_id,environment_id,device_id),
 UNIQUE (organization_id,workspace_id,environment_id,identity_digest),
 FOREIGN KEY (organization_id,workspace_id,environment_id,group_id) REFERENCES public.zasp_managed_endpoint_groups(organization_id,workspace_id,environment_id,id),
 FOREIGN KEY (organization_id,workspace_id,environment_id,device_id) REFERENCES public.zasp_endpoint_devices(organization_id,workspace_id,environment_id,id)
);
CREATE INDEX zasp_managed_endpoint_identities_group ON public.zasp_managed_endpoint_identities(group_id,identity_digest);
CREATE TABLE public.zasp_managed_endpoint_nonces (
 nonce_digest text PRIMARY KEY CHECK (nonce_digest~'^[0-9a-f]{64}$'), expires_at timestamptz NOT NULL
);
CREATE INDEX zasp_managed_endpoint_nonce_expiry ON public.zasp_managed_endpoint_nonces(expires_at);
CREATE TABLE public.zasp_managed_endpoint_roster_audit (
 group_id text NOT NULL REFERENCES public.zasp_managed_endpoint_groups(id), revision bigint NOT NULL,
 added_count integer NOT NULL, removed_count integer NOT NULL, refreshed_at timestamptz NOT NULL,
 PRIMARY KEY(group_id,revision)
);

DO $managed_enrollment_objects$
DECLARE relation text;
BEGIN
 IF NOT EXISTS(SELECT FROM pg_roles WHERE rolname='zasp_endpoint_mdm_roster') THEN
  CREATE ROLE zasp_endpoint_mdm_roster NOLOGIN;
 END IF;
 FOREACH relation IN ARRAY ARRAY['zasp_managed_endpoint_authority','zasp_managed_endpoint_groups','zasp_managed_endpoint_roster',
   'zasp_managed_endpoint_identities','zasp_managed_endpoint_nonces','zasp_managed_endpoint_roster_audit'] LOOP
  EXECUTE format('ALTER TABLE public.%I OWNER TO zasp_discovery_authority',relation);
  EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',relation);
  EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',relation);
  EXECUTE format('REVOKE ALL ON public.%I FROM PUBLIC',relation);
  EXECUTE format('CREATE POLICY managed_endpoint_authority ON public.%I TO zasp_discovery_authority USING(true) WITH CHECK(true)',relation);
 END LOOP;
END $managed_enrollment_objects$;

CREATE FUNCTION zasp_authorization80.managed_endpoint_deployment(g public.zasp_managed_endpoint_groups)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $deployment$
 SELECT jsonb_build_object('id',g.id,'provider',g.provider,'provider_tenant',g.provider_tenant,'provider_group',g.provider_group,
  'cohort',g.cohort,'roster_version',g.roster_version,'roster_refreshed_at',g.roster_refreshed_at,
  'roster_status',CASE WHEN g.roster_refreshed_at IS NULL THEN 'awaiting' WHEN g.roster_refreshed_at>statement_timestamp()-interval '24 hours' THEN 'fresh' ELSE 'stale' END,
  'assigned_count',(SELECT count(*) FROM public.zasp_managed_endpoint_roster r WHERE r.group_id=g.id),
  'retired_count',(SELECT count(*) FROM public.zasp_managed_endpoint_identities m JOIN public.zasp_endpoint_devices d
   ON (d.organization_id,d.workspace_id,d.environment_id,d.id)=(m.organization_id,m.workspace_id,m.environment_id,m.device_id)
   WHERE m.group_id=g.id AND d.state='retired'))
$deployment$;

CREATE FUNCTION zasp_authorization80.managed_endpoint_retire(g public.zasp_managed_endpoint_groups, roster_digests text[], revoked_serial_digests text[])
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog,public AS $retire$
DECLARE device record; retired_at_value timestamptz:=clock_timestamp();
BEGIN
 -- Lock the credential first, just as signed transport authentication does.
 FOR device IN SELECT d.id,d.credential_id,t.version,t.revoked_at
  FROM public.zasp_managed_endpoint_identities m JOIN public.zasp_endpoint_devices d
   ON (d.organization_id,d.workspace_id,d.environment_id,d.id)=(m.organization_id,m.workspace_id,m.environment_id,m.device_id)
  JOIN public.zasp_product_api_tokens t
   ON (t.organization_id,t.workspace_id,t.environment_id,t.id)=(d.organization_id,d.workspace_id,d.environment_id,d.credential_id)
  WHERE m.group_id=g.id AND d.state<>'retired'
   AND (NOT m.identity_digest=ANY(roster_digests) OR m.certificate_serial_digest=ANY(revoked_serial_digests))
  ORDER BY d.id FOR UPDATE OF t
 LOOP
  UPDATE public.zasp_endpoint_devices d SET state='retired',retired_at=retired_at_value,version=d.version+1
   WHERE (d.organization_id,d.workspace_id,d.environment_id,d.id,d.credential_id)=(g.organization_id,g.workspace_id,g.environment_id,device.id,device.credential_id);
  IF NOT FOUND THEN RAISE serialization_failure; END IF;
  IF device.revoked_at IS NULL THEN
   PERFORM zasp_authorization80_identity.set_permit(jsonb_build_object('purpose','admin','operation','revokeAPIToken','organization_id',g.organization_id,
    'workspace_id',g.workspace_id,'environment_id',g.environment_id,'target',device.credential_id,'values',jsonb_build_object('version',device.version)));
   UPDATE public.zasp_product_api_tokens SET revoked_at=transaction_timestamp(),version=version+1
    WHERE (organization_id,workspace_id,environment_id,id)=(g.organization_id,g.workspace_id,g.environment_id,device.credential_id);
   PERFORM zasp_authorization80_identity.clear_permit();
  END IF;
 END LOOP;
END $retire$;

-- Only complete snapshots can reach this function. The caller must already hold
-- the group lock and match its roster version. Keep tombstones for old keys.
CREATE FUNCTION zasp_authorization80.managed_endpoint_replace(g public.zasp_managed_endpoint_groups, device_ids jsonb, revoked_serials jsonb)
RETURNS jsonb LANGUAGE plpgsql SET search_path=pg_catalog,public AS $replace$
DECLARE digests text[]; revoked text[]; added integer; removed integer; refreshed timestamptz:=clock_timestamp();
BEGIN
 IF jsonb_typeof(device_ids) IS DISTINCT FROM 'array' OR jsonb_array_length(device_ids)>1000
 OR EXISTS(SELECT FROM jsonb_array_elements(device_ids) j WHERE jsonb_typeof(j)<>'string' OR j#>>'{}' !~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
   OR j#>>'{}'='00000000-0000-0000-0000-000000000000') THEN RAISE invalid_parameter_value; END IF;
 SELECT COALESCE(array_agg(DISTINCT encode(public.digest(
   convert_to('zasp-managed-mdm-identity-v1','UTF8')||decode('00','hex')||convert_to(g.provider,'UTF8')||decode('00','hex')||convert_to(v,'UTF8'),'sha256'),'hex')),ARRAY[]::text[])
 INTO digests FROM jsonb_array_elements_text(device_ids) v;
 IF cardinality(digests)<>jsonb_array_length(device_ids) THEN RAISE invalid_parameter_value; END IF;
 IF jsonb_typeof(revoked_serials) IS DISTINCT FROM 'array' OR jsonb_array_length(revoked_serials)>2048
 OR EXISTS(SELECT FROM jsonb_array_elements(revoked_serials) j WHERE jsonb_typeof(j)<>'string' OR j#>>'{}' !~ '^[0-9a-f]{64}$')
 THEN RAISE invalid_parameter_value; END IF;
 SELECT COALESCE(array_agg(v),ARRAY[]::text[]) INTO revoked FROM jsonb_array_elements_text(revoked_serials) v;
 DELETE FROM public.zasp_managed_endpoint_roster r WHERE r.group_id=g.id AND NOT r.identity_digest=ANY(digests);
 GET DIAGNOSTICS removed=ROW_COUNT;
 PERFORM zasp_authorization80.managed_endpoint_retire(g,digests,revoked);
 INSERT INTO public.zasp_managed_endpoint_roster(group_id,identity_digest) SELECT g.id,unnest(digests) ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS added=ROW_COUNT;
 UPDATE public.zasp_managed_endpoint_groups SET roster_version=g.roster_version+1,roster_refreshed_at=refreshed WHERE id=g.id RETURNING * INTO g;
 INSERT INTO public.zasp_managed_endpoint_roster_audit VALUES(g.id,g.roster_version,added,removed,refreshed);
 RETURN zasp_authorization80.managed_endpoint_deployment(g);
END $replace$;

CREATE FUNCTION zasp_authorization80.managed_endpoint_roster_version(group_id text,supplied_tenant text,supplied_group text)
RETURNS bigint LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $roster_version$
 SELECT roster_version FROM public.zasp_managed_endpoint_groups
 WHERE (id,provider_tenant,provider_group,roster_principal)=(group_id,supplied_tenant,supplied_group,session_user)
   AND active AND pg_has_role(session_user,'zasp_endpoint_mdm_roster','member')
$roster_version$;

CREATE FUNCTION zasp_authorization80.refresh_managed_endpoint_roster(group_id text,expected_version bigint,supplied_tenant text,supplied_group text,device_ids jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $roster_refresh$
DECLARE g public.zasp_managed_endpoint_groups%ROWTYPE;
BEGIN
 SELECT * INTO g FROM public.zasp_managed_endpoint_groups
 WHERE (id,provider_tenant,provider_group,roster_principal)=(group_id,supplied_tenant,supplied_group,session_user)
   AND active AND pg_has_role(session_user,'zasp_endpoint_mdm_roster','member') FOR UPDATE;
 IF NOT FOUND THEN RAISE insufficient_privilege; END IF;
 IF g.roster_version IS DISTINCT FROM expected_version THEN RETURN '"conflict"'::jsonb; END IF;
 RETURN zasp_authorization80.managed_endpoint_replace(g,device_ids,'[]'::jsonb);
END $roster_refresh$;

CREATE FUNCTION zasp_authorization80.managed_endpoint_admin(o text,w text,e text,a text,op text,target_id text,idem text,expect bigint,q jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $admin$
DECLARE p jsonb; edit boolean; g public.zasp_managed_endpoint_groups%ROWTYPE; prior public.zasp_endpoint_admin_receipts%ROWTYPE;
 reply jsonb; digest_value jsonb:=to_jsonb(encode(public.digest(q::text,'sha256'),'hex'));
 audit text:='pid_'||gen_random_uuid()::text;
BEGIN
 IF op IS NULL OR op NOT IN ('listManagedEndpointDeployments','createManagedEndpointDeployment','replaceManagedEndpointRoster') THEN RAISE insufficient_privilege; END IF;
 edit:=op<>'listManagedEndpointDeployments';
 p:=zasp_authorization80.product_request(o,w,e,a,op,CASE WHEN edit THEN 'manage_workflows' ELSE 'view' END,'environment',e,false,true,edit,edit);
 IF op='listManagedEndpointDeployments' THEN
  RETURN jsonb_build_object('items',(SELECT COALESCE(jsonb_agg(zasp_authorization80.managed_endpoint_deployment(gq) ORDER BY gq.cohort),'[]'::jsonb)
    FROM public.zasp_managed_endpoint_groups gq WHERE (gq.organization_id,gq.workspace_id,gq.environment_id)=(o,w,e) AND gq.active));
 END IF;
 IF NOT COALESCE(public.zasp_valid_product_id(target_id) AND idem ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$'
   AND expect>=0 AND jsonb_typeof(q)='object' AND octet_length(q::text)<=262144,false)
 OR (op='replaceManagedEndpointRoster' AND p#>>'{path_parameters,id}' IS DISTINCT FROM target_id) THEN RAISE insufficient_privilege; END IF;
 IF op='replaceManagedEndpointRoster' AND q='{"inspect":true}'::jsonb THEN
  SELECT * INTO g FROM public.zasp_managed_endpoint_groups WHERE (organization_id,workspace_id,environment_id,id)=(o,w,e,target_id) AND active;
  IF NOT FOUND THEN RETURN 'null'::jsonb; END IF;
  PERFORM zasp_authorization80.product_settled(p);
  RETURN jsonb_build_object('certificate_authority',replace(encode(g.certificate_authority,'base64'),chr(10),''));
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),o,w,e,a,idem),0));
 SELECT * INTO prior FROM public.zasp_endpoint_admin_receipts WHERE (organization_id,workspace_id,environment_id,actor,request_key)=(o,w,e,a,idem);
 IF prior.request_key IS NOT NULL THEN
  IF (prior.operation,prior.expected,prior.input) IS DISTINCT FROM (op,expect,digest_value) OR (op='replaceManagedEndpointRoster' AND prior.id<>target_id)
  THEN RETURN '"conflict"'::jsonb; END IF;
  PERFORM zasp_authorization80.product_settled(p);
  RETURN prior.receipt;
 END IF;
 IF op='createManagedEndpointDeployment' THEN
  IF q->>'sponsor_id'=a OR NOT EXISTS(SELECT FROM public.zasp_identity_admin_effective_scopes(q->>'sponsor_id',o) s
    WHERE (s.workspace_id,s.environment_id)=(w,e) AND s.permissions?'view') THEN RETURN '"forbidden"'::jsonb; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'managed-endpoint-groups',o,w,e),0));
  IF (SELECT count(*) FROM public.zasp_managed_endpoint_groups WHERE (organization_id,workspace_id,environment_id)=(o,w,e) AND active)>=32
  THEN RETURN '"capacity"'::jsonb; END IF;
  INSERT INTO public.zasp_managed_endpoint_groups(id,organization_id,workspace_id,environment_id,cohort,provider,provider_tenant,provider_group,sponsor_id,certificate_authority,revocation_list,policy_key,mcp_policy_key)
  VALUES(target_id,o,w,e,q->>'cohort',q->>'provider',q->>'provider_tenant',q->>'provider_group',q->>'sponsor_id',decode(q->>'certificate_authority','base64'),
    decode(q->>'revocation_list','base64'),q->>'policy_public_key',q->>'mcp_policy_public_key')
  ON CONFLICT DO NOTHING RETURNING * INTO g;
  IF NOT FOUND THEN RETURN '"conflict"'::jsonb; END IF;
  reply:=zasp_authorization80.managed_endpoint_deployment(g);
 ELSE
  SELECT * INTO g FROM public.zasp_managed_endpoint_groups WHERE (organization_id,workspace_id,environment_id,id)=(o,w,e,target_id) AND active FOR UPDATE;
  IF NOT FOUND THEN RETURN 'null'::jsonb; END IF;
  IF g.roster_version<>expect THEN RETURN '"conflict"'::jsonb; END IF;
  IF q?'revocation_list' THEN
   UPDATE public.zasp_managed_endpoint_groups SET revocation_list=decode(q->>'revocation_list','base64') WHERE id=g.id RETURNING * INTO g;
  END IF;
  reply:=zasp_authorization80.managed_endpoint_replace(g,q->'device_ids',COALESCE(q->'revoked_serial_digests','[]'::jsonb));
 END IF;
 reply:=reply||jsonb_build_object('audit_id',audit);
 INSERT INTO public.zasp_endpoint_admin_receipts VALUES(o,w,e,a,idem,op,target_id,expect,digest_value,reply,transaction_timestamp());
 INSERT INTO public.zasp_workflow_audit(organization_id,workspace_id,environment_id,audit_id,correlation_id,principal_id,operation,resource_kind,resource_id,resource_version)
 VALUES(o,w,e,audit,audit,a,op,'managed_endpoint_deployment',target_id,(reply->>'roster_version')::bigint+1);
 PERFORM zasp_authorization80.product_settled(p);
 RETURN reply;
END $admin$;

CREATE FUNCTION zasp_authorization80.managed_endpoint_bootstrap_group(group_value text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $group$
DECLARE g public.zasp_managed_endpoint_groups%ROWTYPE;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() OR NOT COALESCE(public.zasp_valid_product_id(group_value),false) THEN RAISE insufficient_privilege; END IF;
 SELECT * INTO g FROM public.zasp_managed_endpoint_groups WHERE id=group_value AND active;
 IF NOT FOUND THEN RETURN 'null'::jsonb; END IF;
 RETURN jsonb_build_object('provider',g.provider,'certificate_authority',replace(encode(g.certificate_authority,'base64'),chr(10),''),
   'revocation_list',replace(encode(g.revocation_list,'base64'),chr(10),''),'roster_fresh',COALESCE(g.roster_refreshed_at>clock_timestamp()-interval '24 hours',false));
END $group$;

CREATE FUNCTION zasp_authorization80.managed_endpoint_claim(group_value text,identity_value text,serial_value text,device_key_value text,credential_hash text,
 previous_generation bigint,nonce_hash text,until_epoch bigint,ca_hash text,crl_hash text,mac_value text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $claim$
DECLARE g public.zasp_managed_endpoint_groups%ROWTYPE; m public.zasp_managed_endpoint_identities%ROWTYPE;
 d public.zasp_endpoint_devices%ROWTYPE; token public.zasp_product_api_tokens%ROWTYPE;
 secret bytea; expires_time timestamptz; new_device text:='pid_'||gen_random_uuid()::text; new_token text:='pid_'||gen_random_uuid()::text;
 audit text:='pid_'||gen_random_uuid()::text; ceiling_value CONSTANT jsonb:='["sync_endpoint"]'::jsonb;
 name_value CONSTANT text:='Managed endpoint'; recovered boolean:=false;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() OR NOT COALESCE(public.zasp_valid_product_id(group_value)
 AND identity_value~'^[0-9a-f]{64}$' AND serial_value~'^[0-9a-f]{64}$' AND device_key_value~'^[A-Za-z0-9+/]{43}=$' AND credential_hash~'^[0-9a-f]{64}$'
 AND previous_generation BETWEEN 0 AND 9007199254740991 AND nonce_hash~'^[0-9a-f]{64}$'
 AND ca_hash~'^[0-9a-f]{64}$' AND crl_hash~'^[0-9a-f]{64}$' AND mac_value~'^[0-9a-f]{64}$',false) THEN RAISE insufficient_privilege; END IF;
 SELECT verifier_key INTO secret FROM public.zasp_managed_endpoint_authority WHERE singleton FOR SHARE;
 IF secret IS NULL OR mac_value<>encode(public.hmac(convert_to(concat_ws('|','zasp-managed-endpoint-claim-v1',group_value,identity_value,serial_value,device_key_value,
   credential_hash,previous_generation,nonce_hash,until_epoch,ca_hash,crl_hash),'UTF8'),secret,'sha256'),'hex') THEN RAISE insufficient_privilege; END IF;
 IF to_timestamp(until_epoch)<=clock_timestamp() OR to_timestamp(until_epoch)>clock_timestamp()+interval '2 minutes 5 seconds' THEN RETURN '"forbidden"'::jsonb; END IF;
 SELECT * INTO g FROM public.zasp_managed_endpoint_groups WHERE id=group_value AND active FOR SHARE;
 IF NOT FOUND OR g.roster_refreshed_at IS NULL OR g.roster_refreshed_at<=clock_timestamp()-interval '24 hours'
 OR encode(public.digest(g.certificate_authority,'sha256'),'hex')<>ca_hash OR encode(public.digest(g.revocation_list,'sha256'),'hex')<>crl_hash
 OR device_key_value IN (g.policy_key,g.mcp_policy_key)
 OR NOT EXISTS(SELECT FROM public.zasp_managed_endpoint_roster r WHERE (r.group_id,r.identity_digest)=(g.id,identity_value))
 OR NOT EXISTS(SELECT FROM public.zasp_identity_admin_effective_scopes(g.sponsor_id,g.organization_id) s
   WHERE (s.workspace_id,s.environment_id)=(g.workspace_id,g.environment_id) AND s.permissions?'view') THEN RETURN '"forbidden"'::jsonb; END IF;
 DELETE FROM public.zasp_managed_endpoint_nonces WHERE nonce_digest IN
  (SELECT n.nonce_digest FROM public.zasp_managed_endpoint_nonces n WHERE n.expires_at<clock_timestamp() ORDER BY n.expires_at LIMIT 32 FOR UPDATE SKIP LOCKED);
 INSERT INTO public.zasp_managed_endpoint_nonces VALUES(nonce_hash,to_timestamp(until_epoch)) ON CONFLICT DO NOTHING;
 IF NOT FOUND THEN RETURN '"conflict"'::jsonb; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws('|',g.organization_id,g.workspace_id,g.environment_id,identity_value),0));
 SELECT * INTO m FROM public.zasp_managed_endpoint_identities
 WHERE (organization_id,workspace_id,environment_id,identity_digest)=(g.organization_id,g.workspace_id,g.environment_id,identity_value);
 IF m.device_id IS NOT NULL THEN
  IF m.group_id<>g.id THEN RETURN '"forbidden"'::jsonb; END IF;
  -- Take the old token lock first, matching the normal signed transport path.
  SELECT t.* INTO token FROM public.zasp_product_api_tokens t JOIN public.zasp_endpoint_devices existing
   ON (t.organization_id,t.workspace_id,t.environment_id,t.id)=(existing.organization_id,existing.workspace_id,existing.environment_id,existing.credential_id)
   WHERE (existing.organization_id,existing.workspace_id,existing.environment_id,existing.id)=(m.organization_id,m.workspace_id,m.environment_id,m.device_id) FOR UPDATE OF t;
  SELECT * INTO d FROM public.zasp_endpoint_devices
  WHERE (organization_id,workspace_id,environment_id,id)=(m.organization_id,m.workspace_id,m.environment_id,m.device_id) FOR UPDATE;
  IF NOT FOUND OR d.state='retired' OR d.device_key<>device_key_value OR token.id IS DISTINCT FROM d.credential_id OR token.revoked_at IS NOT NULL
    OR token.principal_id<>g.sponsor_id OR token.permissions<>ceiling_value THEN RETURN '"forbidden"'::jsonb; END IF;
  IF encode(token.token_digest,'hex')=credential_hash AND token.expires_at>clock_timestamp()
   AND (previous_generation=0 OR d.generation=previous_generation+1) THEN
   expires_time:=token.expires_at;
   recovered:=true;
  ELSIF d.generation<>previous_generation OR encode(token.token_digest,'hex')=credential_hash THEN
   RETURN '"conflict"'::jsonb;
  END IF;
 ELSIF previous_generation<>0 THEN
  RETURN '"conflict"'::jsonb;
 END IF;
 IF NOT recovered THEN
  expires_time:=date_trunc('second',clock_timestamp())+make_interval(days=>zasp_authorization80.api_token_max_lifetime_days(g.organization_id,g.workspace_id,g.environment_id,ceiling_value));
  PERFORM zasp_authorization80_identity.set_permit(jsonb_build_object('purpose','admin','operation','createAPIToken','organization_id',g.organization_id,
   'workspace_id',g.workspace_id,'environment_id',g.environment_id,'actor',g.sponsor_id,'audit_id',audit,
   'values',jsonb_build_object('token_digest',credential_hash,'id',new_token,'name',name_value,'permissions',ceiling_value,'expires_at',expires_time)));
  INSERT INTO public.zasp_product_api_tokens(token_digest,principal_id,organization_id,workspace_id,environment_id,permissions,expires_at,id,name,audit_correlation_id)
   VALUES(decode(credential_hash,'hex'),g.sponsor_id,g.organization_id,g.workspace_id,g.environment_id,ceiling_value,expires_time,new_token,name_value,audit);
  PERFORM zasp_authorization80_identity.clear_permit();
  IF m.device_id IS NULL THEN
   INSERT INTO public.zasp_endpoint_devices(organization_id,workspace_id,environment_id,id,credential_id,device_key,policy_key,cohort)
    VALUES(g.organization_id,g.workspace_id,g.environment_id,new_device,new_token,device_key_value,g.policy_key,g.cohort) RETURNING * INTO d;
   INSERT INTO public.zasp_managed_endpoint_identities VALUES(g.organization_id,g.workspace_id,g.environment_id,g.id,d.id,identity_value,serial_value);
  ELSE
   PERFORM zasp_authorization80_identity.set_permit(jsonb_build_object('purpose','admin','operation','revokeAPIToken','organization_id',g.organization_id,
    'workspace_id',g.workspace_id,'environment_id',g.environment_id,'target',token.id,'values',jsonb_build_object('version',token.version)));
   UPDATE public.zasp_product_api_tokens SET revoked_at=transaction_timestamp(),version=version+1
    WHERE (organization_id,workspace_id,environment_id,id)=(g.organization_id,g.workspace_id,g.environment_id,token.id);
   PERFORM zasp_authorization80_identity.clear_permit();
   UPDATE public.zasp_endpoint_devices SET credential_id=new_token,generation=generation+1,version=version+1,state='pending',
    reported=NULL,reported_at=NULL,last_seen=NULL,policy_generation=NULL,policy_bundle=NULL,policy_expires_at=NULL
    WHERE (organization_id,workspace_id,environment_id,id)=(m.organization_id,m.workspace_id,m.environment_id,m.device_id) RETURNING * INTO d;
  END IF;
  INSERT INTO public.zasp_workflow_audit(organization_id,workspace_id,environment_id,audit_id,correlation_id,principal_id,operation,resource_kind,resource_id,resource_version)
   VALUES(g.organization_id,g.workspace_id,g.environment_id,audit,audit,g.sponsor_id,'exchangeManagedEndpointEnrollment','endpoint_device',d.id,d.generation);
 END IF;
 IF m.device_id IS NOT NULL AND m.certificate_serial_digest<>serial_value THEN
  UPDATE public.zasp_managed_endpoint_identities SET certificate_serial_digest=serial_value
   WHERE (organization_id,workspace_id,environment_id,device_id)=(m.organization_id,m.workspace_id,m.environment_id,m.device_id);
 END IF;
 RETURN jsonb_build_object('organization_id',g.organization_id,'workspace_id',g.workspace_id,'environment_id',g.environment_id,
  'device_id',d.id,'credential_id',d.credential_id,'credential_generation',d.generation,'policy_public_key',d.policy_key,
  'mcp_policy_public_key',g.mcp_policy_key,'expires_at',expires_time);
END $claim$;

DO $managed_enrollment_functions$
DECLARE signature text;
BEGIN
 FOREACH signature IN ARRAY ARRAY['managed_endpoint_deployment(public.zasp_managed_endpoint_groups)','managed_endpoint_replace(public.zasp_managed_endpoint_groups,jsonb,jsonb)',
  'managed_endpoint_retire(public.zasp_managed_endpoint_groups,text[],text[])',
  'managed_endpoint_roster_version(text,text,text)','refresh_managed_endpoint_roster(text,bigint,text,text,jsonb)',
  'managed_endpoint_admin(text,text,text,text,text,text,text,bigint,jsonb)','managed_endpoint_bootstrap_group(text)',
  'managed_endpoint_claim(text,text,text,text,text,bigint,text,bigint,text,text,text)'] LOOP
  EXECUTE format('ALTER FUNCTION zasp_authorization80.%s OWNER TO zasp_discovery_authority',signature);
  EXECUTE format('REVOKE ALL ON FUNCTION zasp_authorization80.%s FROM PUBLIC',signature);
 END LOOP;
END $managed_enrollment_functions$;
GRANT EXECUTE ON FUNCTION zasp_authorization80.managed_endpoint_admin(text,text,text,text,text,text,text,bigint,jsonb),
 zasp_authorization80.managed_endpoint_bootstrap_group(text),zasp_authorization80.managed_endpoint_claim(text,text,text,text,text,bigint,text,bigint,text,text,text) TO zasp_discovery_api;
GRANT USAGE ON SCHEMA zasp_authorization80 TO zasp_endpoint_mdm_roster;
GRANT EXECUTE ON FUNCTION zasp_authorization80.managed_endpoint_roster_version(text,text,text),
 zasp_authorization80.refresh_managed_endpoint_roster(text,bigint,text,text,jsonb) TO zasp_endpoint_mdm_roster;
