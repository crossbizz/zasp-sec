-- Short-lived browser Discovery intents. Secrets are sealed by the API before
-- they reach this schema. The install and runtime roles never share a DSN.
CREATE SCHEMA IF NOT EXISTS zasp_discovery_signup AUTHORIZATION zasp_discovery_authority;
REVOKE ALL ON SCHEMA zasp_discovery_signup FROM PUBLIC;
GRANT USAGE ON SCHEMA zasp_discovery_signup TO zasp_discovery_api;

CREATE TABLE IF NOT EXISTS zasp_discovery_signup.intents (
 handle text PRIMARY KEY CHECK(handle ~ '^[0-9a-f]{64}$'),
 state_digest text NOT NULL CHECK(state_digest ~ '^[0-9a-f]{64}$'),
 mode text NOT NULL CHECK(mode IN ('signin','signup','switch')),
 return_path text NOT NULL CHECK(return_path='/'),
 expires_at timestamptz NOT NULL,
 phase text NOT NULL DEFAULT 'verify' CHECK(phase IN ('verify','verifying','choose_organization','completing','provisioning','ready')),
 tries integer NOT NULL DEFAULT 0 CHECK(tries BETWEEN 0 AND 5),
 sealed text NOT NULL,
 lease text,
 leased_until timestamptz,
 switch_organization text,
 switch_principal text,
 switch_session_digest text,
 fingerprint text,
 candidates jsonb NOT NULL DEFAULT '[]',
 idempotency_digest text,
 input_digest text,
 attempt_id text,
 selected_organization text,
 selected_provider_organization text,
 selected_provider_member text,
 issued_session_digest bytea
);
CREATE INDEX IF NOT EXISTS discovery_intents_expiry ON zasp_discovery_signup.intents(expires_at);
CREATE TABLE IF NOT EXISTS zasp_discovery_signup.starts (
 address_digest text NOT NULL CHECK(address_digest ~ '^[0-9a-f]{64}$'),
 started_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS discovery_starts_by_address ON zasp_discovery_signup.starts(address_digest,started_at);
CREATE INDEX IF NOT EXISTS discovery_starts_expiry ON zasp_discovery_signup.starts(started_at);
CREATE TABLE IF NOT EXISTS zasp_discovery_signup.reservations (
 fingerprint text PRIMARY KEY CHECK(fingerprint ~ '^[0-9a-f]{64}$'),
 organization_id text NOT NULL UNIQUE CHECK(public.zasp_valid_product_id(organization_id)),
 organization_name text NOT NULL CHECK(length(organization_name) BETWEEN 1 AND 128),
 kind text NOT NULL CHECK(kind IN ('personal','team')),
 nonce text NOT NULL UNIQUE CHECK(nonce ~ '^[0-9a-f]{64}$'),
 provider_organization text UNIQUE,
 provider_member text,
 creation_handle text NOT NULL,
 creation_lease text NOT NULL,
 creation_leased_until timestamptz NOT NULL,
 CHECK((provider_organization IS NULL)=(provider_member IS NULL))
);

CREATE OR REPLACE FUNCTION zasp_discovery_signup.open_intent(h text, s text, m text, p text, sealed_value text, rate_key text, old_o text, old_p text, old_digest text, previous text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE at_time timestamptz;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() OR length(sealed_value) NOT BETWEEN 40 AND 4096 OR rate_key !~ '^[0-9a-f]{64}$' THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended('zasp-discovery-start/'||rate_key,0));
 at_time:=clock_timestamp();
 IF (SELECT count(*) FROM zasp_discovery_signup.starts WHERE address_digest=rate_key AND started_at>at_time-interval '15 minutes')>=10 THEN
  RETURN jsonb_build_object('status','rate_limited');
 END IF;
 IF m='switch' THEN
  IF NOT EXISTS(SELECT FROM public.zasp_product_sessions v JOIN public.zasp_identity_memberships a USING(organization_id,principal_id)
   WHERE v.token_digest=decode(old_digest,'hex') AND v.organization_id=old_o AND v.principal_id=old_p AND v.revoked_at IS NULL AND v.expires_at>at_time AND a.active) THEN
   RETURN jsonb_build_object('status','authentication_required');
  END IF;
 ELSIF old_o IS NOT NULL OR old_p IS NOT NULL OR old_digest IS NOT NULL THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='Discovery context rejected';
 END IF;
 DELETE FROM zasp_discovery_signup.starts WHERE ctid IN
  (SELECT ctid FROM zasp_discovery_signup.starts WHERE started_at<=at_time-interval '15 minutes' LIMIT 100 FOR UPDATE SKIP LOCKED);
 DELETE FROM zasp_discovery_signup.intents WHERE handle IN
  (SELECT handle FROM zasp_discovery_signup.intents WHERE handle=previous OR expires_at<=at_time LIMIT 100 FOR UPDATE SKIP LOCKED);
 INSERT INTO zasp_discovery_signup.starts VALUES(rate_key,at_time);
 INSERT INTO zasp_discovery_signup.intents(handle,state_digest,mode,return_path,expires_at,sealed,switch_organization,switch_principal,switch_session_digest)
 VALUES(h,s,m,p,at_time+interval '10 minutes',sealed_value,old_o,old_p,old_digest);
 RETURN jsonb_build_object('status','started');
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.flow(h text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE row_value zasp_discovery_signup.intents%ROWTYPE; result_status text; orgs jsonb;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected'; END IF;
 SELECT * INTO row_value FROM zasp_discovery_signup.intents WHERE handle=h AND expires_at>clock_timestamp();
 IF NOT FOUND THEN RETURN jsonb_build_object('status','expired'); END IF;
 result_status:=CASE WHEN row_value.phase='verifying' THEN 'verify' WHEN row_value.phase='completing' THEN 'provisioning' ELSE row_value.phase END;
 IF row_value.phase='provisioning' AND EXISTS(SELECT FROM zasp_authorization79.organizations
  WHERE organization_id=row_value.selected_organization AND generation>0 AND desired=applied) THEN
  result_status:='ready';
 END IF;
 SELECT COALESCE(jsonb_agg(jsonb_build_object('id',o.id,'name',o.name) ORDER BY o.name,o.id),'[]') INTO orgs
 FROM jsonb_to_recordset(row_value.candidates) c(id text,organization text,member text)
 JOIN public.zasp_identity_memberships b ON (b.organization_id,b.organization_reference,b.member_reference)=(c.id,c.organization,c.member) AND b.active
 JOIN public.zasp_organizations o ON o.id=b.organization_id;
 RETURN jsonb_build_object('status',result_status,'organizations',orgs,'can_create',row_value.mode='signup' AND row_value.phase='choose_organization' AND NOT EXISTS
  (SELECT FROM zasp_discovery_signup.reservations x JOIN public.zasp_organizations o ON o.id=x.organization_id WHERE x.fingerprint=row_value.fingerprint));
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.claim_verification(h text, s text, l text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE row_value zasp_discovery_signup.intents%ROWTYPE;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected'; END IF;
 SELECT * INTO row_value FROM zasp_discovery_signup.intents WHERE handle=h FOR UPDATE;
 IF NOT FOUND OR row_value.expires_at<=clock_timestamp() THEN RETURN jsonb_build_object('status','expired'); END IF;
 IF row_value.phase='verifying' AND row_value.leased_until>clock_timestamp() THEN RETURN jsonb_build_object('status','invalid'); END IF;
 IF row_value.phase NOT IN ('verify','verifying') THEN RETURN jsonb_build_object('status','invalid'); END IF;
 IF row_value.tries>=5 THEN RETURN jsonb_build_object('status','rate_limited'); END IF;
 UPDATE zasp_discovery_signup.intents SET tries=tries+1 WHERE handle=h;
 IF row_value.state_digest<>s THEN RETURN jsonb_build_object('status','invalid'); END IF;
 UPDATE zasp_discovery_signup.intents SET phase='verifying',lease=l,leased_until=clock_timestamp()+interval '35 seconds' WHERE handle=h;
 RETURN jsonb_build_object('status','claimed','mode',row_value.mode,'sealed',row_value.sealed);
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.finish_verification(h text,l text,e timestamptz, sealed_value text,f text, memberships jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE row_value zasp_discovery_signup.intents%ROWTYPE; candidates_value jsonb;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected'; END IF;
 SELECT * INTO row_value FROM zasp_discovery_signup.intents WHERE handle=h AND lease=l AND phase='verifying' FOR UPDATE;
 IF NOT FOUND OR row_value.expires_at<=clock_timestamp() OR row_value.leased_until<=clock_timestamp() THEN RETURN jsonb_build_object('status','expired'); END IF;
 IF sealed_value IS NULL THEN
  UPDATE zasp_discovery_signup.intents SET phase='verify',lease=NULL,leased_until=NULL WHERE handle=h;
  RETURN jsonb_build_object('status',CASE WHEN row_value.tries>=5 THEN 'rate_limited' ELSE 'invalid' END);
 END IF;
 IF e<=clock_timestamp() OR length(sealed_value) NOT BETWEEN 40 AND 18000 OR f !~ '^[0-9a-f]{64}$' OR jsonb_typeof(memberships)<>'array' THEN
  RETURN jsonb_build_object('status','invalid');
 END IF;
 SELECT COALESCE(jsonb_agg(jsonb_build_object('id',candidate.organization_id,'organization',candidate.organization_reference,'member',candidate.member_reference)
  ORDER BY candidate.organization_id),'[]') INTO candidates_value
 FROM (
  SELECT DISTINCT ON (m.organization_id) m.organization_id,m.organization_reference,m.member_reference
  FROM jsonb_to_recordset(memberships) a(organization text,member text)
  JOIN public.zasp_identity_memberships m ON (m.organization_reference,m.member_reference)=(a.organization,a.member) AND m.active
  WHERE (row_value.switch_organization IS NULL OR m.organization_id<>row_value.switch_organization)
  AND EXISTS(SELECT FROM public.zasp_identity_admin_effective_scopes(m.principal_id,m.organization_id))
  ORDER BY m.organization_id,m.principal_id
 ) candidate;
 UPDATE zasp_discovery_signup.intents SET phase='choose_organization',expires_at=LEAST(expires_at,e),
 sealed=sealed_value,fingerprint=f,candidates=candidates_value,lease=NULL,leased_until=NULL WHERE handle=h;
 RETURN zasp_discovery_signup.flow(h);
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.claim_completion(h text,l text,k text,d text,o text,create_org boolean,signup_allowed boolean)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE row_value zasp_discovery_signup.intents%ROWTYPE; candidate record;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected'; END IF;
 SELECT * INTO row_value FROM zasp_discovery_signup.intents WHERE handle=h FOR UPDATE;
 IF NOT FOUND OR row_value.expires_at<=clock_timestamp() THEN RETURN jsonb_build_object('status','expired'); END IF;
 IF create_org AND NOT signup_allowed THEN RETURN jsonb_build_object('status','disabled'); END IF;
 IF row_value.idempotency_digest=k AND row_value.input_digest<>d THEN RETURN jsonb_build_object('status','conflict'); END IF;
 IF row_value.idempotency_digest IS NOT NULL AND row_value.idempotency_digest<>k THEN RETURN jsonb_build_object('status','conflict'); END IF;
 IF row_value.phase='ready' THEN
  IF NOT EXISTS(SELECT FROM public.zasp_product_sessions WHERE token_digest=row_value.issued_session_digest AND revoked_at IS NULL AND expires_at>clock_timestamp()) THEN
   RETURN jsonb_build_object('status','expired');
  END IF;
  RETURN jsonb_build_object('status','issued','sealed',row_value.sealed,'return_path',row_value.return_path);
 END IF;
 IF row_value.phase='completing' AND row_value.leased_until>clock_timestamp() THEN RETURN jsonb_build_object('status','provisioning'); END IF;
 IF row_value.phase NOT IN ('choose_organization','completing','provisioning') THEN RETURN jsonb_build_object('status','invalid'); END IF;
 IF create_org THEN
  IF row_value.mode<>'signup' THEN RETURN jsonb_build_object('status','disabled'); END IF;
 ELSE
  SELECT a.id,a.organization,a.member INTO candidate FROM jsonb_to_recordset(row_value.candidates) a(id text,organization text,member text)
  JOIN public.zasp_identity_memberships m ON (m.organization_id,m.organization_reference,m.member_reference)=(a.id,a.organization,a.member) AND m.active
  WHERE a.id=o;
  IF NOT FOUND THEN RETURN jsonb_build_object('status','authentication_required'); END IF;
  row_value.selected_organization:=candidate.id;
  row_value.selected_provider_organization:=candidate.organization;
  row_value.selected_provider_member:=candidate.member;
 END IF;
 UPDATE zasp_discovery_signup.intents SET idempotency_digest=k,input_digest=d,phase='completing',lease=l,leased_until=clock_timestamp()+interval '2 minutes',
 attempt_id=NULL,selected_organization=row_value.selected_organization,selected_provider_organization=row_value.selected_provider_organization,
 selected_provider_member=row_value.selected_provider_member WHERE handle=h;
 RETURN jsonb_build_object('status','claimed','mode',row_value.mode,'fingerprint',row_value.fingerprint,'sealed',row_value.sealed,
 'return_path',row_value.return_path,'organization_id',row_value.selected_organization,
 'provider_organization',row_value.selected_provider_organization,'provider_member',row_value.selected_provider_member);
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.reserve(h text,l text,id_value text,name_value text,kind_value text,n text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE intent zasp_discovery_signup.intents%ROWTYPE; reserved zasp_discovery_signup.reservations%ROWTYPE;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected'; END IF;
 SELECT * INTO intent FROM zasp_discovery_signup.intents WHERE handle=h AND lease=l AND phase='completing' AND mode='signup' FOR UPDATE;
 IF NOT FOUND OR intent.expires_at<=clock_timestamp() OR intent.leased_until<=clock_timestamp() THEN RETURN jsonb_build_object('status','expired'); END IF;
 INSERT INTO zasp_discovery_signup.reservations(fingerprint,organization_id,organization_name,kind,nonce,creation_handle,creation_lease,creation_leased_until)
 VALUES(intent.fingerprint,id_value,name_value,kind_value,n,h,l,intent.leased_until) ON CONFLICT(fingerprint) DO NOTHING;
 SELECT * INTO STRICT reserved FROM zasp_discovery_signup.reservations WHERE fingerprint=intent.fingerprint FOR UPDATE;
 IF reserved.provider_organization IS NULL AND (reserved.creation_handle,reserved.creation_lease) IS DISTINCT FROM (h,l) THEN
  IF reserved.creation_leased_until>clock_timestamp() THEN RETURN jsonb_build_object('status','provisioning'); END IF;
  UPDATE zasp_discovery_signup.reservations SET creation_handle=h,creation_lease=l,creation_leased_until=intent.leased_until WHERE fingerprint=intent.fingerprint;
 END IF;
 RETURN jsonb_build_object('status','claimed','organization_id',reserved.organization_id,'name',reserved.organization_name,
 'kind',reserved.kind,'nonce',reserved.nonce,'provider_organization',reserved.provider_organization,'provider_member',reserved.provider_member);
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.bind_attempt(h text,l text,a text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected'; END IF;
 UPDATE zasp_discovery_signup.intents SET attempt_id=a WHERE handle=h AND lease=l AND phase='completing' AND expires_at>clock_timestamp()
 AND leased_until>clock_timestamp() AND EXISTS(SELECT FROM zasp_authorization80_identity.attempts WHERE attempt_id=a AND expires_at>clock_timestamp() AND phase='consumed');
 IF NOT FOUND THEN RETURN jsonb_build_object('status','expired'); END IF;
 RETURN jsonb_build_object('status','bound');
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.defer_completion(h text,l text, sealed_value text, o text, po text, pm text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE result_status text;
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected'; END IF;
 result_status:=CASE WHEN sealed_value IS NULL THEN 'choose_organization' ELSE 'provisioning' END;
 UPDATE zasp_discovery_signup.intents SET phase=result_status,lease=NULL,leased_until=NULL,attempt_id=NULL,sealed=COALESCE(sealed_value,sealed),
 selected_organization=COALESCE(o,selected_organization),selected_provider_organization=COALESCE(po,selected_provider_organization),selected_provider_member=COALESCE(pm,selected_provider_member)
 WHERE handle=h AND lease=l AND phase='completing' AND expires_at>clock_timestamp();
 IF NOT FOUND THEN RETURN jsonb_build_object('status','expired'); END IF;
 UPDATE zasp_discovery_signup.reservations SET creation_leased_until=clock_timestamp() WHERE creation_handle=h AND creation_lease=l;
 RETURN jsonb_build_object('status',result_status);
END $$;

-- Switches replace the initiating browser session. The ordinary native
-- issuer's per-principal revocation policy still applies to direct sign-in.
-- This permit is private to the authenticated switch transaction.
CREATE TABLE IF NOT EXISTS zasp_discovery_signup.switch_issuance (
 backend_pid integer NOT NULL,
 transaction_id xid8 NOT NULL,
 organization_id text NOT NULL,
 principal_id text NOT NULL,
 PRIMARY KEY(backend_pid,transaction_id)
);
ALTER TABLE zasp_discovery_signup.switch_issuance OWNER TO zasp_discovery_authority;

CREATE OR REPLACE FUNCTION public.zasp_create_product_session(
 raw_token text,new_csrf_token text,new_principal_id text,new_organization_id text,new_workspace_id text,
 new_environment_id text,new_permissions jsonb,new_expires_at timestamptz
) RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE created jsonb; preserve_other_sessions boolean:=false;
BEGIN
 IF length(raw_token)<32 OR length(new_csrf_token)<32 OR
  jsonb_typeof(new_permissions)<>'array' OR new_expires_at<=transaction_timestamp() OR
  new_expires_at>transaction_timestamp()+interval '24 hours' THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid product session';
 END IF;
 IF current_user='zasp_discovery_authority' THEN
  SELECT EXISTS(SELECT FROM zasp_discovery_signup.switch_issuance
   WHERE backend_pid=pg_backend_pid() AND transaction_id=pg_current_xact_id_if_assigned()
     AND (organization_id,principal_id)=(new_organization_id,new_principal_id)) INTO preserve_other_sessions;
 END IF;
 IF NOT preserve_other_sessions THEN
  UPDATE public.zasp_product_sessions SET revoked_at=transaction_timestamp()
  WHERE principal_id=new_principal_id AND organization_id=new_organization_id AND revoked_at IS NULL;
 END IF;
 INSERT INTO public.zasp_product_sessions(token_digest,principal_id,organization_id,workspace_id,environment_id,permissions,csrf_token,expires_at)
 VALUES(public.digest(raw_token,'sha256'),new_principal_id,new_organization_id,new_workspace_id,new_environment_id,new_permissions,new_csrf_token,new_expires_at)
 RETURNING jsonb_build_object('principal_id',principal_id,'organization_id',organization_id,'workspace_id',workspace_id,
  'environment_id',environment_id,'permissions',permissions,'csrf_token',csrf_token) INTO created;
 RETURN created;
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.issue(h text,l text,o text,envelope text,browser_token text,browser_csrf text,
 old_token text,old_csrf text,sealed_issued text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE proof jsonb:=zasp_authorization80_identity.verify(envelope,'session'); intent zasp_discovery_signup.intents%ROWTYPE; result jsonb; target_principal text;
BEGIN
 SELECT * INTO intent FROM zasp_discovery_signup.intents WHERE handle=h AND lease=l AND phase='completing' FOR UPDATE;
 IF NOT FOUND OR intent.expires_at<=clock_timestamp() OR intent.leased_until<=clock_timestamp() OR intent.attempt_id IS DISTINCT FROM proof->>'attempt_id' THEN
  RETURN jsonb_build_object('status','expired');
 END IF;
 SELECT m.principal_id INTO target_principal FROM public.zasp_identity_memberships m WHERE m.organization_id=o AND m.active
  AND (m.organization_reference,m.member_reference)=(proof->>'organization',proof->>'member');
 IF NOT FOUND THEN
  RETURN jsonb_build_object('status','authentication_required');
 END IF;
 IF intent.selected_organization IS NOT NULL AND (intent.selected_organization,intent.selected_provider_organization,intent.selected_provider_member)
  IS DISTINCT FROM (o,proof->>'organization',proof->>'member') THEN RETURN jsonb_build_object('status','authentication_required'); END IF;
 IF intent.selected_organization IS NULL AND NOT EXISTS(SELECT FROM zasp_discovery_signup.reservations r WHERE
  (r.fingerprint,r.organization_id,r.provider_organization,r.provider_member)=(intent.fingerprint,o,proof->>'organization',proof->>'member')) THEN
  RETURN jsonb_build_object('status','authentication_required');
 END IF;
 IF intent.mode='switch' AND (o=intent.switch_organization OR intent.switch_session_digest IS DISTINCT FROM encode(public.digest(old_token,'sha256'),'hex')) THEN
  RETURN jsonb_build_object('status','authentication_required');
 END IF;
 -- Lock both Organization rows in a stable order, then reuse the canonical
 -- issuer and logout authorities in the same transaction.
 PERFORM 1 FROM zasp_authorization79.organizations WHERE organization_id IN(o,intent.switch_organization) ORDER BY organization_id FOR UPDATE;
 IF NOT EXISTS(SELECT FROM zasp_authorization79.organizations
  WHERE organization_id=o AND generation>0 AND desired=applied) THEN
  RETURN jsonb_build_object('status','provisioning');
 END IF;
 IF intent.mode='switch' THEN
  INSERT INTO zasp_discovery_signup.switch_issuance VALUES(pg_backend_pid(),pg_current_xact_id(),o,target_principal);
 END IF;
 result:=zasp_authorization80_identity.issue_login(envelope,browser_token,browser_csrf);
 IF intent.mode='switch' THEN
  DELETE FROM zasp_discovery_signup.switch_issuance WHERE backend_pid=pg_backend_pid() AND transaction_id=pg_current_xact_id();
  PERFORM zasp_authorization80_identity.logout(old_token,old_csrf,intent.switch_organization,intent.switch_principal);
 END IF;
 UPDATE zasp_discovery_signup.intents SET phase='ready',lease=NULL,leased_until=NULL,sealed=sealed_issued,
  expires_at=LEAST(expires_at,clock_timestamp()+interval '60 seconds'),issued_session_digest=public.digest(browser_token,'sha256'),candidates='[]'
 WHERE handle=h AND expires_at>clock_timestamp();
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context expired'; END IF;
 RETURN jsonb_build_object('status','issued','organization_id',result->>'organization_id','principal_id',result->>'principal_id');
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.remember_session(h text,l text,value text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() OR NOT COALESCE(length(value) BETWEEN 40 AND 20000,false) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected';
 END IF;
 UPDATE zasp_discovery_signup.intents SET sealed=value WHERE handle=h AND lease=l AND phase='completing'
 AND expires_at>clock_timestamp() AND leased_until>clock_timestamp();
 IF NOT FOUND THEN RETURN jsonb_build_object('status','expired'); END IF;
 RETURN jsonb_build_object('status','bound');
END $$;

CREATE OR REPLACE FUNCTION zasp_discovery_signup.switch_binding(o text,p text,session_digest text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
BEGIN
 IF NOT zasp_authorization80_identity.api_ready() THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='Discovery context rejected'; END IF;
 RETURN (SELECT jsonb_build_object('organization',m.organization_reference,'member',m.member_reference)
  FROM public.zasp_identity_memberships m JOIN public.zasp_product_sessions s USING(organization_id,principal_id)
  WHERE m.organization_id=o AND m.principal_id=p AND m.active AND s.token_digest=decode(session_digest,'hex')
  AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp());
END $$;

ALTER TABLE zasp_discovery_signup.intents OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_discovery_signup.starts OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_discovery_signup.reservations OWNER TO zasp_discovery_authority;

DO $$
DECLARE entry text;
BEGIN
 FOREACH entry IN ARRAY ARRAY[
  'open_intent(text,text,text,text,text,text,text,text,text,text)',
  'flow(text)',
  'claim_verification(text,text,text)',
  'finish_verification(text,text,timestamptz,text,text,jsonb)',
  'claim_completion(text,text,text,text,text,boolean,boolean)',
  'reserve(text,text,text,text,text,text)',
  'bind_attempt(text,text,text)',
  'defer_completion(text,text,text,text,text,text)',
  'issue(text,text,text,text,text,text,text,text,text)',
  'remember_session(text,text,text)',
  'switch_binding(text,text,text)'
 ] LOOP
  EXECUTE format('ALTER FUNCTION zasp_discovery_signup.%s OWNER TO zasp_discovery_authority',entry);
  EXECUTE format('REVOKE ALL ON FUNCTION zasp_discovery_signup.%s FROM PUBLIC',entry);
  EXECUTE format('GRANT EXECUTE ON FUNCTION zasp_discovery_signup.%s TO zasp_discovery_api',entry);
 END LOOP;
END $$;
