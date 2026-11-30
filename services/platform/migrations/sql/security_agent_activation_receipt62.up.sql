CREATE SCHEMA zasp_receipt62 AUTHORIZATION zasp_discovery_authority;
REVOKE ALL ON SCHEMA zasp_receipt62 FROM PUBLIC;
GRANT USAGE ON SCHEMA zasp_receipt62 TO zasp_security_agent_api;

CREATE FUNCTION zasp_receipt62.ready(base_checksum text,base_fingerprint text,reader_checksum text,reader_fingerprint text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO pg_catalog,public AS $ready$
 WITH pins(checksum,fingerprint) AS (VALUES(reader_checksum,reader_fingerprint))
 SELECT COALESCE(base_checksum='-- public62 checksum' AND base_fingerprint='-- public62 fingerprint'
  AND reader_checksum='-- receipt checksum' AND reader_fingerprint='-- receipt fingerprint'
  AND NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname IN ('zasp_ordered_worker63','zasp_ordered_scheduler64','zasp_authorization80') OR nspname ~ '^zasp_temporal[0-9]+$')
  AND EXISTS(SELECT 1 FROM public.zasp_discovery_principal_bindings b WHERE b.authority_role='zasp_discovery_authority'
    AND b.principal_name=pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid='public.zasp_schema_versions'::regclass)))
  AND zasp_ordered_public62.ready(base_checksum,base_fingerprint)
  AND reader_fingerprint=(-- receipt identity query
  ),false)
$ready$;
ALTER FUNCTION zasp_receipt62.ready(text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_receipt62.ready(text,text,text,text) FROM PUBLIC;

-- A single statement snapshot covers the actor's current authorization, exact
-- saved intent and its proofs. STABLE also allows use in READ ONLY transactions.
CREATE FUNCTION zasp_receipt62.supervised_activation(base_checksum text,base_fingerprint text,reader_checksum text,reader_fingerprint text,q jsonb)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path TO pg_catalog,public AS $read$
DECLARE
 o text:=q->>'organization_id'; w text:=q->>'workspace_id'; e text:=q->>'environment_id'; actor text:=q->>'actor_id';
 key_value text:=q->>'idempotency_key'; audit_id_value text; receipt_id_value text; k text;
 prior public.zasp_security_agent_request_receipts%ROWTYPE;
 proof public.zasp_security_agent_audit%ROWTYPE;
 h public.zasp_security_agent_definition_versions%ROWTYPE;
 d public.zasp_security_agent_definitions%ROWTYPE;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR NOT COALESCE(public.zasp_security_agent_principal_ready('zasp_security_agent_api'),false) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='activation receipt principal unavailable';
 END IF;
 IF NOT zasp_receipt62.ready(base_checksum,base_fingerprint,reader_checksum,reader_fingerprint) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='activation receipt release unavailable';
 END IF;
 IF q IS NULL OR octet_length(q::text)>16384 OR NOT COALESCE(zasp_sa_multistep_prior.closed(q,
  ARRAY['operation','organization_id','workspace_id','environment_id','actor_id','definition_id','definition_version','activation','idempotency_key']),false)
  OR q->>'operation' IS DISTINCT FROM 'activate_resource' OR q->>'activation' IS DISTINCT FROM 'supervised'
  OR jsonb_typeof(q->'definition_version') IS DISTINCT FROM 'number' OR NOT COALESCE(q->>'definition_version' ~ '^([1-9][0-9]{0,5}|1000000)$',false)
  OR jsonb_typeof(q->'idempotency_key') IS DISTINCT FROM 'string' OR NOT COALESCE(key_value ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$',false) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='activation receipt request rejected';
 END IF;
 FOREACH k IN ARRAY ARRAY['organization_id','workspace_id','environment_id','actor_id','definition_id'] LOOP
  IF jsonb_typeof(q->k) IS DISTINCT FROM 'string' OR NOT COALESCE(public.zasp_valid_product_id(q->>k),false) THEN
   RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='activation receipt identity rejected';
  END IF;
 END LOOP;
 IF NOT EXISTS(SELECT 1 FROM public.zasp_identity_memberships m JOIN public.zasp_authorized_scopes s
   ON (s.organization_id,s.principal_id)=(m.organization_id,m.principal_id)
   WHERE (s.organization_id,s.workspace_id,s.environment_id,s.principal_id)=(o,w,e,actor) AND m.active
   AND public.zasp_effective_scope_permissions(s.permissions,m.role) ?& ARRAY['view','manage_workflows','run_tests']) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='activation receipt permission rejected';
 END IF;

 audit_id_value:=public.zasp_discovery_canonical_id(o,w,e,'public62_mutation_audit',actor||chr(31)||'activate_resource'||chr(31)||key_value);
 receipt_id_value:=public.zasp_discovery_canonical_id(o,w,e,'public62_mutation_receipt',actor||chr(31)||'activate_resource'||chr(31)||key_value);
 SELECT * INTO proof FROM public.zasp_security_agent_audit WHERE (organization_id,workspace_id,environment_id,audit_id)=(o,w,e,audit_id_value);
 SELECT * INTO prior FROM public.zasp_security_agent_request_receipts WHERE
  (organization_id,workspace_id,environment_id,principal_id,operation,idempotency_key)=(o,w,e,actor,'activateSecurityAgent',key_value);
 IF NOT FOUND THEN
  IF proof.audit_id IS NOT NULL THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='activation receipt missing proof'; END IF;
  RETURN NULL;
 END IF;
 -- Older families also used activateSecurityAgent. Only a registered ordered
 -- claim can produce a response here.
 IF proof.audit_id IS NULL AND prior.audit_id IS DISTINCT FROM audit_id_value AND prior.receipt_id IS DISTINCT FROM receipt_id_value
  AND prior.response->'contract_version' IS DISTINCT FROM '62'::jsonb AND prior.intent->>'operation' IS DISTINCT FROM 'activate_resource' THEN
  RETURN NULL;
 END IF;
 IF prior.expected_version IS NULL OR prior.expected_version NOT BETWEEN 1 AND 999999 OR NOT COALESCE(public.zasp_valid_product_id(prior.resource_id),false)
  OR prior.intent IS DISTINCT FROM jsonb_build_object('operation','activate_resource','organization_id',o,'workspace_id',w,'environment_id',e,'actor_id',actor,
   'idempotency_key',key_value,'definition_id',prior.resource_id,'definition_version',prior.expected_version,'activation','supervised')
  OR prior.intent_digest IS DISTINCT FROM pg_catalog.sha256(convert_to(prior.intent::text,'UTF8'))
  OR (prior.audit_id,prior.correlation_id,prior.receipt_id) IS DISTINCT FROM (audit_id_value,audit_id_value,receipt_id_value)
  OR prior.response IS DISTINCT FROM jsonb_build_object('contract_version',62,'id',prior.resource_id,'activation','supervised','enabled',true,'version',prior.expected_version+1,
   'audit_id',audit_id_value,'correlation_id',audit_id_value,'receipt_id',receipt_id_value,'replayed',false) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='activation receipt history unavailable';
 END IF;
 SELECT * INTO h FROM public.zasp_security_agent_definition_versions WHERE
  (organization_id,workspace_id,environment_id,definition_id,version)=(o,w,e,prior.resource_id,prior.expected_version+1);
 IF NOT FOUND OR (h.activation,h.actor_id) IS DISTINCT FROM ('supervised'::text,actor)
  OR h.definition_digest IS DISTINCT FROM pg_catalog.sha256(convert_to(h.definition::text,'UTF8'))
  OR jsonb_typeof(h.definition->'definition_version') IS DISTINCT FROM 'number' OR NOT COALESCE(h.definition->>'definition_version' ~ '^([1-9][0-9]{0,5}|1000000)$',false)
  OR (proof.event_kind,proof.actor_id,proof.correlation_id) IS DISTINCT FROM ('ordered_public_activation_receipted'::text,actor,audit_id_value)
  OR proof.run_id IS NOT NULL OR proof.step_id IS NOT NULL
  OR proof.body IS DISTINCT FROM jsonb_build_object('request',prior.intent,'response',prior.response,'definition_digest',encode(h.definition_digest,'hex'))
  OR proof.event_digest IS DISTINCT FROM pg_catalog.sha256(convert_to(proof.body::text,'UTF8')) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='activation receipt evidence unavailable';
 END IF;
 d.definition_id:=h.definition_id; d.activation:=h.activation; d.body:=h.definition;
 d.definition_version:=(h.definition->>'definition_version')::bigint; d.plan_catalog_version:='security-agent-actions-v1';
 BEGIN
  PERFORM zasp_ordered_public62.definition_shape(d,e,true);
 EXCEPTION WHEN SQLSTATE '22023' OR SQLSTATE '42501' THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='activation receipt definition unavailable';
 END;
 IF prior.intent IS DISTINCT FROM q THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='activation receipt intent conflict'; END IF;
 IF NOT EXISTS(SELECT 1 FROM public.zasp_security_agent_definitions d0 WHERE
  (d0.organization_id,d0.workspace_id,d0.environment_id,d0.definition_id)=(o,w,e,prior.resource_id) AND d0.deleted_at IS NOT NULL) THEN RETURN NULL; END IF;
 RETURN prior.response||jsonb_build_object('replayed',true);
END
$read$;
ALTER FUNCTION zasp_receipt62.supervised_activation(text,text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_receipt62.supervised_activation(text,text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_receipt62.supervised_activation(text,text,text,text,jsonb) TO zasp_security_agent_api;
