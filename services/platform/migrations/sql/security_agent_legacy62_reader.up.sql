CREATE SCHEMA zasp_legacy62 AUTHORIZATION zasp_discovery_authority;
REVOKE ALL ON SCHEMA zasp_legacy62 FROM PUBLIC;
GRANT USAGE ON SCHEMA zasp_legacy62 TO zasp_security_agent_api;

-- This supplement has no tables or mutable registration data. Its immutable
-- checksummed functions attest both the installed reader and the redactors it
-- invokes. The enclosing public62 registry attests the underlying release.
CREATE FUNCTION zasp_legacy62.ready(base_checksum text,base_fingerprint text,reader_checksum text,reader_fingerprint text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path TO pg_catalog,public AS $ready$
 WITH pins(checksum,fingerprint) AS (VALUES(reader_checksum,reader_fingerprint))
 SELECT COALESCE(base_checksum='-- public62 checksum' AND base_fingerprint='-- public62 fingerprint'
  AND reader_checksum='-- legacy62 reader checksum' AND reader_fingerprint='-- legacy62 reader fingerprint'
  AND NOT EXISTS(SELECT 1 FROM pg_namespace WHERE nspname IN ('zasp_ordered_worker63','zasp_ordered_scheduler64','zasp_temporal65')
    OR nspname ~ '^zasp_temporal[0-9]+$' OR nspname='zasp_authorization80')
  AND EXISTS(SELECT 1 FROM public.zasp_discovery_principal_bindings b WHERE b.authority_role='zasp_discovery_authority'
    AND b.principal_name=pg_get_userbyid((SELECT relowner FROM pg_class WHERE oid='public.zasp_schema_versions'::regclass)))
  AND zasp_ordered_public62.ready(base_checksum,base_fingerprint)
  AND reader_fingerprint=(-- legacy62 identity query
  ),false)
$ready$;
ALTER FUNCTION zasp_legacy62.ready(text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_legacy62.ready(text,text,text,text) FROM PUBLIC;

CREATE FUNCTION zasp_legacy62.run_context(o text,w text,e text,run_id_arg text,actor text,base_checksum text,base_fingerprint text,reader_checksum text,reader_fingerprint text)
RETURNS SETOF jsonb LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path TO pg_catalog,public AS $read$
DECLARE envelope jsonb; steps jsonb; historical jsonb; historical_hash bytea; action text; expected_verification text; run_row public.zasp_security_agent_runs%ROWTYPE;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' OR NOT COALESCE(public.zasp_security_agent_principal_ready('zasp_security_agent_api'),false) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='legacy run reader principal unavailable';
 END IF;
 PERFORM pg_advisory_xact_lock_shared(hashtextextended('zasp-schema-migrations',0));
 PERFORM 1 FROM zasp_ordered_public62.registration FOR SHARE;
 IF NOT zasp_legacy62.ready(base_checksum,base_fingerprint,reader_checksum,reader_fingerprint) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='legacy run reader release unavailable';
 END IF;
 IF NOT COALESCE(public.zasp_valid_product_id(o) AND public.zasp_valid_product_id(w) AND public.zasp_valid_product_id(e)
  AND public.zasp_valid_product_id(actor) AND public.zasp_valid_product_id(run_id_arg),false) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='legacy run reader invalid scope';
 END IF;
 BEGIN
  PERFORM zasp_ordered_public62.authorize(o,w,e,actor,false);
 EXCEPTION WHEN insufficient_privilege THEN
  IF SQLERRM='public ordered object unavailable' THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='legacy run read permission rejected'; END IF;
  RAISE;
 END;
 SELECT * INTO run_row FROM public.zasp_security_agent_runs r
 WHERE (r.organization_id,r.workspace_id,r.environment_id,r.run_id)=(o,w,e,run_id_arg) FOR SHARE;
 IF NOT FOUND THEN RETURN; END IF;
 IF zasp_ordered_public62.classify(o,w,e,'run',run_id_arg) IS DISTINCT FROM 'legacy_or_missing' THEN RETURN; END IF;
 SELECT h.definition,h.definition_digest INTO historical,historical_hash FROM public.zasp_security_agent_definition_versions h
 WHERE (h.organization_id,h.workspace_id,h.environment_id,h.definition_id,h.version)=(o,w,e,run_row.definition_id,run_row.definition_version) FOR SHARE;
 IF NOT FOUND OR historical->>'id' IS DISTINCT FROM run_row.definition_id
  OR historical_hash IS DISTINCT FROM public.digest(convert_to(historical::text,'UTF8'),'sha256') THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='legacy run definition history unavailable';
 END IF;
 -- A missing ordered claim does not by itself prove a readable legacy family.
 -- Match the immutable single-action contract and its scope, rather than the
 -- mutable definition or its current activation state.
 action:=historical->'allowed_actions'->>0;
 expected_verification:=CASE action WHEN 'update_finding_response' THEN 'finding_state'
  WHEN 'create_temporary_policy' THEN 'policy_state' WHEN 'isolate_session' THEN 'gateway_decision'
  WHEN 'revoke_integration_connection' THEN 'connection_state' WHEN 'create_evidence_export' THEN 'export'
  WHEN 'run_test' THEN 'test_run' WHEN 'rerun_test' THEN 'test_run' WHEN 'start_attack_lab' THEN 'attack_lab_run' END;
 IF expected_verification IS NULL OR historical->'allowed_actions' IS DISTINCT FROM jsonb_build_array(action)
  OR historical->'environment_ids' IS DISTINCT FROM jsonb_build_array(e)
  OR historical->>'verification_kind' IS DISTINCT FROM expected_verification
  OR (historical ? 'existing_test') IS DISTINCT FROM (action IN('run_test','rerun_test','start_attack_lab'))
  OR (action='create_evidence_export' AND historical->'max_steps' IS DISTINCT FROM '1'::jsonb) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='legacy run definition family unavailable';
 END IF;
 IF action IN('run_test','rerun_test','start_attack_lab') AND NOT COALESCE(
  jsonb_typeof(historical->'existing_test')='object' AND (historical->'existing_test')-ARRAY['definition_id','definition_version']='{}'::jsonb
  AND public.zasp_valid_product_id(historical->'existing_test'->>'definition_id')
  AND jsonb_typeof(historical->'existing_test'->'definition_version')='number'
  AND historical->'existing_test'->>'definition_version' ~ '^([1-9][0-9]{0,5}|1000000)$',false) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='legacy run definition family unavailable';
 END IF;
 -- Reuse the registered schema's redacted projection and its public action
 -- receipts. Private columns, raw arguments, and stored evidence never leave it.
 SELECT value INTO STRICT envelope FROM public.zasp_production_security_agent_existing_tests_run_context_core(o,w,e,run_id_arg) value;
 IF envelope->'detail'->'run'->>'id' IS DISTINCT FROM run_id_arg
  OR envelope->'detail'->'run'->>'agent_id' IS DISTINCT FROM run_row.definition_id
  OR jsonb_typeof(envelope->'action_details'->'steps') IS DISTINCT FROM 'array'
  OR EXISTS(SELECT 1 FROM jsonb_array_elements(envelope->'action_details'->'steps') s WHERE s->>'action' IS DISTINCT FROM action) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='legacy run projection unavailable';
 END IF;
 SELECT COALESCE(jsonb_agg(public.zasp_production_security_agent_existing_tests_public_step(o,w,e,run_id_arg,s.value) ORDER BY s.ord),'[]'::jsonb) INTO steps
 FROM jsonb_array_elements(envelope->'action_details'->'steps') WITH ORDINALITY s(value,ord);
 IF run_row.state='needs_human' AND run_row.last_error_code='attack_lab_preflight_unavailable' THEN
  envelope:=jsonb_set(envelope,'{context,preflight_stop_reason}','"attack_lab_preflight_unavailable"'::jsonb);
 END IF;
 IF zasp_ordered_public62.classify(o,w,e,'run',run_id_arg) IS DISTINCT FROM 'legacy_or_missing'
  OR NOT zasp_legacy62.ready(base_checksum,base_fingerprint,reader_checksum,reader_fingerprint) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='legacy run reader authority changed';
 END IF;
 RETURN NEXT jsonb_set(envelope,'{action_details,steps}',steps);
END
$read$;
ALTER FUNCTION zasp_legacy62.run_context(text,text,text,text,text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_legacy62.run_context(text,text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_legacy62.run_context(text,text,text,text,text,text,text,text,text) TO zasp_security_agent_api;
