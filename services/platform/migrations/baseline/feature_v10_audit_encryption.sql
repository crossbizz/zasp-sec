-- Preserve immutable policy revisions and their digests. An explicit empty
-- key selects SSE-S3. A populated key retains the existing SSE-KMS contract.
ALTER TABLE public.zasp_audit_export_policies
 DROP CONSTRAINT zasp_audit_export_policies_kms_key_arn_check,
 ADD CONSTRAINT zasp_audit_export_policies_kms_key_arn_check
 CHECK (kms_key_arn = '' OR kms_key_arn ~ '^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$');

CREATE OR REPLACE FUNCTION public.zasp_audit_export_configure(policy_value text, prior_value text, bucket_value text, owner_value text, kms_value text, export_limit bigint, retained_limit bigint, inflight_limit integer, timeout_value integer) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $_$
DECLARE current_value text;prior_row public.zasp_audit_export_policies%ROWTYPE;digest_value bytea;result jsonb;
BEGIN
 IF NOT EXISTS(SELECT 1 FROM public.zasp_discovery_principal_bindings WHERE principal_name=session_user AND authority_role='zasp_discovery_authority') OR NOT pg_has_role(session_user,'zasp_discovery_authority','MEMBER') THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='export configuration authority rejected';END IF;
 PERFORM public.zasp_audit_exports_require_ready();
 IF NOT COALESCE(public.zasp_valid_product_id(policy_value) AND (prior_value IS NULL OR public.zasp_valid_product_id(prior_value) AND prior_value<>policy_value) AND bucket_value ~ '^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$' AND owner_value ~ '^[0-9]{12}$' AND (kms_value = '' OR kms_value ~ '^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$') AND export_limit BETWEEN 1 AND 9007199254740991 AND retained_limit BETWEEN 1 AND 9007199254740991 AND inflight_limit>0 AND timeout_value BETWEEN 1 AND 120,false) THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='export configuration rejected';END IF;
 digest_value:=public.zasp_audit_export_policy_digest(policy_value,bucket_value,owner_value,kms_value,export_limit,retained_limit,inflight_limit,timeout_value);
 SELECT policy_id INTO STRICT current_value FROM public.zasp_audit_export_current_policy WHERE singleton FOR UPDATE;
 PERFORM public.zasp_audit_exports_require_ready();
 SELECT * INTO prior_row FROM public.zasp_audit_export_policies WHERE policy_id=policy_value;
 IF FOUND THEN
  IF current_value IS DISTINCT FROM policy_value OR prior_row.expected_current_policy_id IS DISTINCT FROM prior_value OR prior_row.policy_digest IS DISTINCT FROM digest_value THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='export configuration conflict';END IF;
 ELSE
  IF current_value IS DISTINCT FROM prior_value THEN RAISE EXCEPTION USING ERRCODE='23505',MESSAGE='export configuration conflict';END IF;
  INSERT INTO public.zasp_audit_export_policies VALUES(policy_value,prior_value,bucket_value,owner_value,kms_value,export_limit,retained_limit,inflight_limit,timeout_value,digest_value) RETURNING * INTO prior_row;
  UPDATE public.zasp_audit_export_current_policy SET policy_id=policy_value WHERE singleton;
 END IF;
 result:=public.zasp_audit_export_policy_json(prior_row);
 PERFORM public.zasp_audit_exports_require_ready();
 RETURN result;
END $_$;
