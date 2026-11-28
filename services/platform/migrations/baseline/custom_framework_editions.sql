-- Imported reference metadata is shared by the organization's environments.
-- The API login receives only checked functions, never direct table access.
CREATE TABLE IF NOT EXISTS public.zasp_custom_framework_editions (
 organization_id text NOT NULL REFERENCES public.zasp_organizations(id),
 framework text NOT NULL,
 edition text NOT NULL,
 name text NOT NULL,
 source_url text NOT NULL,
 license text NOT NULL,
 controls jsonb NOT NULL CHECK (jsonb_typeof(controls) = 'array' AND jsonb_array_length(controls) BETWEEN 1 AND 1000),
 source_digest text NOT NULL CHECK (source_digest COLLATE "C" ~ '^sha256:[0-9a-f]{64}$'),
 PRIMARY KEY (organization_id, framework, edition)
);
ALTER TABLE public.zasp_custom_framework_editions OWNER TO zasp_discovery_authority;
ALTER TABLE public.zasp_custom_framework_editions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.zasp_custom_framework_editions FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE public.zasp_custom_framework_editions FROM PUBLIC;
DROP POLICY IF EXISTS custom_framework_organization ON public.zasp_custom_framework_editions;
CREATE POLICY custom_framework_organization ON public.zasp_custom_framework_editions TO zasp_discovery_authority
 USING (organization_id = (SELECT zasp_authorization80.context()->>'organization_id'))
 WITH CHECK (organization_id = (SELECT zasp_authorization80.context()->>'organization_id'));

CREATE OR REPLACE FUNCTION zasp_authorization80.import_framework_edition(
 o text, w text, e text, actor text, pack jsonb, audit_id text
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $import$
DECLARE proof jsonb; ordered_controls jsonb; digest_value text; prior_digest text;
 member_role text; added boolean := false; result jsonb;
BEGIN
 proof := zasp_authorization80.product_request(o,w,e,actor,'importComplianceEdition','manage_identity','organization_identity',o,false,true,true,true);
 SELECT m.role INTO member_role FROM public.zasp_identity_memberships m
  WHERE m.organization_id=o AND m.principal_id=actor AND m.active FOR SHARE;
 IF member_role IS DISTINCT FROM 'organization_admin' THEN
  RAISE EXCEPTION USING ERRCODE='42501', MESSAGE='organization administrator required';
 END IF;

 IF NOT COALESCE(public.zasp_valid_product_id(audit_id),false)
  OR jsonb_typeof(pack) IS DISTINCT FROM 'object' OR octet_length(pack::text)>1048576
  OR NOT pack ?& ARRAY['key','name','edition','source_url','license','controls']
  OR pack-ARRAY['key','name','edition','source_url','license','controls'] <> '{}'::jsonb
  OR EXISTS (SELECT FROM unnest(ARRAY['key','name','edition','source_url','license']) AS f
             WHERE jsonb_typeof(pack->f) IS DISTINCT FROM 'string')
  OR (pack->>'key') COLLATE "C" !~ '^custom_[a-z][a-z0-9_]{0,39}$'
  OR (pack->>'edition') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'
  OR char_length(pack->>'name') NOT BETWEEN 1 AND 120 OR char_length(pack->>'license') NOT BETWEEN 1 AND 160
  OR (pack->>'name') ~ '[[:cntrl:]]' OR (pack->>'license') ~ '[[:cntrl:]]'
  OR btrim(pack->>'name')='' OR btrim(pack->>'license')=''
  OR octet_length(pack->>'source_url')>2048
  OR (pack->>'source_url') !~ '^https://[^@/?#[:space:][:cntrl:]]+([/?#][^[:space:][:cntrl:]]*)?$'
  OR position(chr(92) in (pack->>'source_url'))>0
  OR jsonb_typeof(pack->'controls') IS DISTINCT FROM 'array' THEN
  RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid framework edition';
 END IF;
 IF jsonb_array_length(pack->'controls') NOT BETWEEN 1 AND 1000 OR EXISTS (
  SELECT FROM jsonb_array_elements(pack->'controls') AS c WHERE
   jsonb_typeof(c) IS DISTINCT FROM 'object' OR NOT c ?& ARRAY['id','title'] OR c-ARRAY['id','title'] <> '{}'::jsonb
   OR jsonb_typeof(c->'id') IS DISTINCT FROM 'string' OR jsonb_typeof(c->'title') IS DISTINCT FROM 'string'
   OR (c->>'id') COLLATE "C" !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'
   OR char_length(c->>'title') NOT BETWEEN 1 AND 240 OR btrim(c->>'title')='' OR (c->>'title') ~ '[[:cntrl:]]'
 ) OR EXISTS (SELECT FROM jsonb_array_elements(pack->'controls') c GROUP BY (c->>'id') COLLATE "C" HAVING count(*)>1) THEN
  RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid framework controls';
 END IF;
 SELECT jsonb_agg(c ORDER BY (c->>'id') COLLATE "C") INTO ordered_controls FROM jsonb_array_elements(pack->'controls') c;
 digest_value := 'sha256:'||encode(sha256(convert_to(jsonb_set(pack,'{controls}',ordered_controls)::text,'UTF8')),'hex');

 -- Serialize imports per organization so two editions cannot both consume the
 -- last slot. An identical retry succeeds even once the organization is full.
 PERFORM pg_advisory_xact_lock(hashtextextended('zasp-custom-framework:'||o,0));
 SELECT f.source_digest INTO prior_digest FROM public.zasp_custom_framework_editions f
  WHERE (f.organization_id,f.framework,f.edition)=(o,pack->>'key',pack->>'edition');
 IF FOUND AND prior_digest<>digest_value THEN
  result := '{"_mutation_state":"conflict"}'::jsonb;
 ELSIF NOT FOUND AND (SELECT count(*) FROM public.zasp_custom_framework_editions f WHERE f.organization_id=o)>=64 THEN
  result := '{"_mutation_state":"quota_exceeded"}'::jsonb;
 ELSE
  IF prior_digest IS NULL THEN
   INSERT INTO public.zasp_custom_framework_editions(organization_id,framework,edition,name,source_url,license,controls,source_digest)
   VALUES(o,pack->>'key',pack->>'edition',pack->>'name',pack->>'source_url',pack->>'license',ordered_controls,digest_value);
   INSERT INTO public.zasp_admin_audit(organization_id,workspace_id,environment_id,id,actor_id,action,target_id,outcome,metadata)
   VALUES(o,w,e,audit_id,actor,'compliance.framework.import',pack->>'key','succeeded',
          jsonb_build_object('edition',pack->>'edition','source_digest',digest_value,'total_controls',jsonb_array_length(ordered_controls)));
   added := true;
  END IF;
  result := jsonb_build_object('framework',pack->>'key','edition',pack->>'edition','name',pack->>'name',
           'total_controls',jsonb_array_length(ordered_controls),'source_digest',digest_value,'created',added);
 END IF;
 PERFORM zasp_authorization80.product_settled(proof);
 RETURN result;
END $import$;
ALTER FUNCTION zasp_authorization80.import_framework_edition(text,text,text,text,jsonb,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.import_framework_edition(text,text,text,text,jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.import_framework_edition(text,text,text,text,jsonb,text) TO zasp_discovery_api;

CREATE OR REPLACE FUNCTION zasp_authorization80.custom_framework_editions(
 o text, w text, e text, actor text, op text, framework_key text, edition_key text
) RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $editions$
DECLARE result jsonb;
BEGIN
 IF NOT COALESCE(
   (op='listComplianceEditions' AND framework_key='' AND edition_key='') OR
   (op IN ('listComplianceCoverage','listComplianceCoverageEvidence','createComplianceExport')
    AND framework_key COLLATE "C" ~ '^custom_[a-z][a-z0-9_]{0,39}$'
    AND edition_key COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$'),false) THEN
  RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid framework edition selector';
 END IF;
 PERFORM zasp_authorization80.product_request(o,w,e,actor,op,'view_compliance','environment',e,false,true,false,false);
 IF op='listComplianceEditions' THEN
  SELECT coalesce(jsonb_agg(jsonb_build_object('framework',f.framework,'edition',f.edition,'name',f.name,
   'total_controls',jsonb_array_length(f.controls),'source_digest',f.source_digest)
   ORDER BY f.framework COLLATE "C",f.edition COLLATE "C"),'[]'::jsonb) INTO result
   FROM public.zasp_custom_framework_editions f WHERE f.organization_id=o;
 ELSE
  SELECT jsonb_build_object('framework',f.framework,'edition',f.edition,'name',f.name,'source_url',f.source_url,
   'license',f.license,'controls',f.controls,'source_digest',f.source_digest) INTO result
   FROM public.zasp_custom_framework_editions f WHERE (f.organization_id,f.framework,f.edition)=(o,framework_key,edition_key);
 END IF;
 RETURN coalesce(result,'null'::jsonb);
END $editions$;
ALTER FUNCTION zasp_authorization80.custom_framework_editions(text,text,text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.custom_framework_editions(text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.custom_framework_editions(text,text,text,text,text,text,text) TO zasp_discovery_api;
