CREATE INDEX IF NOT EXISTS zasp_risk_findings_code_cloud_scope_idx
 ON public.zasp_risk_findings(organization_id,workspace_id,environment_id)
 WHERE source='code_cloud';
CREATE INDEX IF NOT EXISTS zasp_risk_findings_legacy_cursor_idx
 ON public.zasp_risk_findings(organization_id,workspace_id,environment_id,id COLLATE "C")
 WHERE source<>'code_cloud';

-- Code Cloud findings must keep the complete collection resolution for their
-- group anchors and occurrence endpoints. JSON null signals that fallback.
CREATE OR REPLACE FUNCTION zasp_authorization80.finding_page_targets(o text,w text,e text,a text,n integer) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $finding_page_targets$
DECLARE result jsonb;
BEGIN
 IF NOT zasp_authorization79.reader() OR NOT zasp_authorization80.ready('d7fbda32a2b3b9ea0ffbd4f7c7a7967a9d4fba2f6573f49e8386e9586a18a1fd') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='authorization resolver rejected';
 END IF;
 IF n IS NULL OR n NOT BETWEEN 1 AND 101 OR (a IS NOT NULL AND NOT public.zasp_valid_product_id(a)) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='authorization finding page bounds rejected';
 END IF;
 IF NOT EXISTS(SELECT FROM public.zasp_environments x WHERE (x.organization_id,x.workspace_id,x.id)=(o,w,e)) THEN
  RETURN '[]'::jsonb;
 END IF;
 IF EXISTS(SELECT FROM public.zasp_risk_findings f WHERE (f.organization_id,f.workspace_id,f.environment_id)=(o,w,e) AND f.source='code_cloud') THEN
  RETURN 'null'::jsonb;
 END IF;
 SELECT coalesce(jsonb_agg(jsonb_build_object(
  'organization_id',o,'workspace_id',w,'environment_id',e,'kind','finding',
  'id',page.id,'source_id',page.id,'version',page.version
 ) ORDER BY page.id COLLATE "C"),'[]'::jsonb) INTO result
 FROM (
  SELECT f.id,f.version FROM public.zasp_risk_findings f
  WHERE (f.organization_id,f.workspace_id,f.environment_id)=(o,w,e)
   AND f.source<>'code_cloud' AND f.id COLLATE "C">coalesce(a,'') COLLATE "C" AND public.zasp_risk_finding_visible(f)
  ORDER BY f.id COLLATE "C" LIMIT n
 ) page;
 RETURN result;
END $finding_page_targets$;

ALTER FUNCTION zasp_authorization80.finding_page_targets(text,text,text,text,integer) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_page_targets(text,text,text,text,integer)
 FROM PUBLIC,zasp_security_agent_api,zasp_outbox_worker,zasp_security_agent_worker;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_page_targets(text,text,text,text,integer) TO zasp_discovery_api;

-- Read the Findings queue from one fenced statement. Expanding the signed
-- allowed keys once avoids a full proof check for each legacy finding.
CREATE OR REPLACE FUNCTION zasp_authorization80.finding_collection(o text,w text,e text,a text,n integer) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $finding_collection$
DECLARE
 proof jsonb;
 page_limit integer:=coalesce(n,10000);
 items jsonb;
 overflow boolean;
 last_id text;
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['listFindings'],'view');
 proof:=zasp_authorization80.context();
 IF (proof->>'collection') IS DISTINCT FROM 'true' THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='current finding collection required';
 END IF;
 IF (n IS NOT NULL AND n NOT BETWEEN 1 AND 100) OR (n IS NULL AND a IS NOT NULL) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='authorization finding page rejected';
 END IF;
 IF proof->>'bounded_finding_page'='true' AND (n IS NULL OR EXISTS(
  SELECT FROM public.zasp_risk_findings f WHERE (f.organization_id,f.workspace_id,f.environment_id)=(o,w,e) AND f.source='code_cloud'
 )) THEN
  RAISE EXCEPTION USING ERRCODE='40001',MESSAGE='finding collection changed; retry from Check';
 END IF;

 WITH allowed_findings AS MATERIALIZED (
  SELECT DISTINCT coalesce(nullif(t.source_id,''),t.id) AS id
  FROM jsonb_to_recordset(proof->'allowed') AS t(organization_id text,workspace_id text,environment_id text,kind text,id text,source_id text)
  WHERE (t.organization_id,t.workspace_id,t.environment_id,t.kind)=(o,w,e,'finding')
 ), candidates AS MATERIALIZED (
  SELECT f.id,f.source
  FROM public.zasp_risk_findings f JOIN allowed_findings keys ON keys.id=f.id
  WHERE (f.organization_id,f.workspace_id,f.environment_id)=(o,w,e)
   AND (a IS NULL OR f.id COLLATE "C">a COLLATE "C") AND public.zasp_risk_finding_visible(f)
   AND CASE WHEN f.source='code_cloud' THEN zasp_code_cloud.finding_visible(o,w,e,f.id) ELSE true END
  ORDER BY f.id COLLATE "C" LIMIT page_limit+1
 ), visible AS (
  SELECT id,source FROM candidates ORDER BY id COLLATE "C" LIMIT page_limit
 )
 SELECT coalesce(jsonb_agg(CASE WHEN visible.source='code_cloud' THEN
    zasp_code_cloud.finding_projection(o,w,e,visible.id,public.zasp_risk_finding_get(visible.id,o,w,e),false)
   ELSE public.zasp_risk_finding_get(visible.id,o,w,e) END ORDER BY visible.id COLLATE "C"),'[]'::jsonb),
   (SELECT count(*)>page_limit FROM candidates),max(visible.id COLLATE "C")
 INTO items,overflow,last_id FROM visible;

 IF n IS NULL THEN
  RETURN jsonb_build_object('items',items,'complete',NOT overflow);
 END IF;
 RETURN jsonb_build_object('items',items,'next_id',CASE WHEN overflow THEN last_id END);
END $finding_collection$;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_queue(o text,w text,e text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $finding_queue$
 SELECT zasp_authorization80.finding_collection(o,w,e,NULL,NULL)
$finding_queue$;

ALTER FUNCTION zasp_authorization80.finding_collection(text,text,text,text,integer) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.finding_queue(text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_collection(text,text,text,text,integer),zasp_authorization80.finding_queue(text,text,text)
 FROM PUBLIC,zasp_discovery_api,zasp_security_agent_api,zasp_outbox_worker,zasp_security_agent_worker;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_queue(text,text,text) TO zasp_discovery_api;

-- Keep the signed raw page and attack path entry point. Replace only the
-- existing findings branch and reject an unexpected predecessor definition.
DO $finding_page$
DECLARE
 definition text:=pg_get_functiondef('zasp_authorization80.risk_page(text,text,text,text,text,integer)'::regprocedure);
 predecessor text:=$old$  WITH candidates AS(SELECT id FROM public.zasp_risk_findings f WHERE(f.organization_id,f.workspace_id,f.environment_id)=(o,w,e) AND(a IS NULL OR id>a) AND zasp_code_cloud.finding_visible(o,w,e,id) AND public.zasp_risk_finding_visible(f) ORDER BY id LIMIT n+1),visible AS(SELECT id FROM candidates ORDER BY id LIMIT n)
  SELECT jsonb_build_object('items',COALESCE((SELECT jsonb_agg(zasp_code_cloud.finding_projection(o,w,e,id,public.zasp_risk_finding_get(id,o,w,e),false) ORDER BY id) FROM visible),'[]'::jsonb),'next_id',CASE WHEN(SELECT count(*) FROM candidates)>n THEN(SELECT max(id) FROM visible) END) INTO result;$old$;
 successor text:=$new$  RETURN zasp_authorization80.finding_collection(o,w,e,a,n);$new$;
BEGIN
 IF strpos(definition,successor)>0 THEN RETURN; END IF;
 IF length(definition)-length(replace(definition,predecessor,''))<>length(predecessor) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='findings page predecessor changed';
 END IF;
 EXECUTE replace(definition,predecessor,successor);
END $finding_page$;
