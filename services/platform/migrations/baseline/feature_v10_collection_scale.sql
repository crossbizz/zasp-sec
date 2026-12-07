-- Agent and Finding fences compare native scope and resource keys before
-- serializing a matched row. Other resource kinds retain the closed registry
-- path and the existing row shape.
CREATE OR REPLACE FUNCTION zasp_authorization80.source_rows(
 o text,w text,e text,k text,i text DEFAULT NULL,lock_rows boolean DEFAULT false
) RETURNS SETOF jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE descriptor jsonb;query_value text;
BEGIN
 descriptor:=zasp_authorization80.source(k);
 IF descriptor IS NULL OR to_regclass('public.'||(descriptor->>0)) IS NULL THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='authorization resource source unavailable';END IF;
 IF k='agent' THEN
  query_value:='SELECT to_jsonb(t) FROM public.zasp_inventory_entities t
   WHERE (t.organization_id,t.workspace_id,t.environment_id)=($1,$2,$3)
    AND t.product_kind=''agent'' AND t.state=''active''';
 ELSIF k='finding' THEN
  query_value:='SELECT to_jsonb(t) FROM public.zasp_risk_findings t
   WHERE (t.organization_id,t.workspace_id,t.environment_id)=($1,$2,$3)';
 ELSE
  query_value:=format('SELECT to_jsonb(t) FROM public.%I t WHERE to_jsonb(t)->>''organization_id''=$1 AND to_jsonb(t)->>''workspace_id''=$2 AND to_jsonb(t)->>''environment_id''=$3 AND ($4 IS NULL OR to_jsonb(t)->>%L=$4) AND to_jsonb(t)->>''deleted_at'' IS NULL',descriptor->>0,descriptor->>1);
  IF descriptor->>0='zasp_inventory_entities' THEN query_value:=query_value||' AND to_jsonb(t)->>''state''=''active'' AND to_jsonb(t)->>''product_kind''=$5';END IF;
  IF descriptor->>0='zasp_workflow_records' THEN query_value:=query_value||' AND to_jsonb(t)->>''kind''=$5';END IF;
 END IF;
 IF k IN('agent','finding') THEN
  IF i IS NOT NULL THEN query_value:=query_value||' AND t.id=$4'; END IF;
  query_value:=query_value||' ORDER BY t.id LIMIT 10001';
 ELSE
  query_value:=query_value||format(' ORDER BY to_jsonb(t)->>%L LIMIT 10001',descriptor->>1);
 END IF;
 IF lock_rows THEN query_value:=query_value||' FOR SHARE OF t';END IF;
 RETURN QUERY EXECUTE query_value USING o,w,e,i,k;
END $$;

CREATE INDEX IF NOT EXISTS zasp_inventory_active_agent_cursor_idx
 ON public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id COLLATE "C")
 WHERE state='active' AND product_kind='agent';

-- Return a bounded candidate page before the existing per-target checks.
-- Product IDs are nonempty, so the empty lower bound includes the first page.
CREATE OR REPLACE FUNCTION zasp_authorization80.agent_page_targets(o text,w text,e text,a text,n integer)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $$
DECLARE result jsonb;
BEGIN
 IF NOT zasp_authorization79.reader() OR NOT zasp_authorization80.ready('d7fbda32a2b3b9ea0ffbd4f7c7a7967a9d4fba2f6573f49e8386e9586a18a1fd') THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='authorization resolver rejected';
 END IF;
 IF n IS NULL OR n NOT BETWEEN 1 AND 101 OR (a IS NOT NULL AND NOT public.zasp_valid_product_id(a)) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='authorization agent page bounds rejected';
 END IF;
 IF NOT EXISTS(SELECT FROM public.zasp_environments x WHERE (x.organization_id,x.workspace_id,x.id)=(o,w,e)) THEN
  RETURN '[]'::jsonb;
 END IF;
 SELECT COALESCE(jsonb_agg(jsonb_build_object(
  'organization_id',o,'workspace_id',w,'environment_id',e,'kind','agent',
  'id',zasp_authorization80.object_id(o,w,e,'agent',page.id),'source_id',page.id,'version',page.version
 ) ORDER BY page.id COLLATE "C"),'[]'::jsonb)
 INTO result
 FROM (
  SELECT t.id,t.version FROM public.zasp_inventory_entities t
  WHERE (t.organization_id,t.workspace_id,t.environment_id)=(o,w,e)
   AND t.state='active' AND t.product_kind='agent'
   AND t.id COLLATE "C" > COALESCE(a,'') COLLATE "C"
  ORDER BY t.id COLLATE "C" LIMIT n
 ) page;
 RETURN result;
END $$;
ALTER FUNCTION zasp_authorization80.agent_page_targets(text,text,text,text,integer) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.agent_page_targets(text,text,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.agent_page_targets(text,text,text,text,integer) TO zasp_discovery_api;
