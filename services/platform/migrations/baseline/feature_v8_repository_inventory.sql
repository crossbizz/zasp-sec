-- Repositories keep the original canonical Tool ID and access relationship.
-- Historical tool rows are classified at read time, so no duplicate identity
-- or finding reference is created on upgrade or provider replay.
CREATE OR REPLACE FUNCTION zasp_authorization80.github_repository_inventory_page(o text,w text,e text,a text,n integer)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $page$
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['listTools'],'view');
 IF NOT coalesce(n BETWEEN 1 AND 100 AND (a IS NULL OR public.zasp_valid_product_id(a)),false)
  OR public.zasp_inventory_scope_state(o,w,e)->>'phase' IS DISTINCT FROM 'cutover'
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='repository inventory page rejected'; END IF;
 RETURN (WITH candidates AS MATERIALIZED (
  SELECT v.id FROM public.zasp_inventory_entities v
  WHERE (v.organization_id,v.workspace_id,v.environment_id,v.state,v.product_kind,v.kind,v.winning_provider)=
   (o,w,e,'active','tool','github_repository','github')
   AND (a IS NULL OR v.id>a) AND zasp_authorization80.allowed(o,w,e,'tool',v.id)
   AND EXISTS (SELECT FROM public.zasp_inventory_source_observations s
    WHERE (s.organization_id,s.workspace_id,s.environment_id,s.integration_id,s.source,s.entity_id,s.source_kind)=
     (o,w,e,v.winning_integration_id,v.winning_source,v.id,'github_repository'))
  ORDER BY v.id LIMIT n+1
 ), visible AS (
  SELECT id FROM candidates ORDER BY id LIMIT n
 )
 SELECT jsonb_build_object('items',coalesce(jsonb_agg(public.zasp_inventory_detail(o,w,e,id,'tool')->'summary' ORDER BY id),'[]'::jsonb),
  'next_id',CASE WHEN (SELECT count(*) FROM candidates)>n THEN max(id) END)
 FROM visible);
END $page$;
ALTER FUNCTION zasp_authorization80.github_repository_inventory_page(text,text,text,text,integer) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.github_repository_inventory_page(text,text,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.github_repository_inventory_page(text,text,text,text,integer) TO zasp_discovery_api;
