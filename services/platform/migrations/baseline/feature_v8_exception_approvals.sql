CREATE INDEX IF NOT EXISTS finding_exception_by_occurrence
 ON zasp_code_cloud.finding_exception_requests(organization_id,workspace_id,environment_id,occurrence_id,requested_at DESC,request_id DESC);

CREATE INDEX IF NOT EXISTS finding_exception_by_finding
 ON zasp_code_cloud.finding_exception_requests(organization_id,workspace_id,environment_id,finding_id,occurrence_id);

-- Approvals uses the same current request and occurrence visibility as finding
-- detail. Apply both scopes before pagination so hidden requests create no rows
-- or cursor. Ordinary Findings list readers keep their existing projection.
CREATE OR REPLACE FUNCTION zasp_authorization80.finding_exception_page(o text,w text,e text,a text,n integer) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $page$
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['listFindings'],'view');
 IF NOT coalesce(zasp_authorization80.context()->'collection'='true'::jsonb AND n BETWEEN 1 AND 100
  AND (a IS NULL OR public.zasp_valid_product_id(a)),false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='risk exception page rejected'; END IF;
 RETURN (WITH candidates AS MATERIALIZED (
  SELECT f.id FROM public.zasp_risk_findings f
  WHERE (f.organization_id,f.workspace_id,f.environment_id,f.source)=(o,w,e,'code_cloud') AND (a IS NULL OR f.id>a)
   AND zasp_code_cloud.finding_visible(o,w,e,f.id) AND public.zasp_risk_finding_visible(f)
   AND EXISTS(SELECT FROM zasp_code_cloud.finding_exception_requests r
    JOIN zasp_code_cloud.finding_occurrences c USING(organization_id,workspace_id,environment_id,finding_id,occurrence_id)
    WHERE (r.organization_id,r.workspace_id,r.environment_id,r.finding_id)=(o,w,e,f.id)
     AND zasp_code_cloud.occurrence_visible(o,w,e,c.occurrence_id))
  ORDER BY f.id LIMIT n+1
 ), projected AS MATERIALIZED (
  SELECT c.id,zasp_code_cloud.finding_projection(o,w,e,c.id,public.zasp_risk_finding_get(c.id,o,w,e),false) AS finding
  FROM (SELECT id FROM candidates ORDER BY id LIMIT n) c
 ), items AS (
  SELECT p.id,(p.finding-'production_verification')||jsonb_build_object('occurrences',selected.items) AS finding
  FROM projected p CROSS JOIN LATERAL (
   SELECT jsonb_agg(x.body||jsonb_build_object('exception_request',x.request) ORDER BY x.body->>'id') AS items
   FROM (SELECT observed.body,zasp_code_cloud.current_exception_request(o,w,e,observed.body->>'id') AS request
      FROM jsonb_array_elements(p.finding->'occurrences') observed(body)) x
   WHERE x.request IS NOT NULL
  ) selected
 )
 SELECT jsonb_build_object('items',coalesce(jsonb_agg(finding ORDER BY id),'[]'::jsonb),
  'next_id',CASE WHEN (SELECT count(*) FROM candidates)>n THEN max(id) END) FROM items);
END $page$;
ALTER FUNCTION zasp_authorization80.finding_exception_page(text,text,text,text,integer) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_exception_page(text,text,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_exception_page(text,text,text,text,integer) TO zasp_discovery_api;
