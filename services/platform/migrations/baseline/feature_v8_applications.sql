CREATE OR REPLACE FUNCTION zasp_code_cloud.application_inventory(o text, w text, e text, app text, after_id text, maximum integer)
RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, public
AS $$
DECLARE result jsonb;
BEGIN
  PERFORM zasp_authorization80.require_read(o, w, e,
    ARRAY[CASE WHEN app = '' THEN 'listApplications' ELSE 'getApplication' END], 'view');
  IF maximum IS NULL OR maximum NOT BETWEEN 1 AND 100 OR app IS NULL OR after_id IS NULL
    OR (app <> '' AND (NOT public.zasp_valid_product_id(app) OR after_id <> '' OR maximum <> 1
         OR zasp_authorization80.context()#>>'{path_parameters,id}' IS DISTINCT FROM app))
    OR (after_id <> '' AND NOT public.zasp_valid_product_id(after_id)) THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'application inventory selector rejected';
  END IF;

  WITH members AS MATERIALIZED (
    SELECT a.application_id, a.subject_id,
      CASE WHEN i.product_kind = 'tool' AND i.winning_provider = 'github' AND i.kind = 'github_repository' THEN 'repository'
           WHEN i.product_kind = 'runtime' THEN 'workload'
           WHEN i.product_kind = 'asset' AND i.kind IN ('aws_ecr_image', 'kubernetes_container_image') THEN 'image'
           ELSE i.product_kind END AS subject_kind,
      a.evidence_id, a.observed_at, i.display_name
    FROM zasp_code_cloud.application_assets a
    JOIN public.zasp_inventory_entities i ON
      (i.organization_id, i.workspace_id, i.environment_id, i.id) =
      (a.organization_id, a.workspace_id, a.environment_id, a.subject_id)
    WHERE (a.organization_id, a.workspace_id, a.environment_id) = (o, w, e)
      AND (app = '' OR a.application_id = app)
      AND a.application_id > after_id AND i.state = 'active'
      AND i.product_kind = a.subject_kind
      AND zasp_authorization80.allowed(o, w, e, i.product_kind, i.id)
  ), candidates AS (
    SELECT a.application_id, jsonb_build_object(
      'id', a.application_id, 'name', a.name, 'owner', coalesce(a.owner, ''), 'version', a.version,
      'updated_at', to_char(a.updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
      'asset_count', coalesce(v.asset_count, 0)) AS application_body, coalesce(v.asset_count, 0) AS asset_count
    FROM zasp_code_cloud.applications a
    LEFT JOIN (
      SELECT application_id, count(DISTINCT subject_id) AS asset_count FROM members GROUP BY application_id
    ) v USING (application_id)
    WHERE (a.organization_id, a.workspace_id, a.environment_id) = (o, w, e)
      AND (app = '' OR a.application_id = app) AND a.application_id > after_id
      AND (v.asset_count IS NOT NULL OR EXISTS (
        SELECT 1 FROM zasp_code_cloud.finding_groups g
        WHERE (g.organization_id, g.workspace_id, g.environment_id, g.application_id) = (o, w, e, a.application_id)
          AND zasp_code_cloud.finding_visible(o, w, e, g.finding_id)
      ))
    ORDER BY a.application_id LIMIT maximum + 1
  ), page AS (
    SELECT * FROM candidates ORDER BY application_id LIMIT maximum
  ), detail_members AS (
    SELECT DISTINCT ON (subject_id) subject_id, subject_kind, evidence_id, observed_at, display_name
    FROM members WHERE app <> ''
    ORDER BY subject_id, observed_at DESC, subject_kind
    LIMIT 200
  )
  SELECT jsonb_build_object(
    'items', CASE WHEN app <> '' THEN '[]'::jsonb ELSE coalesce(
      (SELECT jsonb_agg(application_body ORDER BY application_id) FROM page), '[]'::jsonb) END,
    'next_id', CASE WHEN app = '' AND (SELECT count(*) FROM candidates) > maximum THEN
      (SELECT max(application_id) FROM page) END,
    'detail', CASE WHEN app <> '' THEN (
      SELECT jsonb_build_object('application', application_body, 'complete', asset_count <= 200,
        'members', coalesce((SELECT jsonb_agg(jsonb_build_object(
          'id', subject_id, 'kind', subject_kind, 'name', display_name, 'evidence_id', evidence_id,
          'observed_at', to_char(observed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'))
          ORDER BY subject_id) FROM detail_members), '[]'::jsonb),
        'build_lineage', zasp_code_cloud.application_build_lineage(o,w,e,app,
          ARRAY(SELECT subject_id FROM detail_members WHERE subject_kind IN('repository','tool')),
          ARRAY(SELECT subject_id FROM detail_members WHERE subject_kind IN('workload','asset')),
          asset_count <= 200))
      FROM page
    ) END
  ) INTO result;
  RETURN result;
END
$$;

ALTER FUNCTION zasp_code_cloud.application_inventory(text, text, text, text, text, integer) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.application_inventory(text, text, text, text, text, integer) FROM PUBLIC;
GRANT USAGE ON SCHEMA zasp_code_cloud TO zasp_discovery_api;
GRANT EXECUTE ON FUNCTION zasp_code_cloud.application_inventory(text, text, text, text, text, integer) TO zasp_discovery_api;
