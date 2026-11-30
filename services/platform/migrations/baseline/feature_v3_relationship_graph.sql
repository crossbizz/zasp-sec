-- Keep the connector's immutable source-native records. Both retained and
-- Temporal discovery already commit normalized projection items atomically.
-- A current inventory tombstone alone cannot establish which API was read.
CREATE SCHEMA IF NOT EXISTS zasp_graph AUTHORIZATION zasp_discovery_authority;
REVOKE ALL ON SCHEMA zasp_graph FROM PUBLIC;

CREATE INDEX IF NOT EXISTS zasp_relationship_graph_from ON public.zasp_inventory_relationships
 (organization_id,workspace_id,environment_id,from_entity_id,id);
CREATE INDEX IF NOT EXISTS zasp_relationship_graph_to ON public.zasp_inventory_relationships
 (organization_id,workspace_id,environment_id,to_entity_id,id);
CREATE INDEX IF NOT EXISTS zasp_relationship_graph_coverage ON public.zasp_discovery_snapshot_projection_items
 (organization_id,workspace_id,environment_id,snapshot_id,(payload#>>'{attributes,authority_scope}'))
 WHERE section='entities' AND payload#>>'{attributes,coverage}' IS NOT NULL;

-- Direct typed snapshot writers (including imported inventory) do not attach
-- a projection manifest. Keep just the graph facts in that case. The richer
-- worker commit attaches its manifest and projection items in the SAME
-- transaction, at which point its original versioned records take over.
CREATE TABLE IF NOT EXISTS zasp_graph.direct_items (
 organization_id text NOT NULL,workspace_id text NOT NULL,environment_id text NOT NULL,
 snapshot_id text NOT NULL,integration_id text NOT NULL,source text NOT NULL,
 section text NOT NULL CHECK(section IN('entities','relationships')),item_id text NOT NULL,payload jsonb NOT NULL,
 PRIMARY KEY(organization_id,workspace_id,environment_id,snapshot_id,section,item_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,integration_id,source,snapshot_id)
  REFERENCES public.zasp_discovery_snapshots(organization_id,workspace_id,environment_id,integration_id,source,id) ON DELETE CASCADE
);
ALTER TABLE zasp_graph.direct_items OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_graph.direct_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE zasp_graph.direct_items FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS authority ON zasp_graph.direct_items;
CREATE POLICY authority ON zasp_graph.direct_items TO zasp_discovery_authority USING(true) WITH CHECK(true);
CREATE INDEX IF NOT EXISTS direct_item_coverage ON zasp_graph.direct_items
 (organization_id,workspace_id,environment_id,snapshot_id,(payload#>>'{attributes,authority_scope}')) WHERE section='entities';

CREATE OR REPLACE VIEW zasp_graph.items WITH (security_invoker=true) AS
 SELECT organization_id,workspace_id,environment_id,integration_id,source,snapshot_id,section,item_id,payload
 FROM public.zasp_discovery_snapshot_projection_items WHERE section IN('entities','relationships')
 UNION ALL
 SELECT organization_id,workspace_id,environment_id,integration_id,source,snapshot_id,section,item_id,payload
 FROM zasp_graph.direct_items;
ALTER VIEW zasp_graph.items OWNER TO zasp_discovery_authority;

CREATE OR REPLACE FUNCTION zasp_graph.use_manifest_items() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $manifest$
BEGIN
 DELETE FROM zasp_graph.direct_items d WHERE (d.organization_id,d.workspace_id,d.environment_id,d.snapshot_id)=
  (NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.snapshot_id);
 RETURN NULL;
END $manifest$;
ALTER FUNCTION zasp_graph.use_manifest_items() OWNER TO zasp_discovery_authority;
CREATE OR REPLACE TRIGGER relationship_graph_manifest AFTER INSERT ON public.zasp_discovery_snapshot_inputs
 FOR EACH ROW EXECUTE FUNCTION zasp_graph.use_manifest_items();

-- An identity/resource still used to authorize review must keep its original
-- observation while a grant reader lacks coverage. Its timestamp and freshness
-- therefore do not advance. Entra resource principals and AWS managed
-- policies discovered through assignments/attachments also remain inspectable
-- when the last assignment disappears. Its removal cannot prove deletion of
-- the underlying resource.
DO $keep_last_endpoint$
DECLARE writer regprocedure := 'public.zasp_discovery_apply_snapshot(text,text,text,text,text,text,bigint,text,text,bytea,timestamptz,text,text,jsonb,jsonb,jsonb)'::regprocedure;
 old_end text := 'AND NOT EXISTS(SELECT 1 FROM jsonb_to_recordset(entities) entity_value(id text) WHERE entity_value.id=observation.entity_id);';
 keep text := $guard$AND coalesce(observation.source_kind,'') NOT IN('microsoft_app_role_resource','aws_policy')
 AND NOT EXISTS (
  SELECT 1 FROM public.zasp_inventory_relationships prior_edge
  WHERE (prior_edge.organization_id,prior_edge.workspace_id,prior_edge.environment_id,prior_edge.integration_id,prior_edge.source)=($1,$2,$3,$4,$8)
   AND observation.entity_id IN(prior_edge.from_entity_id,prior_edge.to_entity_id)
   AND prior_edge.attributes->>'authority_scope' IS NOT NULL
   AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(entities) marker
    WHERE marker#>>'{attributes,authority_scope}'=prior_edge.attributes->>'authority_scope'
     AND marker#>>'{attributes,coverage}'='complete')
 )
 $guard$;
 capture_anchor text := 'UPDATE zasp_discovery_snapshots SET is_last_good=false';
 capture text := $capture$INSERT INTO zasp_graph.direct_items(organization_id,workspace_id,environment_id,snapshot_id,integration_id,source,section,item_id,payload)
 SELECT $1,$2,$3,$6,$4,$8,'relationships',item->>'id',item FROM jsonb_array_elements(relationships) item
 UNION ALL
 SELECT $1,$2,$3,$6,$4,$8,'entities',item->>'id',jsonb_build_object('attributes',jsonb_build_object(
  'authority_scope',item#>>'{attributes,authority_scope}','coverage',item#>>'{attributes,coverage}','coverage_record',item#>>'{attributes,coverage_record}'))
 FROM jsonb_array_elements(entities) item WHERE item#>>'{attributes,coverage}' IS NOT NULL AND item#>>'{attributes,authority_scope}' IS NOT NULL;
 $capture$;
 body text := pg_get_functiondef(writer);
BEGIN
 IF position(keep IN body)=0 THEN
  IF length(body)-length(replace(body,old_end,''))<>length(old_end) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='inventory snapshot writer predecessor changed';
  END IF;
  body := replace(body,old_end,keep||old_end);
 END IF;
 IF position(capture IN body)=0 THEN
  IF length(body)-length(replace(body,capture_anchor,''))<>length(capture_anchor) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='inventory graph capture boundary changed';
  END IF;
  body := replace(body,capture_anchor,capture||capture_anchor);
 END IF;
 IF body<>pg_get_functiondef(writer) THEN EXECUTE body; END IF;
END $keep_last_endpoint$;

-- These identity rules match inventoryprojection.RuleCatalogDigest().
DO $graph_rules$
DECLARE old_digest constant text := '07e9c7cceff0e1ebf14e24c082ad4b7fdf43b4d2d19a939d38b1eaa3cce172be';
 new_digest constant text := 'ecdb36a1aa8bfbf27db28c579e1f2d800aec60117ff193ab67fe3e2e543cc62c';
 installed text; f regprocedure; body text;
BEGIN
 SELECT value INTO STRICT installed FROM public.zasp_schema_metadata WHERE key='typed_inventory_rule_catalog_digest';
 IF installed NOT IN(old_digest,new_digest) THEN RAISE EXCEPTION 'unexpected inventory rule catalog'; END IF;
 INSERT INTO public.zasp_inventory_identity_rules(provider,source_kind,identity_namespace,product_kind,rule_version,priority,confidence_basis_points,freshness_seconds) VALUES
 ('microsoft','microsoft_app_role_resource','microsoft_app_role_resource','asset',1,130,9500,86400),
 ('gcp','gcp_cloud_run_revision','gcp_cloud_run_revision','asset',1,160,9500,86400)
 ON CONFLICT(provider,source_kind) DO NOTHING;
 IF (SELECT count(*) FROM public.zasp_inventory_identity_rules)<>71 OR
   (SELECT count(*) FROM public.zasp_inventory_identity_rules WHERE source_kind=identity_namespace AND product_kind='asset'
    AND (rule_version,confidence_basis_points,freshness_seconds)=(1,9500,86400)
    AND (provider,source_kind,priority) IN (('gcp','gcp_cloud_run_revision',160),('microsoft','microsoft_app_role_resource',130)))<>2 THEN
  RAISE EXCEPTION 'relationship inventory rule catalog mismatch';
 END IF;
 IF installed=old_digest THEN
  ALTER TABLE public.zasp_inventory_cutover_state DROP CONSTRAINT zasp_inventory_cutover_state_rule_catalog_digest_check;
  UPDATE public.zasp_inventory_cutover_state SET rule_catalog_digest=new_digest WHERE rule_catalog_digest=old_digest;
  EXECUTE format('ALTER TABLE public.zasp_inventory_cutover_state ADD CONSTRAINT zasp_inventory_cutover_state_rule_catalog_digest_check CHECK(rule_catalog_digest=%L)',new_digest);
  UPDATE public.zasp_schema_metadata SET value=new_digest WHERE key='typed_inventory_rule_catalog_digest';
 END IF;
 FOREACH f IN ARRAY ARRAY['public.zasp_inventory_advance_scope(text,text,text,text,bytea,bytea)'::regprocedure,
                          'public.zasp_inventory_readiness(text,text)'::regprocedure] LOOP
  body:=pg_get_functiondef(f);
  IF position(old_digest IN body)>0 THEN EXECUTE replace(body,old_digest,new_digest); END IF;
 END LOOP;
END $graph_rules$;

-- A generation is reserved before reading a provider. A failed run without a
-- committed snapshot can only establish a gap. A failed older generation
-- delivered after a successful retry cannot supersede the later observation.
CREATE OR REPLACE FUNCTION zasp_graph.generations(o text,w text,e text,i text,p text)
RETURNS TABLE(generation bigint,snapshot_id text,sync_id text,checked_at timestamptz,failure text)
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $generations$
 SELECT s.generation,s.id,s.sync_id,s.collected_at,NULL::text
 FROM public.zasp_discovery_snapshots s
 WHERE (s.organization_id,s.workspace_id,s.environment_id,s.integration_id,s.source)=(o,w,e,i,p)
 AND s.complete AND s.state='complete'
 UNION ALL
 SELECT g.generation,NULL::text,g.sync_id,g.reserved_at,
        CASE WHEN r.last_error_code IN('revoked','denied') THEN 'denied' ELSE 'partial' END
 FROM public.zasp_discovery_generation_reservations g
 JOIN public.zasp_discovery_syncs r ON (r.organization_id,r.workspace_id,r.environment_id,r.integration_id,r.id)=
   (g.organization_id,g.workspace_id,g.environment_id,g.integration_id,g.sync_id)
 WHERE (g.organization_id,g.workspace_id,g.environment_id,g.integration_id,g.source)=(o,w,e,i,p) AND r.state='failed'
 AND NOT EXISTS (SELECT 1 FROM public.zasp_discovery_snapshots s WHERE
  (s.organization_id,s.workspace_id,s.environment_id,s.id)=(o,w,e,g.snapshot_id) AND s.complete AND s.state='complete')
$generations$;

-- This function is private to the object-authorized API wrapper. Enumerate
-- only edges touching the root. Every input join includes the full scope.
CREATE OR REPLACE FUNCTION zasp_graph.relationships(o text,w text,e text,root_id text,direction text)
RETURNS TABLE(id text,from_id text,to_id text,kind text,provider text,integration_id text,record_id text,
 authority_scope text,evidence_kind text,operation text,state text,observed_at timestamptz,checked_at timestamptz,coverage text,history jsonb)
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $relationships$
 WITH edges AS MATERIALIZED (
  SELECT r.* FROM public.zasp_inventory_relationships r
  WHERE (r.organization_id,r.workspace_id,r.environment_id)=(o,w,e)
  AND ((direction IN('outgoing','both') AND r.from_entity_id=root_id) OR (direction IN('incoming','both') AND r.to_entity_id=root_id))
 ), sources AS (
  SELECT DISTINCT r.integration_id,r.source FROM edges r
 ), generations AS MATERIALIZED (
  SELECT s.*,g.* FROM sources s CROSS JOIN LATERAL zasp_graph.generations(o,w,e,s.integration_id,s.source) g
 ), samples AS (
  SELECT r.id,g.generation,g.snapshot_id,g.sync_id,g.checked_at,g.failure,
   item.payload, max(g.generation) FILTER(WHERE item.item_id IS NOT NULL) OVER(PARTITION BY r.id ORDER BY g.generation) AS last_positive_generation
  FROM edges r JOIN generations g USING(integration_id,source)
  LEFT JOIN zasp_graph.items item ON
   (item.organization_id,item.workspace_id,item.environment_id,item.snapshot_id,item.integration_id,item.source,item.section,item.item_id)=
   (o,w,e,g.snapshot_id,r.integration_id,r.source,'relationships',r.id)
   AND (item.payload->>'from_entity_id',item.payload->>'to_entity_id',item.payload->>'kind')=(r.from_entity_id,r.to_entity_id,r.kind)
 ), observations AS (
  SELECT s.*,pos.payload#>>'{attributes,authority_scope}' AS boundary,
   coalesce(pos.payload#>>'{attributes,record_id}',pos.payload->>'source_native_id') AS grant_record,
   coalesce(pos.payload#>>'{attributes,evidence_kind}','inventory') AS basis,
   pos.payload#>>'{attributes,operation}' AS operation,pos.payload#>>'{attributes,type}' AS meaning,
   coalesce(s.failure,marker.coverage,'unknown') AS coverage,marker.record AS coverage_record
  FROM samples s JOIN samples pos ON (pos.id,pos.generation)=(s.id,s.last_positive_generation)
  LEFT JOIN LATERAL (
   SELECT CASE WHEN count(*)=1 THEN min(c.payload#>>'{attributes,coverage}') ELSE 'partial' END AS coverage,
          CASE WHEN count(*)=1 THEN min(c.payload#>>'{attributes,coverage_record}') END AS record
   FROM zasp_graph.items c
   WHERE (c.organization_id,c.workspace_id,c.environment_id,c.snapshot_id,c.section)=(o,w,e,s.snapshot_id,'entities')
    AND c.payload#>>'{attributes,coverage}' IN('complete','partial','denied','eventual')
    AND c.payload#>>'{attributes,authority_scope}'=pos.payload#>>'{attributes,authority_scope}'
   HAVING count(*)>0
  ) marker ON true
 ), intervals AS (
  SELECT obs.*,count(*) FILTER(WHERE payload IS NOT NULL OR coverage<>'eventual')
   OVER(PARTITION BY id ORDER BY generation) AS absence_interval
  FROM observations obs
 ), states AS (
  SELECT x.*,CASE WHEN payload IS NOT NULL THEN 'present'
   WHEN boundary IS NOT NULL AND (coverage='complete' OR (coverage='eventual' AND
    checked_at>=min(checked_at) FILTER(WHERE payload IS NULL AND coverage='eventual')
       OVER(PARTITION BY id,absence_interval ORDER BY generation)+interval '10 minutes')) THEN 'removed'
   ELSE 'unknown' END AS state
  FROM intervals x
 ), changes AS (
  SELECT s.*,max(generation) FILTER(WHERE state='removed') OVER prior AS previous_removed,
   max(generation) FILTER(WHERE state='present') OVER prior AS previous_present,
   lag(state) OVER(PARTITION BY id ORDER BY generation) AS previous_state,
   lag(grant_record) OVER(PARTITION BY id ORDER BY generation) AS previous_record,
   max(checked_at) FILTER(WHERE state<>'unknown') OVER(PARTITION BY id ORDER BY generation) AS confirmed_at,
   row_number() OVER(PARTITION BY id ORDER BY generation DESC) AS recency
  FROM states s WINDOW prior AS (PARTITION BY id ORDER BY generation ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)
 ), transitions AS (
  SELECT c.*,(c.previous_state IS DISTINCT FROM c.state OR c.previous_record IS DISTINCT FROM c.grant_record) AS changed FROM changes c
 ), neighbors AS (
  SELECT t.*,lead(t.changed) OVER(PARTITION BY t.id ORDER BY t.generation) AS before_change FROM transitions t
 ), selected_history AS (
  -- Keep both sides of recent transitions and the latest independent
  -- readback even after months of identical polls. Fill the remaining
  -- response budget with the latest observations.
  SELECT n.*,row_number() OVER(PARTITION BY id ORDER BY (recency=1) DESC,(changed OR coalesce(before_change,false)) DESC,generation DESC) AS history_rank
  FROM neighbors n
 ), histories AS (
  SELECT c.id,jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
   'state',c.state,'change',CASE WHEN c.state='present' AND previous_present IS NULL THEN 'added'
     WHEN c.state='present' AND previous_removed>previous_present THEN 'recurrence'
     WHEN c.state='present' AND c.previous_record IS DISTINCT FROM c.grant_record THEN 'record_changed'
     WHEN c.state='removed' AND previous_state IS DISTINCT FROM 'removed' THEN 'removed'
     WHEN c.state='unknown' THEN 'unknown' ELSE 'confirmed' END,
   'source',r.source,'origin','discovery','generation',c.generation,'snapshot_id',c.snapshot_id,'sync_id',c.sync_id,
   'coverage',c.coverage,'observed_at',c.checked_at,'record_id',coalesce(CASE WHEN payload IS NULL THEN coverage_record END,c.grant_record),
   'grant_record_id',c.grant_record,'authority_scope',c.boundary,'evidence_kind',c.basis)) ORDER BY c.generation) AS history
  FROM selected_history c JOIN edges r USING(id) WHERE c.history_rank<=25 GROUP BY c.id
 )
 SELECT r.id,r.from_entity_id,r.to_entity_id,coalesce(latest.meaning,r.kind),r.source,r.integration_id,coalesce(latest.grant_record,r.source_native_id),
  coalesce(latest.boundary,r.source),coalesce(latest.basis,'inventory'),coalesce(latest.operation,''),coalesce(latest.state,'unknown'),
  latest.confirmed_at,coalesce(latest.checked_at,r.last_seen_at),coalesce(latest.coverage,'unknown'),coalesce(h.history,'[]'::jsonb)
 FROM edges r LEFT JOIN changes latest ON latest.id=r.id AND latest.recency=1 LEFT JOIN histories h ON h.id=r.id
$relationships$;

-- Include a root's own coverage even when the very first read was denied
-- and there is no relationship to inspect. Scope markers are observations
-- associated with this exact inventory entity.
CREATE OR REPLACE FUNCTION zasp_graph.coverage(o text,w text,e text,root_id text)
RETURNS TABLE(provider text,integration_id text,entity_id text,authority_scope text,coverage text,record_id text,checked_at timestamptz,sync_id text)
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $coverage$
 WITH sources AS (
  SELECT DISTINCT r.integration_id,r.source FROM public.zasp_inventory_source_observations r
  WHERE (r.organization_id,r.workspace_id,r.environment_id,r.entity_id)=(o,w,e,root_id)
 ), checks AS (
  SELECT s.*,g.*,item.payload FROM sources s CROSS JOIN LATERAL zasp_graph.generations(o,w,e,s.integration_id,s.source) g
  LEFT JOIN zasp_graph.items item ON
   (item.organization_id,item.workspace_id,item.environment_id,item.snapshot_id,item.section,item.item_id)=(o,w,e,g.snapshot_id,'entities',root_id)
 ), boundaries AS (
  SELECT DISTINCT c.integration_id,c.source,c.payload#>>'{attributes,authority_scope}' AS boundary FROM checks c
  WHERE c.payload#>>'{attributes,coverage}' IN('complete','partial','eventual','denied') AND c.payload#>>'{attributes,authority_scope}' IS NOT NULL
 )
 SELECT DISTINCT ON (b.integration_id,b.source,b.boundary) b.source,b.integration_id,root_id,b.boundary,
  coalesce(c.failure,CASE WHEN c.payload#>>'{attributes,authority_scope}'=b.boundary THEN c.payload#>>'{attributes,coverage}' END,'unknown'),
  coalesce(CASE WHEN c.payload#>>'{attributes,authority_scope}'=b.boundary THEN c.payload#>>'{attributes,coverage_record}' END,b.boundary),c.checked_at,c.sync_id
 FROM boundaries b JOIN checks c USING(integration_id,source)
 ORDER BY b.integration_id,b.source,b.boundary,c.generation DESC
$coverage$;

ALTER FUNCTION zasp_graph.generations(text,text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_graph.relationships(text,text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_graph.coverage(text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA zasp_graph FROM PUBLIC;
