-- A provider-native resource without an inventory row must name the actual
-- object governing its visibility. Synthetic IDs alone confer no access.
CREATE OR REPLACE FUNCTION zasp_authorization80.graph_node(o text,w text,e text,i text)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $node$
 SELECT coalesce(zasp_authorization80.inventory_relationship_end(o,w,e,i), (
   SELECT jsonb_build_object('name',v->>'name','kind',v->>'kind','provider',v->>'provider','source_kind',v->>'source_kind')
   FROM zasp_graph.provider_node(o,w,e,i) AS v
   WHERE v IS NOT NULL AND zasp_authorization80.allowed(o,w,e,v->>'authorization_kind',v->>'authorization_id')))
$node$;

-- Only return provider evidence about edges whose endpoints the reviewer
-- can see. A receipt link additionally requires access to its own object.
CREATE OR REPLACE FUNCTION zasp_authorization80.graph_history(o text,w text,e text,h jsonb)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $history$
 SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
   'state',v->'state','change',v->'change','coverage',v->'coverage',
   'observed_at',v->'observed_at','source',v->'source','origin',v->'origin',
   'record_id',v->'record_id','grant_record_id',v->'grant_record_id','authority_scope',v->'authority_scope',
   'prior_state',v->'prior_state','prior_record_id',v->'prior_record_id',
   'evidence_kind',v->'evidence_kind','generation',v->'generation',
   'snapshot_id',CASE WHEN zasp_authorization80.allowed(o,w,e,'discovery_sync',v->>'sync_id') THEN v->'snapshot_id' END,
   'sync_id',CASE WHEN zasp_authorization80.allowed(o,w,e,'discovery_sync',v->>'sync_id') THEN v->'sync_id' END,
   'run_id',CASE WHEN zasp_authorization80.allowed(o,w,e,'security_agent_run',v->>'run_id') THEN v->'run_id' END,
   'approval_id',CASE WHEN zasp_authorization80.allowed(o,w,e,'security_agent_approval',v->>'approval_id') THEN v->'approval_id' END,
   'actor',CASE WHEN NOT(v ? 'approval_id') OR zasp_authorization80.allowed(o,w,e,'security_agent_approval',v->>'approval_id') THEN v->'actor' END
 )) ORDER BY pos),'[]'::jsonb)
 FROM jsonb_array_elements(h) WITH ORDINALITY AS history(v,pos)
$history$;

CREATE OR REPLACE FUNCTION zasp_authorization80.relationship_graph(o text,w text,e text,root_id text,direction text,state_filter text,after_id text,n integer)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $graph$
DECLARE result jsonb;
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['getRelationshipGraph'],'view');
 IF zasp_authorization80.context()->'collection' IS DISTINCT FROM 'true'::jsonb OR n IS NULL OR n NOT BETWEEN 1 AND 100
   OR NOT coalesce(public.zasp_valid_product_id(root_id),false) OR direction IS NULL OR direction NOT IN ('incoming','outgoing','both')
   OR (state_filter IS NOT NULL AND state_filter NOT IN ('present','removed','unknown'))
   OR (after_id IS NOT NULL AND NOT public.zasp_valid_product_id(after_id)) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='invalid relationship graph query';
 END IF;
 IF zasp_authorization80.graph_node(o,w,e,root_id) IS NULL THEN RETURN NULL; END IF;

 WITH authorized AS MATERIALIZED (
   SELECT edge.*,ends.src,ends.dst FROM zasp_graph.all_relationships(o,w,e,root_id,direction) edge
   CROSS JOIN LATERAL (SELECT zasp_authorization80.graph_node(o,w,e,edge.from_id) AS src,
     zasp_authorization80.graph_node(o,w,e,edge.to_id) AS dst OFFSET 0) ends
   WHERE ends.src IS NOT NULL AND ends.dst IS NOT NULL AND (state_filter IS NULL OR edge.state=state_filter)
     AND ((direction IN ('outgoing','both') AND edge.from_id=root_id) OR (direction IN ('incoming','both') AND edge.to_id=root_id))
 ), candidates AS MATERIALIZED (
   SELECT a.* FROM authorized a WHERE after_id IS NULL OR a.id>after_id ORDER BY a.id LIMIT n+1
 ), page AS (
   SELECT a.* FROM candidates a ORDER BY a.id LIMIT n
 ), items AS (
   SELECT a.id,jsonb_strip_nulls(jsonb_build_object(
     'id',a.id,'from_id',a.from_id,'to_id',a.to_id,'from',a.src,'to',a.dst,'type',a.kind,'provider',a.provider,
     'integration_id',CASE WHEN zasp_authorization80.allowed(o,w,e,'integration',a.integration_id) THEN a.integration_id END,
     'record_id',a.record_id,'authority_scope',a.authority_scope,'evidence_kind',a.evidence_kind,'operation',coalesce(a.operation,''),
     'capabilities',array_remove(ARRAY[
       CASE WHEN a.state='present' AND a.evidence_kind IN('configured','inventory') THEN 'discovery' END,
       CASE WHEN a.state='present' AND a.kind IN('uses_identity','runs_as','revision_service_account','owned_by') THEN 'identity_attribution' END,
       CASE WHEN a.state='present' AND a.evidence_kind IN('observed','runtime','destination_result') THEN 'activity' END,
       CASE WHEN a.state='present' AND a.evidence_kind='gateway_decision' THEN 'enforcement' END,
       CASE WHEN a.state IN('present','removed') AND a.evidence_kind='configured' AND a.coverage IN('complete','eventual') THEN 'verification' END
     ],NULL),'state',a.state,'observed_at',a.observed_at,'checked_at',a.checked_at,
     'fresh_until',a.observed_at+make_interval(secs=>s.cadence_seconds),'coverage',a.coverage,
     'history',zasp_authorization80.graph_history(o,w,e,a.history))) AS data
   FROM page a LEFT JOIN public.zasp_discovery_schedules s ON
    (s.organization_id,s.workspace_id,s.environment_id,s.integration_id,s.state)=(o,w,e,a.integration_id,'enabled')
    AND zasp_authorization80.allowed(o,w,e,'integration',s.integration_id)
 ), coverage AS (
   SELECT c.authority_scope,c.provider,c.integration_id,jsonb_strip_nulls(jsonb_build_object(
     'capability','verification','provider',c.provider,'entity_id',c.entity_id,'record_id',c.record_id,'authority_scope',c.authority_scope,
     'checked_at',c.checked_at,'coverage',c.coverage,
     'integration_id',CASE WHEN zasp_authorization80.allowed(o,w,e,'integration',c.integration_id) THEN c.integration_id END,
     'sync_id',CASE WHEN zasp_authorization80.allowed(o,w,e,'discovery_sync',c.sync_id) THEN c.sync_id END)) AS data
   FROM zasp_graph.coverage(o,w,e,root_id) c WHERE c.entity_id=root_id
 )
 SELECT jsonb_build_object('items',coalesce((SELECT jsonb_agg(data ORDER BY id) FROM items),'[]'::jsonb),
   'coverage',coalesce((SELECT jsonb_agg(data ORDER BY provider,integration_id,authority_scope) FROM coverage),'[]'::jsonb),
   'total_count',(SELECT count(*) FROM authorized),
   'next_id',CASE WHEN (SELECT count(*) FROM candidates)>n THEN (SELECT max(id) FROM page) END) INTO result;
 RETURN result;
END $graph$;

ALTER FUNCTION zasp_authorization80.graph_node(text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.graph_node(text,text,text,text) FROM PUBLIC;
ALTER FUNCTION zasp_authorization80.graph_history(text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.graph_history(text,text,text,jsonb) FROM PUBLIC;
ALTER FUNCTION zasp_authorization80.relationship_graph(text,text,text,text,text,text,text,integer) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.relationship_graph(text,text,text,text,text,text,text,integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.relationship_graph(text,text,text,text,text,text,text,integer) TO zasp_discovery_api;
