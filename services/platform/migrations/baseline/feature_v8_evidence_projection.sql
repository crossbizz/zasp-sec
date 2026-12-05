CREATE TABLE IF NOT EXISTS zasp_code_cloud.finding_projection_deliveries (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 occurrence_id text NOT NULL, target text NOT NULL CHECK(target IN('graph','search')),
 finding_id text NOT NULL, evidence_id text NOT NULL, observed_at timestamptz NOT NULL,
 recorded_at timestamptz NOT NULL, generation bigint NOT NULL CHECK(generation>0),
 available_at timestamptz NOT NULL DEFAULT clock_timestamp(), lease_token text,
 completed_at timestamptz, content_digest text CHECK(content_digest~'^[0-9a-f]{64}$'),
 PRIMARY KEY(organization_id,workspace_id,environment_id,occurrence_id,target),
 FOREIGN KEY(organization_id,workspace_id,environment_id,occurrence_id,observed_at,evidence_id)
   REFERENCES zasp_code_cloud.finding_projection_outbox ON DELETE CASCADE,
 CHECK((completed_at IS NULL)=(content_digest IS NULL))
);
ALTER TABLE zasp_code_cloud.finding_projection_deliveries OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_code_cloud.finding_projection_deliveries FROM PUBLIC;
ALTER TABLE zasp_code_cloud.finding_projection_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE zasp_code_cloud.finding_projection_deliveries FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS authority ON zasp_code_cloud.finding_projection_deliveries;
CREATE POLICY authority ON zasp_code_cloud.finding_projection_deliveries TO zasp_discovery_authority USING(true) WITH CHECK(true);
CREATE INDEX IF NOT EXISTS finding_projection_claim ON zasp_code_cloud.finding_projection_deliveries(target,available_at,recorded_at,occurrence_id) WHERE completed_at IS NULL;
CREATE INDEX IF NOT EXISTS finding_occurrences_projection_subject ON zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,subject_id,occurrence_id);

CREATE OR REPLACE FUNCTION zasp_code_cloud.capture_finding_projection() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $capture$
BEGIN
 -- Late source events remain in history. Only the current authoritative
 -- observation can replace the projection head.
 INSERT INTO zasp_code_cloud.finding_projection_deliveries AS q
  (organization_id,workspace_id,environment_id,occurrence_id,target,finding_id,evidence_id,observed_at,recorded_at,generation)
 SELECT NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.occurrence_id,k,NEW.finding_id,NEW.evidence_id,NEW.observed_at,NEW.recorded_at,1
 FROM unnest(ARRAY['graph','search']) k
 WHERE EXISTS(SELECT 1 FROM zasp_code_cloud.finding_occurrences c
  WHERE (c.organization_id,c.workspace_id,c.environment_id,c.occurrence_id,c.finding_id,c.last_seen,c.evidence_id)=
   (NEW.organization_id,NEW.workspace_id,NEW.environment_id,NEW.occurrence_id,NEW.finding_id,NEW.observed_at,NEW.evidence_id))
 ON CONFLICT ON CONSTRAINT finding_projection_deliveries_pkey DO UPDATE SET
  finding_id=EXCLUDED.finding_id,evidence_id=EXCLUDED.evidence_id,observed_at=EXCLUDED.observed_at,recorded_at=EXCLUDED.recorded_at,
  generation=q.generation+1,available_at=clock_timestamp(),lease_token=NULL,completed_at=NULL,content_digest=NULL
 WHERE q.observed_at<EXCLUDED.observed_at;
 RETURN NULL;
END $capture$;
ALTER FUNCTION zasp_code_cloud.capture_finding_projection() OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.capture_finding_projection() FROM PUBLIC;
CREATE OR REPLACE TRIGGER capture_finding_projection AFTER INSERT ON zasp_code_cloud.finding_projection_outbox
 FOR EACH ROW EXECUTE FUNCTION zasp_code_cloud.capture_finding_projection();

-- Existing v8 observations use the current authoritative head on first upgrade.
INSERT INTO zasp_code_cloud.finding_projection_deliveries
 (organization_id,workspace_id,environment_id,occurrence_id,target,finding_id,evidence_id,observed_at,recorded_at,generation)
SELECT p.organization_id,p.workspace_id,p.environment_id,p.occurrence_id,k,p.finding_id,p.evidence_id,p.observed_at,p.recorded_at,1
FROM zasp_code_cloud.finding_projection_outbox p JOIN zasp_code_cloud.finding_occurrences c
 ON (c.organization_id,c.workspace_id,c.environment_id,c.occurrence_id,c.finding_id,c.last_seen,c.evidence_id)=
 (p.organization_id,p.workspace_id,p.environment_id,p.occurrence_id,p.finding_id,p.observed_at,p.evidence_id)
CROSS JOIN unnest(ARRAY['graph','search']) k ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION zasp_authorization80_worker.code_cloud_projection_claim(projection_target text,token text,lim integer,seconds integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $claim$
DECLARE result jsonb;
BEGIN
 IF NOT COALESCE(public.zasp_execution_principal_ready(CASE projection_target
  WHEN 'graph' THEN 'zasp_projection_graph_worker' WHEN 'search' THEN 'zasp_projection_search_worker' END),false)
 THEN RAISE insufficient_privilege; END IF;
 IF NOT COALESCE(token~'^[0-9a-f]{32}$' AND lim BETWEEN 1 AND 50 AND seconds BETWEEN 3 AND 600,false)
 THEN RAISE invalid_parameter_value; END IF;
 WITH candidates AS (
  SELECT q.organization_id,q.workspace_id,q.environment_id,q.occurrence_id
  FROM zasp_code_cloud.finding_projection_deliveries q
  WHERE q.target=projection_target AND q.completed_at IS NULL AND q.available_at<=clock_timestamp()
  ORDER BY q.available_at,q.recorded_at,q.occurrence_id LIMIT lim FOR UPDATE SKIP LOCKED
 ), leased AS (
  UPDATE zasp_code_cloud.finding_projection_deliveries q SET available_at=clock_timestamp()+make_interval(secs=>seconds),lease_token=token
  FROM candidates c WHERE (q.organization_id,q.workspace_id,q.environment_id,q.occurrence_id,q.target)=
   (c.organization_id,c.workspace_id,c.environment_id,c.occurrence_id,projection_target)
  RETURNING q.organization_id,q.workspace_id,q.environment_id,q.occurrence_id,q.finding_id,q.evidence_id,q.observed_at,q.generation
 )
 SELECT coalesce(jsonb_agg(to_jsonb(q)||jsonb_build_object(
  'subject_id',c.subject_id,'subject_kind',c.subject_kind,'surface',c.surface,'title',f.title,
  'snapshot_id',public.zasp_discovery_canonical_id(q.organization_id,q.workspace_id,q.environment_id,'code_cloud_projection_snapshot',jsonb_build_array(q.occurrence_id,q.generation,q.evidence_id)::text),
  'edge_id',public.zasp_discovery_canonical_id(q.organization_id,q.workspace_id,q.environment_id,'code_cloud_projection_edge',q.occurrence_id))
  ORDER BY q.organization_id,q.workspace_id,q.environment_id,q.occurrence_id),'[]'::jsonb) INTO result
 FROM leased q JOIN zasp_code_cloud.finding_occurrences c USING(organization_id,workspace_id,environment_id,occurrence_id,finding_id)
 JOIN public.zasp_risk_findings f ON (f.organization_id,f.workspace_id,f.environment_id,f.id)=(q.organization_id,q.workspace_id,q.environment_id,q.finding_id);
 RETURN result;
END $claim$;

CREATE OR REPLACE FUNCTION zasp_authorization80_worker.code_cloud_projection_ack(o text,w text,e text,i text,projection_target text,expected bigint,token text,digest text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $ack$
BEGIN
 IF NOT COALESCE(public.zasp_execution_principal_ready(CASE projection_target
  WHEN 'graph' THEN 'zasp_projection_graph_worker' WHEN 'search' THEN 'zasp_projection_search_worker' END),false)
 THEN RAISE insufficient_privilege; END IF;
 IF NOT COALESCE(digest~'^[0-9a-f]{64}$' AND token~'^[0-9a-f]{32}$' AND expected>0,false) THEN RAISE invalid_parameter_value; END IF;
 UPDATE zasp_code_cloud.finding_projection_deliveries q SET completed_at=clock_timestamp(),content_digest=digest,lease_token=NULL
 WHERE (q.organization_id,q.workspace_id,q.environment_id,q.occurrence_id,q.target,q.generation,q.lease_token)=
  (o,w,e,i,projection_target,expected,token) AND q.completed_at IS NULL AND q.available_at>clock_timestamp();
 RETURN to_jsonb(FOUND);
END $ack$;

CREATE OR REPLACE FUNCTION zasp_authorization80_worker.code_cloud_projection_rebuild(o text,w text,e text,projection_target text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $rebuild$
DECLARE modified bigint;
BEGIN
 IF session_user<>'zasp_operator' THEN RAISE insufficient_privilege; END IF;
 IF NOT COALESCE(public.zasp_valid_product_id(o) AND public.zasp_valid_product_id(w) AND public.zasp_valid_product_id(e)
  AND projection_target IN('graph','search'),false) THEN RAISE invalid_parameter_value; END IF;
 UPDATE zasp_code_cloud.finding_projection_deliveries q SET available_at=clock_timestamp(),lease_token=NULL,completed_at=NULL,content_digest=NULL
 WHERE (q.organization_id,q.workspace_id,q.environment_id,q.target)=(o,w,e,projection_target);
 GET DIAGNOSTICS modified=ROW_COUNT;
 RETURN modified;
END $rebuild$;

ALTER FUNCTION zasp_authorization80_worker.code_cloud_projection_claim(text,text,integer,integer) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80_worker.code_cloud_projection_ack(text,text,text,text,text,bigint,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80_worker.code_cloud_projection_rebuild(text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80_worker.code_cloud_projection_claim(text,text,integer,integer),
 zasp_authorization80_worker.code_cloud_projection_ack(text,text,text,text,text,bigint,text,text),zasp_authorization80_worker.code_cloud_projection_rebuild(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80_worker.code_cloud_projection_claim(text,text,integer,integer),
 zasp_authorization80_worker.code_cloud_projection_ack(text,text,text,text,text,bigint,text,text) TO zasp_projection_graph_worker,zasp_projection_search_worker;

CREATE OR REPLACE FUNCTION zasp_code_cloud.graph_relationships(o text,w text,e text,root_id text,direction text)
RETURNS TABLE(id text,from_id text,to_id text,kind text,provider text,integration_id text,record_id text,
 authority_scope text,evidence_kind text,operation text,state text,observed_at timestamptz,checked_at timestamptz,coverage text,history jsonb)
LANGUAGE plpgsql STABLE SET search_path=pg_catalog,public AS $relation$
BEGIN
 RETURN QUERY
 SELECT public.zasp_discovery_canonical_id(o,w,e,'code_cloud_projection_edge',c.occurrence_id),c.finding_id,c.subject_id,
  'observed_on'::text,'code_cloud'::text,NULL::text,q.evidence_id,c.subject_id,'observed'::text,c.surface,'present'::text,q.observed_at,coalesce(q.completed_at,q.recorded_at),
  CASE WHEN q.completed_at IS NULL THEN 'projection_pending' ELSE 'observed' END,
  jsonb_build_array(jsonb_build_object('state','present','change','observed','coverage','observed','observed_at',q.observed_at,
    'source',c.surface,'record_id',q.evidence_id,'authority_scope',c.subject_id,'evidence_kind','observed'))
 FROM zasp_code_cloud.finding_occurrences c JOIN zasp_code_cloud.finding_projection_deliveries q
  USING(organization_id,workspace_id,environment_id,finding_id,occurrence_id)
 WHERE (c.organization_id,c.workspace_id,c.environment_id,q.target)=(o,w,e,'graph')
  AND (($5 IN('outgoing','both') AND c.finding_id=root_id) OR ($5 IN('incoming','both') AND c.subject_id=root_id))
  AND zasp_code_cloud.occurrence_visible(o,w,e,c.occurrence_id);
 RETURN QUERY SELECT * FROM zasp_code_cloud.build_graph_relationships(o,w,e,root_id,direction);
END
$relation$;
ALTER FUNCTION zasp_code_cloud.graph_relationships(text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.graph_relationships(text,text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_authorization80.graph_node(o text,w text,e text,i text)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $node$
 SELECT coalesce(zasp_authorization80.inventory_relationship_end(o,w,e,i), (
   SELECT jsonb_build_object('name',v->>'name','kind',v->>'kind','provider',v->>'provider','source_kind',v->>'source_kind')
   FROM zasp_graph.provider_node(o,w,e,i) AS v
   WHERE v IS NOT NULL AND zasp_authorization80.allowed(o,w,e,v->>'authorization_kind',v->>'authorization_id')), (
   SELECT jsonb_build_object('name',f.title,'kind','finding','provider','code_cloud','source_kind','finding_group')
   FROM public.zasp_risk_findings f WHERE (f.organization_id,f.workspace_id,f.environment_id,f.id,f.source)=(o,w,e,i,'code_cloud')
   AND zasp_code_cloud.finding_visible(o,w,e,i)), (
   SELECT jsonb_build_object('name',s.name,'kind','environment','provider','code_cloud','source_kind','environment')
   FROM public.zasp_environments s WHERE (s.organization_id,s.workspace_id,s.id)=(o,w,e) AND i=e
    AND zasp_authorization80.allowed(o,w,e,'environment',e)
    AND EXISTS(SELECT 1 FROM zasp_code_cloud.finding_occurrences c JOIN zasp_code_cloud.finding_projection_deliveries q
      USING(organization_id,workspace_id,environment_id,finding_id,occurrence_id)
      WHERE (c.organization_id,c.workspace_id,c.environment_id,c.subject_kind,c.subject_id,q.target)=(o,w,e,'environment',e,'graph')
       AND zasp_code_cloud.occurrence_visible(o,w,e,c.occurrence_id))))
$node$;

DO $read_contract$
DECLARE definition text; f regprocedure:='zasp_authorization80.relationship_graph(text,text,text,text,text,text,text,integer)';
 previous constant text:='SELECT edge.*,ends.src,ends.dst FROM zasp_graph.all_relationships(o,w,e,root_id,direction) edge';
 replacement constant text:='SELECT edge.*,ends.src,ends.dst FROM (
    SELECT * FROM zasp_graph.all_relationships(o,w,e,root_id,direction)
    UNION ALL SELECT * FROM zasp_code_cloud.graph_relationships(o,w,e,root_id,direction)) edge';
BEGIN
 definition:=pg_get_functiondef(f);
 IF strpos(definition,replacement)>0 THEN RETURN; END IF;
 IF length(definition)-length(replace(definition,previous,''))<>length(previous)
 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='code-to-cloud graph reader predecessor changed'; END IF;
 EXECUTE replace(definition,previous,replacement);
END $read_contract$;
