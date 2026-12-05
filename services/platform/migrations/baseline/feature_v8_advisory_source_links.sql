-- A human routing receipt is independent of assessed contents, rollout proof,
-- finding anchors and build attestation. Both inventory IDs are required.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.advisory_source_link_reviews (
 organization_id text NOT NULL,workspace_id text NOT NULL,environment_id text NOT NULL,
 workload_id text NOT NULL,repository_id text NOT NULL,reviewer_id text NOT NULL,
 idempotency_key text NOT NULL,intent_digest bytea NOT NULL,receipt jsonb NOT NULL,
 PRIMARY KEY (organization_id,workspace_id,environment_id,workload_id),
 UNIQUE (organization_id,workspace_id,environment_id,reviewer_id,idempotency_key),
 FOREIGN KEY (organization_id,workspace_id,environment_id,workload_id)
  REFERENCES public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id) ON DELETE CASCADE,
 FOREIGN KEY (organization_id,workspace_id,environment_id,repository_id)
  REFERENCES public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id) ON DELETE CASCADE
);
ALTER TABLE zasp_code_cloud.advisory_source_link_reviews OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.advisory_source_link_reviews ENABLE ROW LEVEL SECURITY;
ALTER TABLE zasp_code_cloud.advisory_source_link_reviews FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS authority ON zasp_code_cloud.advisory_source_link_reviews;
CREATE POLICY authority ON zasp_code_cloud.advisory_source_link_reviews
 TO zasp_discovery_authority USING (true) WITH CHECK (true);
REVOKE ALL ON zasp_code_cloud.advisory_source_link_reviews FROM PUBLIC;

CREATE INDEX IF NOT EXISTS v8_fresh_github_repository_name ON public.zasp_inventory_source_observations
 (organization_id,workspace_id,environment_id,lower(stable_fields->>'repository'),entity_id)
 WHERE source_kind='github_repository' AND source_state='present';

-- Resolve the two authorized winning observations. Exact ID mode also
-- establishes visibility for a retained receipt after a name or evidence refresh.
CREATE OR REPLACE FUNCTION zasp_code_cloud.advisory_source_link_pairs(o text,w text,e text,workload text,repository text,require_match boolean)
RETURNS TABLE(repository_id text,repository_name text,basis_digest text)
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $pairs$
 SELECT repo.id,repo.display_name,'sha256:'||encode(public.digest(
  convert_to(jsonb_build_array(runtime.id,repo.id,rs.evidence_id,gs.evidence_id,
   rs.stable_fields->>'name',gs.stable_fields->>'repository',repo.display_name)::text,'UTF8'),'sha256'),'hex')
 FROM public.zasp_inventory_entities runtime
 JOIN public.zasp_inventory_source_observations rs
  ON (rs.organization_id,rs.workspace_id,rs.environment_id,rs.entity_id,rs.integration_id,rs.source)=
   (o,w,e,runtime.id,runtime.winning_integration_id,runtime.winning_source)
 JOIN public.zasp_inventory_entities repo
  ON (repo.organization_id,repo.workspace_id,repo.environment_id,repo.state,repo.product_kind,repo.winning_provider)=
   (o,w,e,'active','tool','github')
 JOIN public.zasp_inventory_source_observations gs
  ON (gs.organization_id,gs.workspace_id,gs.environment_id,gs.entity_id,gs.integration_id,gs.source)=
   (o,w,e,repo.id,repo.winning_integration_id,repo.winning_source)
 WHERE (runtime.organization_id,runtime.workspace_id,runtime.environment_id,runtime.id,runtime.state,runtime.winning_provider)=
   (o,w,e,workload,'active','kubernetes')
  AND runtime.product_kind IN('runtime','asset')
  AND (rs.source_kind,rs.source_state,gs.source_kind,gs.source_state)=('kubernetes_workload','present','github_repository','present')
  AND (repository IS NULL OR repo.id=repository)
  AND zasp_authorization80.allowed(o,w,e,runtime.product_kind,runtime.id)
  AND zasp_authorization80.allowed(o,w,e,'tool',repo.id)
  AND (NOT require_match OR (rs.evidence_id IS NOT NULL AND gs.evidence_id IS NOT NULL
   AND rs.fresh_until>transaction_timestamp() AND gs.fresh_until>transaction_timestamp()
   AND rs.stable_fields->>'name'~'^[A-Za-z0-9_.-]{1,100}$'
   AND lower(rs.stable_fields->>'name')=lower(gs.stable_fields->>'repository')))
 ORDER BY repo.id LIMIT 2
$pairs$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.advisory_source_link(o text,w text,e text,workload text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $link$
 WITH reviewed AS (
  SELECT r.repository_id,r.receipt FROM zasp_code_cloud.advisory_source_link_reviews r
  WHERE (r.organization_id,r.workspace_id,r.environment_id,r.workload_id)=(o,w,e,workload)
 ), suggested AS MATERIALIZED (
  SELECT p.* FROM zasp_code_cloud.advisory_source_link_pairs(o,w,e,workload,NULL,true) p
  WHERE NOT EXISTS(SELECT FROM reviewed)
 )
 SELECT coalesce(
  (SELECT r.receipt FROM reviewed r
   JOIN LATERAL zasp_code_cloud.advisory_source_link_pairs(o,w,e,workload,r.repository_id,false) p ON true),
  (SELECT jsonb_build_object('kind','suggestion','workload_id',workload,'repository_id',s.repository_id,
   'repository_name',s.repository_name,'basis','workload_repository_name_match','basis_digest',s.basis_digest,'version',1)
   FROM suggested s WHERE (SELECT count(*) FROM suggested)=1))
$link$;

CREATE OR REPLACE FUNCTION zasp_authorization80.review_advisory_source_link(o text,w text,e text,actor text,workload text,repository text,
 expected_version bigint,key_value text,basis_value text,why text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $review$
DECLARE proof jsonb:=zasp_authorization80.context(); prior zasp_code_cloud.advisory_source_link_reviews%ROWTYPE;
 candidate record; fingerprint bytea; result jsonb;
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['reviewAdvisorySourceLink'],'manage_findings',true,actor);
 IF NOT coalesce(proof->'collection'='false'::jsonb AND proof#>>'{path_parameters,workloadId}'=workload
  AND proof#>>'{path_parameters,repositoryId}'=repository,false)
  OR NOT EXISTS(SELECT FROM zasp_code_cloud.advisory_source_link_pairs(o,w,e,workload,repository,false))
 THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='source link targets unavailable'; END IF;
 IF NOT coalesce(expected_version>0 AND key_value~'^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$'
  AND basis_value~'^sha256:[0-9a-f]{64}$' AND octet_length(why) BETWEEN 1 AND 512
  AND btrim(why)=why AND why!~'[[:cntrl:]]',false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='source link review rejected'; END IF;
 fingerprint:=public.digest(convert_to(jsonb_build_array(workload,repository,expected_version,basis_value,why)::text,'UTF8'),'sha256');
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'zasp-source-link-key',o,w,e,actor,key_value),0));
 SELECT * INTO prior FROM zasp_code_cloud.advisory_source_link_reviews r
 WHERE (r.organization_id,r.workspace_id,r.environment_id,r.reviewer_id,r.idempotency_key)=(o,w,e,actor,key_value);
 IF FOUND THEN RETURN CASE WHEN prior.intent_digest=fingerprint THEN prior.receipt ELSE '"conflict"'::jsonb END; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'zasp-source-link-workload',o,w,e,workload),0));
 -- Keep both winning observations and their inventory selection stable
 -- through persistence. The signed proof fence handles grants separately.
 PERFORM v.id FROM public.zasp_inventory_entities v
 WHERE (v.organization_id,v.workspace_id,v.environment_id)=(o,w,e)
  AND v.id IN(workload,repository) ORDER BY v.id FOR SHARE OF v;
 PERFORM s.entity_id FROM public.zasp_inventory_entities v JOIN public.zasp_inventory_source_observations s
  ON (s.organization_id,s.workspace_id,s.environment_id,s.entity_id,s.integration_id,s.source)=
   (o,w,e,v.id,v.winning_integration_id,v.winning_source)
 WHERE (v.organization_id,v.workspace_id,v.environment_id)=(o,w,e)
  AND v.id IN(workload,repository) ORDER BY s.entity_id FOR SHARE OF s;
 SELECT * INTO candidate FROM zasp_code_cloud.advisory_source_link_pairs(o,w,e,workload,repository,true);
 IF NOT FOUND OR expected_version<>1 OR candidate.basis_digest IS DISTINCT FROM basis_value
  OR EXISTS(SELECT FROM zasp_code_cloud.advisory_source_link_reviews r
   WHERE (r.organization_id,r.workspace_id,r.environment_id,r.workload_id)=(o,w,e,workload))
 THEN RETURN '"conflict"'::jsonb; END IF;
 result:=jsonb_build_object('kind','human_source_association','workload_id',workload,'repository_id',repository,
  'repository_name',candidate.repository_name,'basis','workload_repository_name_match','basis_digest',basis_value,'version',2,
  'receipt_id',public.zasp_discovery_canonical_id(o,w,e,'advisory_source_link',workload),
  'reviewer_id',actor,'reason',why,'reviewed_at',transaction_timestamp());
 INSERT INTO zasp_code_cloud.advisory_source_link_reviews(organization_id,workspace_id,environment_id,
  workload_id,repository_id,reviewer_id,idempotency_key,intent_digest,receipt)
 VALUES (o,w,e,workload,repository,actor,key_value,fingerprint,result);
 RETURN result;
END $review$;

ALTER FUNCTION zasp_code_cloud.advisory_source_link_pairs(text,text,text,text,text,boolean) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.advisory_source_link(text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.review_advisory_source_link(text,text,text,text,text,text,bigint,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.advisory_source_link_pairs(text,text,text,text,text,boolean),
 zasp_code_cloud.advisory_source_link(text,text,text,text),
 zasp_authorization80.review_advisory_source_link(text,text,text,text,text,text,bigint,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.review_advisory_source_link(text,text,text,text,text,text,bigint,text,text,text) TO zasp_discovery_api;
