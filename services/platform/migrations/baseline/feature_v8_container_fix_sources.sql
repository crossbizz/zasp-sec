CREATE TABLE IF NOT EXISTS zasp_code_cloud.container_fix_sources (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 binding_id text NOT NULL CHECK(public.zasp_valid_product_id(binding_id)),
 finding_id text NOT NULL, occurrence_id text NOT NULL, repository_id text NOT NULL,
 revision text NOT NULL CHECK(revision~'^[0-9a-f]{40}$'),
 dockerfile_path text NOT NULL CHECK(octet_length(dockerfile_path)>=1 AND octet_length(dockerfile_path)<=512
  AND dockerfile_path~*'(^|/)Dockerfile$' AND dockerfile_path!~'(^/|//|(^|/)[.]{1,2}(/|$)|[[:cntrl:]]|\\|:)'),
 before_digest text NOT NULL CHECK(before_digest~'^sha256:[0-9a-f]{64}$'),
 base_digest text NOT NULL CHECK(base_digest~'^sha256:[0-9a-f]{64}$'),
 source_line integer NOT NULL CHECK(source_line BETWEEN 1 AND 1048576),
 evidence_id text NOT NULL CHECK(public.zasp_valid_product_id(evidence_id) AND evidence_id<>binding_id),
 observed_at timestamptz NOT NULL, expires_at timestamptz NOT NULL, revoked_at timestamptz,
 PRIMARY KEY(organization_id,workspace_id,environment_id,binding_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,occurrence_id)
  REFERENCES zasp_code_cloud.finding_occurrences(organization_id,workspace_id,environment_id,occurrence_id) ON DELETE CASCADE,
 FOREIGN KEY(organization_id,workspace_id,environment_id,repository_id)
  REFERENCES public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id) ON DELETE CASCADE,
 CHECK(expires_at>observed_at AND expires_at<=observed_at+interval '1 hour')
);
ALTER TABLE zasp_code_cloud.container_fix_sources OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.container_fix_sources ENABLE ROW LEVEL SECURITY;
ALTER TABLE zasp_code_cloud.container_fix_sources FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS authority ON zasp_code_cloud.container_fix_sources;
CREATE POLICY authority ON zasp_code_cloud.container_fix_sources TO zasp_discovery_authority USING(true) WITH CHECK(true);
REVOKE ALL ON zasp_code_cloud.container_fix_sources FROM PUBLIC;

-- The reviewed mapping belongs to the source occurrence. Production rollout
-- independently observes the built workload image and never uses this base digest.
CREATE OR REPLACE FUNCTION zasp_code_cloud.register_container_fix_source(o text,w text,e text,binding text,
 f text,i text,r text,rev text,dockerfile text,bytes_digest text,current_base text,line_number integer,
 evidence text,expiry timestamptz) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $enroll$
DECLARE observed timestamptz:=clock_timestamp();
BEGIN
 PERFORM zasp_code_cloud.require_rollout_writer();
 IF NOT coalesce(isfinite(expiry) AND expiry>observed AND expiry<=observed+interval '1 hour',false) THEN
  RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='container source evidence expiry rejected';
 END IF;
 PERFORM 1 FROM zasp_code_cloud.finding_occurrences c
 JOIN public.zasp_inventory_entities v ON (v.organization_id,v.workspace_id,v.environment_id,v.id)=(o,w,e,r)
 WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id,c.occurrence_id,c.subject_id,c.revision,c.evidence_id)=
  (o,w,e,f,i,r,rev,evidence) AND c.subject_kind='tool' AND c.surface='repository' AND c.disposition='active'
  AND (v.kind,v.product_kind,v.state)=('github_repository','tool','active')
 FOR SHARE OF c,v;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='container source occurrence unavailable'; END IF;
 INSERT INTO zasp_code_cloud.container_fix_sources
 VALUES(o,w,e,binding,f,i,r,rev,dockerfile,bytes_digest,current_base,line_number,evidence,observed,expiry,NULL)
 ON CONFLICT ON CONSTRAINT container_fix_sources_pkey DO NOTHING;
 RETURN EXISTS(SELECT FROM zasp_code_cloud.container_fix_sources s
 WHERE (s.organization_id,s.workspace_id,s.environment_id,s.binding_id)=(o,w,e,binding) AND s.revoked_at IS NULL
  AND (s.finding_id,s.occurrence_id,s.repository_id,s.revision,s.dockerfile_path,s.before_digest,s.base_digest,
       s.source_line,s.evidence_id,s.expires_at)=(f,i,r,rev,dockerfile,bytes_digest,current_base,line_number,evidence,expiry));
END $enroll$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.revoke_container_fix_source(o text,w text,e text,binding text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $revoke$
BEGIN
 PERFORM zasp_code_cloud.require_rollout_writer();
 UPDATE zasp_code_cloud.container_fix_sources s SET revoked_at=clock_timestamp()
 WHERE (s.organization_id,s.workspace_id,s.environment_id,s.binding_id)=(o,w,e,binding) AND s.revoked_at IS NULL;
 RETURN EXISTS(SELECT FROM zasp_code_cloud.container_fix_sources s
 WHERE (s.organization_id,s.workspace_id,s.environment_id,s.binding_id)=(o,w,e,binding));
END $revoke$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.container_fix_source_current(o text,w text,e text,f text,p jsonb,as_of timestamptz)
RETURNS boolean LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $current$
 SELECT EXISTS(
  SELECT FROM zasp_code_cloud.container_fix_sources s
  JOIN zasp_code_cloud.finding_occurrences c
   ON (c.organization_id,c.workspace_id,c.environment_id,c.finding_id,c.occurrence_id,c.subject_id,c.revision,c.evidence_id)=
      (o,w,e,f,s.occurrence_id,s.repository_id,s.revision,s.evidence_id)
  JOIN public.zasp_inventory_entities v ON (v.organization_id,v.workspace_id,v.environment_id,v.id)=(o,w,e,s.repository_id)
  WHERE (s.organization_id,s.workspace_id,s.environment_id,s.finding_id,s.binding_id,s.occurrence_id,s.repository_id,s.revision,s.base_digest)=
    (o,w,e,f,p#>>'{container,source_binding_id}',p#>>'{container,occurrence_id}',p#>>'{source,source,repository_id}',
     p#>>'{source,source,revision}',p#>>'{container,current_digest}')
   AND s.revoked_at IS NULL AND s.observed_at<=as_of AND s.expires_at>as_of
   AND (v.kind,v.product_kind,v.state)=('github_repository','tool','active')
   AND (c.disposition,c.surface,c.subject_kind)=('active','repository','tool')
   AND CASE WHEN jsonb_typeof(p#>'{container,candidates}')='array' THEN
    jsonb_array_length(p#>'{container,candidates}') BETWEEN 1 AND 8
    AND NOT EXISTS(SELECT FROM jsonb_array_elements(p#>'{container,candidates}') item
    WHERE (item#>>'{edit,path}',item#>>'{edit,before_digest}',item#>>'{edit,start_line}') IS DISTINCT FROM
          (s.dockerfile_path,s.before_digest,s.source_line::text))
   ELSE false END)
$current$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.lock_container_fix_source(o text,w text,e text,f text,p jsonb) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $lock$
BEGIN
 PERFORM 1 FROM public.zasp_inventory_entities v
 WHERE (v.organization_id,v.workspace_id,v.environment_id,v.id)=(o,w,e,p#>>'{source,source,repository_id}') FOR SHARE;
 PERFORM 1 FROM zasp_code_cloud.finding_occurrences c
 WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id,c.occurrence_id)=(o,w,e,f,p#>>'{container,occurrence_id}') FOR SHARE;
 PERFORM 1 FROM zasp_code_cloud.container_fix_sources s
 WHERE (s.organization_id,s.workspace_id,s.environment_id,s.binding_id)=(o,w,e,p#>>'{container,source_binding_id}') FOR SHARE;
 IF NOT FOUND OR NOT zasp_code_cloud.container_fix_source_current(o,w,e,f,p,clock_timestamp()) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='fix container source authority unavailable';
 END IF;
END $lock$;

ALTER FUNCTION zasp_code_cloud.register_container_fix_source(text,text,text,text,text,text,text,text,text,text,text,integer,text,timestamptz) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.revoke_container_fix_source(text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.container_fix_source_current(text,text,text,text,jsonb,timestamptz) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.lock_container_fix_source(text,text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.register_container_fix_source(text,text,text,text,text,text,text,text,text,text,text,integer,text,timestamptz),
 zasp_code_cloud.revoke_container_fix_source(text,text,text,text),
 zasp_code_cloud.container_fix_source_current(text,text,text,text,jsonb,timestamptz),
 zasp_code_cloud.lock_container_fix_source(text,text,text,text,jsonb) FROM PUBLIC;
