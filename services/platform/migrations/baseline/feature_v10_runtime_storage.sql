-- The authority field records the verified S3 encryption identity. Preserve
-- historical key ARNs and allow precisely the SSE-S3 algorithm identifier.
-- These ten definitions span current, precision and legacy execution. Replace
-- only their shared predicate, retaining the release-specific guards and ACLs.
DO $encryption$
DECLARE
 f record;
 old_pattern constant text := '^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]{8,128}$';
 new_pattern constant text := '^(AES256|arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]{8,128})$';
 n integer:=0;
BEGIN
 FOR f IN SELECT pg_get_functiondef(p.oid) AS definition
 FROM pg_proc p JOIN pg_namespace ns ON p.pronamespace=ns.oid
 WHERE (ns.nspname,p.proname) IN (
  ('public','zasp_runtime_commit_reserved_batch'),
  ('public','zasp_runtime_reconcile_batch'),
  ('public','zasp_runtime_lookup_acceptance'),
  ('zasp_precision_predecessor','zasp_runtime_commit_reserved_batch'),
  ('zasp_precision_predecessor','zasp_runtime_lookup_acceptance'),
  ('zasp_authorization80_runtime','runtime_commit_reserved_batch'),
  ('zasp_authorization80_runtime','runtime_reconcile_batch'),
  ('zasp_authorization80_runtime','runtime_lookup_acceptance'),
  ('zasp_authorization80_runtime','inner_commit_reserved_batch'),
  ('zasp_authorization80_runtime','inner_reconcile_batch'))
 AND p.proowner='zasp_discovery_authority'::regrole
 LOOP
  IF strpos(f.definition,old_pattern)>0 THEN
   EXECUTE replace(f.definition,old_pattern,new_pattern);
  ELSIF strpos(f.definition,new_pattern)=0 THEN
   RAISE EXCEPTION 'unexpected runtime encryption predicate';
  END IF;
  n:=n+1;
 END LOOP;
 IF n<>10 THEN RAISE EXCEPTION 'incomplete runtime encryption migration'; END IF;
END $encryption$;

-- A cache miss (including crash recovery) always falls back to the pinned
-- S3 version. Only the encrypted envelope is shared across stage processes.
CREATE UNLOGGED TABLE IF NOT EXISTS public.zasp_runtime_archive_cache (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 batch_id text NOT NULL, batch_generation bigint NOT NULL, envelope bytea NOT NULL,
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(organization_id,workspace_id,environment_id,batch_id,batch_generation),
 CHECK (octet_length(envelope) BETWEEN 32 AND 67117087)
);
ALTER TABLE public.zasp_runtime_archive_cache OWNER TO zasp_discovery_authority;
REVOKE ALL ON public.zasp_runtime_archive_cache FROM PUBLIC;
CREATE INDEX IF NOT EXISTS zasp_runtime_archive_cache_expiry ON public.zasp_runtime_archive_cache(expires_at);

CREATE OR REPLACE FUNCTION public.zasp_runtime_cached_archive(
 o text,w text,e text,b text,g bigint,worker text,token text,
 ref text,version_id text,checksum bytea,payload bytea
) RETURNS bytea LANGUAGE plpgsql SECURITY DEFINER
 SET search_path = pg_catalog,public SET lock_timeout = '250ms' AS $archive$
DECLARE
 stage_name text := public.zasp_runtime_stage_for_session();
 authority text := CASE stage_name WHEN 'archive' THEN 'zasp_runtime_archive_worker'
  WHEN 'index' THEN 'zasp_runtime_index_worker' WHEN 'correlate' THEN 'zasp_runtime_correlation_worker'
  WHEN 'project' THEN 'zasp_runtime_projection_worker' END;
 result bytea;
 session_search boolean := false;
BEGIN
 IF authority IS NULL OR public.zasp_runtime_principal_ready(authority) IS NOT TRUE OR NOT EXISTS (
  SELECT FROM public.zasp_runtime_batch_authorities a
  WHERE (a.organization_id,a.workspace_id,a.environment_id,a.batch_id,a.batch_generation)=(o,w,e,b,g)
    AND (a.raw_artifact_reference,a.raw_artifact_version_id,a.raw_artifact_checksum)=(ref,version_id,checksum)
 ) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='runtime cache authority rejected'; END IF;
 IF stage_name='index' THEN
  SELECT EXISTS (
   SELECT FROM (
    SELECT organization_id,workspace_id,environment_id,batch_id,batch_generation,worker_id,lease_digest,lease_until
     FROM public.zasp_runtime_session_search_outbox WHERE state='leased'
    UNION ALL
    SELECT organization_id,workspace_id,environment_id,batch_id,batch_generation,worker_id,lease_digest,lease_until
     FROM public.zasp_runtime_sandbox_search_outbox WHERE state='leased'
   ) s WHERE (s.organization_id,s.workspace_id,s.environment_id,s.batch_id,s.batch_generation)=(o,w,e,b,g)
     AND s.worker_id=worker AND s.lease_digest=public.digest(convert_to(token,'UTF8'),'sha256')
     AND s.lease_until>clock_timestamp()
  ) INTO session_search;
 END IF;
 IF NOT session_search AND NOT EXISTS (
  SELECT FROM public.zasp_runtime_stage_work s
  WHERE (s.organization_id,s.workspace_id,s.environment_id,s.batch_id,s.batch_generation)=(o,w,e,b,g)
    AND s.stage=stage_name AND s.state='leased' AND s.lease_owner=worker AND s.lease_token=token
    AND s.lease_expires_at>clock_timestamp()
 ) THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='runtime cache lease rejected'; END IF;

 IF payload IS NOT NULL THEN
  IF session_search THEN RETURN NULL; END IF;
  -- Bound both live bytes and row count, also after bursts or abandonment.
  -- Serialize admission briefly so concurrent writers cannot overfill it.
  PERFORM pg_advisory_xact_lock(hashtextextended('zasp-runtime-archive-cache',0));
  DELETE FROM public.zasp_runtime_archive_cache WHERE expires_at<=clock_timestamp();
  IF (SELECT count(*)<4096 AND coalesce(sum(octet_length(envelope)),0)+octet_length(payload)<=536870912
       FROM public.zasp_runtime_archive_cache) THEN
   INSERT INTO public.zasp_runtime_archive_cache VALUES(o,w,e,b,g,payload,clock_timestamp()+interval '5 minutes')
    ON CONFLICT (organization_id,workspace_id,environment_id,batch_id,batch_generation)
    DO UPDATE SET envelope=EXCLUDED.envelope,expires_at=EXCLUDED.expires_at;
  END IF;
 ELSIF session_search THEN
  -- Session search is the last raw reader. Completion needs only its receipt.
  DELETE FROM public.zasp_runtime_archive_cache
   WHERE (organization_id,workspace_id,environment_id,batch_id,batch_generation)=(o,w,e,b,g)
     AND expires_at>clock_timestamp() RETURNING envelope INTO result;
 ELSE
  SELECT envelope INTO result FROM public.zasp_runtime_archive_cache
   WHERE (organization_id,workspace_id,environment_id,batch_id,batch_generation)=(o,w,e,b,g)
     AND expires_at>clock_timestamp();
 END IF;
 RETURN result;
END $archive$;

ALTER FUNCTION public.zasp_runtime_cached_archive(text,text,text,text,bigint,text,text,text,text,bytea,bytea)
 OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION public.zasp_runtime_cached_archive(text,text,text,text,bigint,text,text,text,text,bytea,bytea)
 FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.zasp_runtime_cached_archive(text,text,text,text,bigint,text,text,text,text,bytea,bytea)
 TO zasp_runtime_archive_worker,zasp_runtime_index_worker,zasp_runtime_correlation_worker,zasp_runtime_projection_worker;
