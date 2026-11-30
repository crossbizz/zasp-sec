-- The caller supplies a single pins(checksum,fingerprint) row. Catalog OIDs
-- resolve signatures locally and never become part of the portable identity.
WITH RECURSIVE projection(oid) AS (
 SELECT p.oid FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 WHERE (n.nspname,p.proname) IN (
  ('public','zasp_production_security_agent_existing_tests_run_context_core'),
  ('public','zasp_production_security_agent_existing_tests_public_step'),
  ('public','zasp_security_agent_principal_ready'),
  ('zasp_ordered_public62','authorize'),('zasp_ordered_public62','classify'))
 UNION
 SELECT child.oid FROM projection d JOIN pg_catalog.pg_proc parent ON parent.oid=d.oid
 CROSS JOIN LATERAL pg_catalog.regexp_matches(parent.prosrc,'(public|zasp_[a-z0-9_]+)[.]([a-z][a-z0-9_]+)[[:space:]]*[(]','g') f(name)
 JOIN pg_catalog.pg_namespace n ON n.nspname=f.name[1]
 JOIN pg_catalog.pg_proc child ON (child.pronamespace,child.proname)=(n.oid,f.name[2])
), relations(oid) AS (
 SELECT DISTINCT c.oid FROM projection f JOIN pg_catalog.pg_proc p ON p.oid=f.oid
 CROSS JOIN LATERAL pg_catalog.regexp_matches(p.prosrc,'(public|zasp_[a-z0-9_]+)[.]([a-z][a-z0-9_]+)','g') ref(name)
 JOIN pg_catalog.pg_namespace n ON n.nspname=ref.name[1]
 JOIN pg_catalog.pg_class c ON (c.relnamespace,c.relname)=(n.oid,ref.name[2])
 WHERE c.relkind IN ('r','p','v','m','f')
), role_names(oid,name) AS (
 SELECT r.oid,CASE WHEN r.oid=(SELECT relowner FROM pg_catalog.pg_class WHERE oid='public.zasp_schema_versions'::regclass)
  THEN '<registered installer>' ELSE r.rolname::text END FROM pg_catalog.pg_roles r
 UNION ALL SELECT 0::oid,'PUBLIC'
), objects(value,acl) AS (
 SELECT pg_catalog.jsonb_build_array('schema',n.nspname,r.name)::text,n.nspacl
 FROM pg_catalog.pg_namespace n JOIN role_names r ON r.oid=n.nspowner WHERE n.nspname='zasp_legacy62'
 UNION ALL
 SELECT pg_catalog.jsonb_build_array('function',n.nspname,p.proname,pg_catalog.pg_get_function_identity_arguments(p.oid),
   CASE WHEN p.proowner=(SELECT e.extowner FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_depend d ON d.refobjid=e.oid
     WHERE e.extname='pgcrypto' AND d.classid='pg_catalog.pg_proc'::regclass AND d.objid=p.oid AND d.refclassid='pg_catalog.pg_extension'::regclass AND d.deptype='e')
     THEN '<pgcrypto owner>' ELSE r.name END,p.proconfig,p.prosecdef,p.provolatile,p.proisstrict,p.proleakproof,p.proparallel,p.proretset,
   pg_catalog.pg_get_function_result(p.oid),l.lanname,pg_catalog.replace(pg_catalog.replace(p.prosrc,pins.checksum,'<addon-checksum>'),pins.fingerprint,'<addon-fingerprint>'))::text,p.proacl
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN role_names r ON r.oid=p.proowner JOIN pg_catalog.pg_language l ON l.oid=p.prolang CROSS JOIN pins
 WHERE n.nspname='zasp_legacy62' OR p.oid IN (SELECT oid FROM projection)
 OR (n.nspname,p.proname) IN (('zasp_ordered_public62','ready'),('zasp_ordered_public62','fingerprint'),('public','zasp_sa_multistep_readiness'))
 UNION ALL
 SELECT pg_catalog.jsonb_build_array('relation',n.nspname,c.relname,c.relkind,c.relpersistence,r.name,c.relrowsecurity,c.relforcerowsecurity)::text,c.relacl
 FROM relations d JOIN pg_catalog.pg_class c ON c.oid=d.oid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN role_names r ON r.oid=c.relowner
 UNION ALL
 SELECT pg_catalog.jsonb_build_array('policy',n.nspname,c.relname,p.polname,p.polcmd,p.polpermissive,(SELECT pg_catalog.jsonb_agg(r.name ORDER BY r.name COLLATE "C") FROM role_names r WHERE r.oid=ANY(p.polroles)),
  pg_catalog.pg_get_expr(p.polqual,p.polrelid),pg_catalog.pg_get_expr(p.polwithcheck,p.polrelid))::text,NULL::aclitem[]
 FROM relations d JOIN pg_catalog.pg_class c ON c.oid=d.oid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace JOIN pg_catalog.pg_policy p ON p.polrelid=d.oid
 UNION ALL
 SELECT pg_catalog.jsonb_build_array('column',n.nspname,c.relname,a.attnum,a.attname,pg_catalog.format_type(a.atttypid,a.atttypmod),a.attnotnull)::text,a.attacl
 FROM relations d JOIN pg_catalog.pg_class c ON c.oid=d.oid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 JOIN pg_catalog.pg_attribute a ON a.attrelid=d.oid AND a.attnum>0 AND NOT a.attisdropped
 UNION ALL
 SELECT pg_catalog.jsonb_build_array('unexpected relation',c.relname)::text,c.relacl
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='zasp_legacy62'
), identities(value) AS (
 SELECT pg_catalog.jsonb_build_array(o.value,o.acl IS NULL,(SELECT pg_catalog.jsonb_agg(
  pg_catalog.jsonb_build_array(grantee.name,grantor.name,a.privilege_type,a.is_grantable)
  ORDER BY grantee.name COLLATE "C",grantor.name COLLATE "C",a.privilege_type COLLATE "C",a.is_grantable)
  FROM pg_catalog.aclexplode(o.acl) a JOIN role_names grantee ON grantee.oid=a.grantee
  JOIN role_names grantor ON grantor.oid=a.grantor))::text FROM objects o
) SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(pg_catalog.string_agg(value,E'\n' ORDER BY value COLLATE "C"),'UTF8')),'hex') FROM identities
