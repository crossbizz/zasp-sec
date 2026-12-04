CREATE TABLE IF NOT EXISTS zasp_code_cloud.period_exports (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 id text NOT NULL CHECK(public.zasp_valid_product_id(id)),
 actor text NOT NULL CHECK(public.zasp_valid_product_id(actor)), request_key text NOT NULL,
 start_at timestamptz NOT NULL, end_at timestamptz NOT NULL CHECK(end_at>start_at),
 captured_at timestamptz NOT NULL, expires_at timestamptz NOT NULL CHECK(expires_at>captured_at),
 payload jsonb NOT NULL CHECK(jsonb_typeof(payload)='object' AND octet_length(payload::text)<=3145728),
 PRIMARY KEY(organization_id,workspace_id,environment_id,id),
 UNIQUE(organization_id,workspace_id,environment_id,actor,request_key),
 FOREIGN KEY(organization_id,workspace_id,environment_id) REFERENCES public.zasp_environments(organization_id,workspace_id,id) ON DELETE CASCADE
);
ALTER TABLE zasp_code_cloud.period_exports OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_code_cloud.period_exports FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.period_export_visible(o text,w text,e text,payload jsonb) RETURNS boolean
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $visible$
 SELECT NOT EXISTS (
  SELECT FROM jsonb_array_elements(payload->'assets') datum
  WHERE NOT zasp_authorization80.allowed(o,w,e,datum->>'resource_kind',datum->>'id')
 ) AND NOT EXISTS (
  SELECT FROM jsonb_array_elements(payload->'occurrences') datum
  WHERE NOT zasp_code_cloud.occurrence_visible(o,w,e,datum->>'id')
 )
$visible$;

CREATE OR REPLACE FUNCTION zasp_authorization80.create_code_cloud_period_export(o text,w text,e text,a text,rid text,k text,from_at timestamptz,to_at timestamptz)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $capture$
DECLARE saved zasp_code_cloud.period_exports%ROWTYPE; assets jsonb; evidence jsonb; body jsonb;
 captured timestamptz:=transaction_timestamp(); lifetime interval:=interval '7 days';
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['createCodeCloudPeriodExport'],'view_compliance',true,a);
 IF NOT coalesce(zasp_authorization80.allowed(o,w,e,'environment',e) AND zasp_authorization80.context()->>'fresh_auth'='true',false)
 THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 IF NOT coalesce(public.zasp_valid_product_id(rid) AND k~'^[a-zA-Z0-9_.:-]{16,128}$' AND isfinite(from_at) AND isfinite(to_at) AND
  to_at>from_at AND to_at-from_at<=interval '366 days' AND to_at<=captured,false)
 THEN RAISE EXCEPTION USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'zasp-code-cloud-export',o,w,e,a),0));
 DELETE FROM zasp_code_cloud.period_exports x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.actor)=(o,w,e,a) AND x.expires_at<=captured;
 SELECT * INTO saved FROM zasp_code_cloud.period_exports x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.actor,x.request_key)=(o,w,e,a,k);
 IF FOUND THEN
  IF NOT zasp_code_cloud.period_export_visible(o,w,e,saved.payload) THEN RETURN 'null'; END IF;
  IF (saved.start_at,saved.end_at) IS DISTINCT FROM (from_at,to_at) THEN RETURN '"conflict"'; END IF;
  RETURN saved.payload;
 END IF;
 IF (SELECT count(*) FROM zasp_code_cloud.period_exports x WHERE (x.organization_id,x.workspace_id,x.environment_id,x.actor)=(o,w,e,a))>=100 THEN RETURN '"capacity"'; END IF;
 WITH visible AS MATERIALIZED (
  SELECT i.id,i.product_kind,i.display_name,i.first_seen_at,
   CASE WHEN i.kind='github_repository' THEN 'repository'
        WHEN i.kind IN('aws_ecr_image','kubernetes_container_image') THEN 'image'
        WHEN i.product_kind='runtime' THEN 'workload'
        WHEN i.product_kind='agent' THEN 'agent' ELSE 'cloud' END AS category
  FROM public.zasp_inventory_entities i
  WHERE (i.organization_id,i.workspace_id,i.environment_id,i.state)=(o,w,e,'active') AND i.first_seen_at<to_at
   AND (i.kind IN('github_repository','aws_ecr_image','kubernetes_container_image') OR i.product_kind IN('runtime','agent') OR (i.product_kind='asset' AND i.winning_provider='aws'))
   AND zasp_authorization80.allowed(o,w,e,i.product_kind,i.id)
  ORDER BY i.id LIMIT 1001
 )
 SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id',v.id,'resource_kind',v.product_kind,'kind',v.category,'name',v.display_name,
  'first_seen',v.first_seen_at,'assessment_status',coalesce(result.status,'unknown'),'assessed_at',result.finished_at,
  'assessment_id',result.id,'revision',result.revision)) ORDER BY v.id),'[]'::jsonb) INTO assets
 FROM visible v LEFT JOIN LATERAL (
  SELECT h.status,h.finished_at,h.id,h.revision FROM zasp_code_cloud.github_assessments h
  WHERE v.category='repository' AND (h.organization_id,h.workspace_id,h.environment_id,h.repository_id)=(o,w,e,v.id)
   AND h.finished_at>=from_at AND h.finished_at<to_at
  ORDER BY h.finished_at DESC,h.id DESC LIMIT 1
 ) result ON true;
 SELECT coalesce(jsonb_agg(jsonb_strip_nulls(jsonb_build_object('id',datum.occurrence_id,'finding_id',datum.finding_id,
  'first_seen',datum.first_seen,'last_seen',datum.last_seen,'sla_due',datum.sla_due,'surface',datum.surface,
  'disposition_at_capture',datum.disposition,'expires_at',datum.expires_at,'evidence_id',datum.evidence_id)) ORDER BY datum.occurrence_id),'[]'::jsonb)
 INTO evidence FROM (
  SELECT c.* FROM zasp_code_cloud.finding_occurrences c WHERE (c.organization_id,c.workspace_id,c.environment_id)=(o,w,e)
  AND c.first_seen<to_at AND c.last_seen>=from_at AND zasp_code_cloud.occurrence_visible(o,w,e,c.occurrence_id)
  ORDER BY c.occurrence_id LIMIT 2001
 ) datum;
 IF jsonb_array_length(assets)>1000 OR jsonb_array_length(evidence)>2000 THEN RETURN '"capacity"'; END IF;
 body:=jsonb_build_object('schema','code-cloud-period.v1','id',rid,'organization_id',o,'workspace_id',w,'environment_id',e,'export_actor',a,
  'period_start',from_at,'period_end',to_at,'captured_at',captured,'expires_at',captured+lifetime,'assets',assets,'occurrences',evidence,
  'eligible_assets',jsonb_array_length(assets),'assessed_assets',(SELECT count(*) FROM jsonb_array_elements(assets) x WHERE x->>'assessment_status'='complete'),
  'unknown_assets',(SELECT count(*) FROM jsonb_array_elements(assets) x WHERE x->>'assessment_status'<>'complete'),
  'scoped_exceptions',(SELECT count(*) FROM jsonb_array_elements(evidence) x WHERE x->>'disposition_at_capture'='accepted_exception'));
 IF octet_length(body::text)>3145728 THEN RETURN '"capacity"'; END IF;
 INSERT INTO zasp_code_cloud.period_exports VALUES(o,w,e,rid,a,k,from_at,to_at,captured,captured+lifetime,body);
 RETURN body;
END $capture$;

CREATE OR REPLACE FUNCTION zasp_authorization80.get_code_cloud_period_export(o text,w text,e text,a text,rid text)
RETURNS jsonb LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $retrieve$
DECLARE body jsonb;
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['getCodeCloudPeriodExport'],'view_compliance',true,a);
 IF NOT zasp_authorization80.allowed(o,w,e,'environment',e) OR zasp_authorization80.context()#>>'{path_parameters,id}' IS DISTINCT FROM rid
 THEN RAISE EXCEPTION USING ERRCODE='42501'; END IF;
 SELECT x.payload INTO body FROM zasp_code_cloud.period_exports x
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.actor,x.id)=(o,w,e,a,rid) AND x.expires_at>statement_timestamp();
 IF NOT FOUND OR NOT zasp_code_cloud.period_export_visible(o,w,e,body) THEN RETURN 'null'; END IF;
 RETURN body;
END $retrieve$;

ALTER FUNCTION zasp_code_cloud.period_export_visible(text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.period_export_visible(text,text,text,jsonb) FROM PUBLIC;
ALTER FUNCTION zasp_authorization80.create_code_cloud_period_export(text,text,text,text,text,text,timestamptz,timestamptz) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.get_code_cloud_period_export(text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.create_code_cloud_period_export(text,text,text,text,text,text,timestamptz,timestamptz),zasp_authorization80.get_code_cloud_period_export(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.create_code_cloud_period_export(text,text,text,text,text,text,timestamptz,timestamptz),zasp_authorization80.get_code_cloud_period_export(text,text,text,text,text) TO zasp_discovery_api;
