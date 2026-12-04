-- The canonical legacy reader still owns the base finding and ticket. Attach
-- code-to-cloud fields only from endpoints in the same checked read proof.
CREATE OR REPLACE FUNCTION zasp_code_cloud.finding_projection(o text,w text,e text,f text,base jsonb,include_history boolean) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $projection$
DECLARE grp zasp_code_cloud.finding_groups%ROWTYPE; observations jsonb; evidence jsonb;
 location_value text; due timestamptz; original text; reason text; priority text; bucket text;
 runtime_match boolean; reviewed_fix boolean; verification jsonb;
BEGIN
 IF base->>'source'<>'code_cloud' THEN RETURN base; END IF;
 IF NOT zasp_code_cloud.finding_visible(o,w,e,f) THEN
  RAISE EXCEPTION USING ERRCODE='P0002',MESSAGE='risk finding missing';
 END IF;
 SELECT * INTO STRICT grp FROM zasp_code_cloud.finding_groups g
 WHERE (g.organization_id,g.workspace_id,g.environment_id,g.finding_id)=(o,w,e,f);
 WITH visible AS MATERIALIZED (
  SELECT x.* FROM zasp_code_cloud.finding_occurrences x
  WHERE (x.organization_id,x.workspace_id,x.environment_id,x.finding_id)=(o,w,e,f)
   AND zasp_code_cloud.occurrence_visible(o,w,e,x.occurrence_id)
 )
 SELECT jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
  'id',x.occurrence_id,'surface',x.surface,'location',x.location,'first_seen',x.first_seen,'last_seen',x.last_seen,
  'severity',x.severity,'original_severity',x.original_severity,'disposition',x.disposition,
  'evidence_ids',jsonb_build_array(x.evidence_id),'revision',x.revision,'rule_version',x.rule_version,
  'expires_at',x.expires_at,'verified_at',x.verified_at,
  'exception_request',CASE WHEN include_history THEN zasp_code_cloud.current_exception_request(o,w,e,x.occurrence_id) END)) ORDER BY x.occurrence_id),
  min(x.sla_due),min(x.location),
  (SELECT y.severity FROM visible y ORDER BY array_position(ARRAY['critical','high','medium','low'],y.severity),y.occurrence_id LIMIT 1),
  (SELECT jsonb_agg(n.evidence_id ORDER BY n.evidence_id) FROM (
   SELECT DISTINCT y.evidence_id FROM visible y ORDER BY y.evidence_id LIMIT 64) n)
 INTO observations,due,location_value,original,evidence FROM visible x;
 verification:=zasp_code_cloud.finding_verification(o,w,e,f,include_history);
 runtime_match:=EXISTS(SELECT 1 FROM jsonb_array_elements(verification) k
  WHERE k#>>'{status,advisory_impact}'='affected' OR coalesce((k#>>'{status,on_affected}')::integer,0)>0);
 reviewed_fix:=EXISTS(SELECT 1 FROM zasp_code_cloud.fix_proposals p
  WHERE (p.organization_id,p.workspace_id,p.environment_id,p.finding_id)=(o,w,e,f) AND p.reviewer_id IS NOT NULL
   AND zasp_code_cloud.fix_occurrences_visible(o,w,e,f,CASE WHEN p.body ? 'source' THEN
    (SELECT jsonb_agg(t->>'occurrence_id') FROM jsonb_array_elements(p.body#>'{source,targets}') targets(t))
    ELSE jsonb_build_array(p.body#>>'{cloud,occurrence_id}') END));
 priority:=original;
 bucket:='awaiting_context';
 reason:='Scoped source evidence is available. Production applicability requires independent evidence.';
 IF runtime_match OR reviewed_fix THEN
  bucket:='prioritized';
  reason:=CASE WHEN runtime_match THEN 'Independent runtime evidence confirms the affected scope.' ELSE 'An authorized reviewer evaluated a corrective change.' END;
  IF original IN('medium','low') THEN priority:='high'; END IF;
 END IF;
 RETURN base||jsonb_strip_nulls(jsonb_build_object(
  'finding_type',grp.finding_type,'severity',original,'priority',priority,'owner',grp.owner,'application',grp.application_id,
  'location',location_value,'first_seen',grp.first_seen,'sla_due',due,'evidence_ids',evidence,'occurrences',observations,
  'production_verification',verification,
  'refinement',jsonb_build_object('bucket',bucket,'reason',reason,'rule_version','code-cloud-v1',
   'confidence',CASE WHEN runtime_match OR reviewed_fix THEN 'observed' ELSE 'unknown' END,
   'coverage',CASE WHEN runtime_match THEN 'runtime' ELSE 'source' END)));
END $projection$;
ALTER FUNCTION zasp_code_cloud.finding_projection(text,text,text,text,jsonb,boolean) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.finding_projection(text,text,text,text,jsonb,boolean) FROM PUBLIC;

-- Raw legacy SQL reads must apply the same group fence as the new API.
CREATE OR REPLACE FUNCTION zasp_authorization80.risk_read_allowed(o text,w text,e text,k text,i text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $risk$
 SELECT CASE k
 WHEN 'finding' THEN zasp_authorization80.read_request(o,w,e,ARRAY['getHomeSummary','listFindings','getFinding','globalSearch'],'view')
   AND zasp_code_cloud.finding_visible(o,w,e,i)
 WHEN 'attack_path' THEN zasp_authorization80.read_request(o,w,e,ARRAY['getHomeSummary','listAttackPaths','getAttackPath','getAttackPathBreakOptions'],'view')
   AND zasp_authorization80.allowed(o,w,e,k,i)
 ELSE false END
$risk$;

DO $integrate$
DECLARE edit record; definition text;
BEGIN
 FOR edit IN SELECT * FROM (VALUES
  ('zasp_authorization80.risk_page(text,text,text,text,text,integer)',
   $old$zasp_authorization80.allowed(o,w,e,k,id) AND public.zasp_risk_finding_visible(f)$old$,
   $new$zasp_code_cloud.finding_visible(o,w,e,id) AND public.zasp_risk_finding_visible(f)$new$),
  ('zasp_authorization80.risk_page(text,text,text,text,text,integer)',
   $old$jsonb_agg(public.zasp_risk_finding_get(id,o,w,e) ORDER BY id)$old$,
   $new$jsonb_agg(zasp_code_cloud.finding_projection(o,w,e,id,public.zasp_risk_finding_get(id,o,w,e),false) ORDER BY id)$new$),
  ('zasp_authorization80.finding_with_ticket(text,text,text,text,text)',
   $old$item:=public.zasp_risk_finding_get(f,o,w,e);$old$,
   $new$item:=zasp_code_cloud.finding_projection(o,w,e,f,public.zasp_risk_finding_get(f,o,w,e),true);$new$),
  ('zasp_authorization80.finding_mutate(text,text,text,text,text,text,text,bigint,text,text,text,text,text)',
   $old$result:=zasp_temporal77.risk_mutate(operation_value,i,o,w,e,actor,k,expected_version,status_value,reason_value,audit_value,correlation_value,receipt_value);$old$,
   $new$IF EXISTS(SELECT 1 FROM zasp_code_cloud.finding_groups g WHERE (g.organization_id,g.workspace_id,g.environment_id,g.finding_id)=(o,w,e,i))
    AND (operation_value='acceptFindingRisk' OR status_value='resolved' OR NOT zasp_code_cloud.finding_visible(o,w,e,i))
    THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='finding occurrence action required'; END IF;
    result:=zasp_temporal77.risk_mutate(operation_value,i,o,w,e,actor,k,expected_version,status_value,reason_value,audit_value,correlation_value,receipt_value);$new$),
  ('zasp_authorization80.global_search(text,text,text,text,integer)',
   $old$zasp_authorization80.allowed(o,w,e,'finding',id) AND(id=q OR normalized='finding'$old$,
   $new$zasp_code_cloud.finding_visible(o,w,e,id) AND(id=q OR normalized='finding'$new$)
 ) AS substitutions(signature,prior,successor) LOOP
  definition:=pg_get_functiondef(edit.signature::regprocedure);
  IF strpos(definition,edit.successor)>0 THEN CONTINUE; END IF;
  IF length(definition)-length(replace(definition,edit.prior,''))<>length(edit.prior)
  THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='finding projection predecessor changed',DETAIL=edit.signature; END IF;
  EXECUTE replace(definition,edit.prior,edit.successor);
 END LOOP;
END $integrate$;
