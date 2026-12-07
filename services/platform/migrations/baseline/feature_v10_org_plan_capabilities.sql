-- The authorization fence runs this policy within the mutation transaction,
-- using the organization and operation from the checked authorization proof.
-- Existing enforcement decision paths, credential revocation, and removal
-- remain usable through the normal authorization and safety controls.
CREATE OR REPLACE FUNCTION zasp_org_plan.operation_capability(op text) RETURNS text
LANGUAGE sql IMMUTABLE SET search_path=pg_catalog AS $$
 SELECT CASE
 WHEN op='inviteMember' THEN 'outbound_invitations'
 WHEN op IN ('createSSOConnection','testSSOConnection','createSCIMConnection') THEN 'corporate_sso'
 WHEN op IN ('registerEndpointDevice','exchangeEndpointEnrollment','recordEndpointInventory','recordEndpointObservations','registerBrowserProfile','recordBrowserOriginDays') THEN 'managed_endpoints'
 WHEN op IN ('createSensorEnrollment','bindWorkloadCredential','createPolicy','rolloutPolicy','putGatewayPolicy','putGuardrailPolicy',
             'issueRuntimeDelegation','runModelQualification','requestStudioRemediationAdvisory','createAnalystThread','streamAnalystThread') THEN 'hosted_runtime'
 WHEN op IN ('approveCLILogin','createPrivateAddonUpload','submitAddonScan','attestAddonScan','deepScanAddonVersion',
             'verifyAgentDiscovery','draftAgentPurpose','submitAssessmentReport','submitBuildAttestation') THEN 'hosted_code_assessment'
 WHEN op IN ('createTest','runTest','createAttackLabRun','rerunAttackLabRun','createSecurityAgent',
             'activateSecurityAgent','simulateSecurityAgent','runSecurityAgent') THEN 'scheduled_testing'
 WHEN op IN ('createFindingTicket','testIntegrationWebhook','submitFindingFix','publishTicketCohort') THEN 'delivery'
 WHEN op IN ('listComplianceControls','listComplianceEvidence','getComplianceEvidence','listComplianceEditions',
             'listComplianceCoverage','listComplianceCoverageEvidence') THEN 'framework_views'
 WHEN op='listAuditEvents' THEN 'audit_views'
 WHEN op IN ('importComplianceEdition','createComplianceExport','createCodeCloudPeriodExport',
             'createAuditExport','createCalibrationExport') THEN 'governance_write'
 WHEN op='getAgentEvidencePack' THEN 'generated_evidence_packs'
 WHEN op='createAPIToken' THEN 'discovery'
 END
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.require_operation_capability(proof jsonb) RETURNS void
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE capability_name text:=zasp_org_plan.operation_capability(proof->>'operation_id');
BEGIN
 IF capability_name IS NOT NULL THEN
  PERFORM zasp_org_plan.require_capability(proof->>'organization_id',capability_name);
 END IF;
END $$;

-- A composed export has no native mutation or standalone data query that
-- would otherwise run the authorization fence for its own operation.
CREATE OR REPLACE FUNCTION zasp_org_plan.evidence_pack_guard(o text,w text,e text,agent_id text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['getAgentEvidencePack'],'view');
 IF NOT zasp_authorization80.allowed(o,w,e,'agent',agent_id) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='current agent view required';
 END IF;
 RETURN '{}'::jsonb;
END $$;

ALTER FUNCTION zasp_org_plan.operation_capability(text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_org_plan.require_operation_capability(jsonb) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_org_plan.evidence_pack_guard(text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_org_plan.operation_capability(text),zasp_org_plan.require_operation_capability(jsonb),
 zasp_org_plan.evidence_pack_guard(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_org_plan.evidence_pack_guard(text,text,text,text) TO zasp_discovery_api;

-- Payload-dependent admissions. Active gateway traffic, rotation of an
-- existing token, removal, and a replay of an already reserved batch retain
-- their original authorities.
DO $plan_capability_admission$
DECLARE
 change record;
 source text;
BEGIN
 FOR change IN SELECT * FROM (VALUES
  ('zasp_authorization80_identity.create_pat(text,text,text,bytea,bytea,text,text,text,text,jsonb,timestamptz,text,text,timestamptz,bytea,bytea,bytea)',
   ' result:=zasp_authorization80_identity._create_pat(',
   E' IF $10 ?| ARRAY[''use_gateway'',''decide_guardrails'',''decide_actions''] THEN\n  PERFORM zasp_org_plan.require_capability($1,''hosted_runtime'');\n END IF;\n IF $10 ? ''sync_endpoint'' THEN PERFORM zasp_org_plan.require_capability($1,''managed_endpoints''); END IF;\n IF $10 ?| ARRAY[''submit_addon_scans'',''submit_assessment_reports''] THEN\n  PERFORM zasp_org_plan.require_capability($1,''hosted_code_assessment'');\n END IF;\n'),
  ('zasp_authorization80.mcp_gateway_server_put(text,text,text,text,text,jsonb,bigint,text,text)',
   ' result:=zasp_authorization80.mcp_gateway_server_write(',
   E' IF expected_version=0 OR q->''enabled'' IS DISTINCT FROM ''false''::jsonb THEN\n  PERFORM zasp_org_plan.require_capability(o,''hosted_runtime'');\n END IF;\n'),
  ('zasp_authorization80.assessment_producer_put(text,text,text,text,text,bigint,jsonb)',
   ' PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),''zasp-assessment-producer''',
   E' IF grant_value IS DISTINCT FROM ''{"revoke":true}''::jsonb THEN\n  PERFORM zasp_org_plan.require_capability(o,''hosted_code_assessment'');\n END IF;\n'),
  ('public.zasp_red_team_put_schedule(text,text,text,text,text,bigint,boolean,integer,boolean)',
   '  SELECT * INTO definition_row FROM zasp_red_team_definitions',
   E'  IF enabled_value THEN PERFORM zasp_org_plan.require_capability(organization_value,''scheduled_testing''); END IF;\n'),
  ('public.zasp_red_team_put_schedule(text,text,text,text,text,bigint,boolean,integer,boolean)',
   '  IF enabled_value THEN PERFORM zasp_org_plan.require_capability(organization_value,''scheduled_testing''); END IF;',
   E'  PERFORM zasp_org_plan.lock_organization(organization_value);\n'),
  ('zasp_authorization80.github_repository_request(text,text,text,text,text,text,text,boolean,text,text,text)',
   ' INSERT INTO zasp_code_cloud.github_selections AS s',
   E' IF enabled_value THEN PERFORM zasp_org_plan.require_capability(o,''hosted_code_assessment''); END IF;\n'),
  ('public.zasp_runtime_reserve_batch_v17(bytea,bytea,text,text,text,bytea,text,text,text,bigint,integer)',
   '  SELECT count(*),COALESCE(sum(authority_row.event_count)',
   E'  PERFORM zasp_org_plan.require_capability(organization_value,''hosted_runtime'');\n')
 ) AS rules(signature,anchor,gate)
 LOOP
  SELECT pg_get_functiondef(change.signature::regprocedure) INTO STRICT source;
  IF strpos(source,change.gate||change.anchor)>0 THEN CONTINUE; END IF;
  IF (length(source)-length(replace(source,change.anchor,'')))<>length(change.anchor) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='plan capability predecessor changed';
  END IF;
  EXECUTE replace(source,change.anchor,change.gate||change.anchor);
 END LOOP;
END $plan_capability_admission$;

-- Existing schedules remain intact when a term ends. Filter ineligible
-- tenants before the limit, then recheck under the same organization lock
-- used by plan changes. Take that lock before schedule and definition rows.
CREATE OR REPLACE FUNCTION zasp_org_plan.scheduled_testing_enabled(o text) RETURNS boolean
LANGUAGE sql VOLATILE STRICT SET search_path=pg_catalog AS $$
 SELECT COALESCE((SELECT (p.capabilities->'scheduled_testing'->>'enabled')::boolean
   FROM zasp_org_plan.effective(o) p),false)
$$;
ALTER FUNCTION zasp_org_plan.scheduled_testing_enabled(text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_org_plan.scheduled_testing_enabled(text) FROM PUBLIC;

DO $scheduled_testing_admission$
DECLARE
 source text;
 prior text:=$prior$   WHERE schedule.enabled AND(schedule.next_run_at<=transaction_timestamp() OR(schedule.on_target_change AND schedule.target_fingerprint IS DISTINCT FROM zasp_red_team_target_fingerprint(schedule.organization_id,schedule.workspace_id,schedule.environment_id,definition.target_id)))
   ORDER BY schedule.next_run_at NULLS LAST,schedule.definition_id LIMIT limit_value FOR UPDATE OF schedule SKIP LOCKED
  LOOP$prior$;
 definitive text:=$definitive$   WHERE schedule.enabled AND(schedule.next_run_at<=transaction_timestamp() OR(schedule.on_target_change AND schedule.target_fingerprint IS DISTINCT FROM zasp_red_team_target_fingerprint(schedule.organization_id,schedule.workspace_id,schedule.environment_id,definition.target_id)))
    AND zasp_org_plan.scheduled_testing_enabled(schedule.organization_id)
   ORDER BY schedule.next_run_at NULLS LAST,schedule.definition_id LIMIT limit_value
  LOOP
   -- Do not wait for another tenant's plan lock while holding this pass's
   -- earlier locks. A later tick can pick up the unchanged schedule.
   IF NOT pg_try_advisory_xact_lock(hashtextextended('zasp-org-plan:'||s.organization_id,0)) THEN CONTINUE; END IF;
   IF NOT zasp_org_plan.scheduled_testing_enabled(s.organization_id) THEN CONTINUE; END IF;
   SELECT schedule.* INTO s FROM zasp_red_team_schedules schedule
    JOIN zasp_red_team_definitions definition USING(organization_id,workspace_id,environment_id,definition_id)
    WHERE (schedule.organization_id,schedule.workspace_id,schedule.environment_id,schedule.definition_id)=
     (s.organization_id,s.workspace_id,s.environment_id,s.definition_id)
    AND schedule.enabled AND(schedule.next_run_at<=transaction_timestamp() OR(schedule.on_target_change AND schedule.target_fingerprint IS DISTINCT FROM zasp_red_team_target_fingerprint(schedule.organization_id,schedule.workspace_id,schedule.environment_id,definition.target_id)))
    FOR UPDATE OF schedule SKIP LOCKED;
   IF NOT FOUND THEN CONTINUE; END IF;$definitive$;
BEGIN
 SELECT pg_get_functiondef('public.zasp_red_team_fire_due_schedules(text,integer)'::regprocedure) INTO STRICT source;
 IF strpos(source,definitive)>0 THEN RETURN; END IF;
 IF (length(source)-length(replace(source,prior,'')))<>length(prior) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='scheduled testing plan predecessor changed';
 END IF;
 EXECUTE replace(source,prior,definitive);
END $scheduled_testing_admission$;

-- The standalone worker must not take a new lease on retained queue work
-- after expiry. Leave cancellation, terminal acknowledgement, and active
-- leases to their existing code paths.
DO $standalone_test_claim$
DECLARE
 source text;
 prior_lock text:=$prior$BEGIN PERFORM public.zasp_production_security_agent_existing_tests_legacy_run($prior$;
 plan_lock text:=$plan$BEGIN
 IF public.zasp_red_team_principal_ready('zasp_red_team_worker') AND public.zasp_valid_product_id(organization_value) THEN
  PERFORM zasp_org_plan.lock_organization(organization_value);
 END IF;
 PERFORM public.zasp_production_security_agent_existing_tests_legacy_run($plan$;
 prior_claim text:=' SELECT * INTO STRICT definition_row FROM zasp_red_team_definitions';
 plan_claim text:=$plan$ IF NOT zasp_org_plan.scheduled_testing_enabled(organization_value) THEN
  RETURN jsonb_build_object('disposition','retry_later');
 END IF;$plan$;
BEGIN
 SELECT pg_get_functiondef('public.zasp_red_team_claim_run(text,text,text,text,text,bytea,integer)'::regprocedure) INTO STRICT source;
 IF strpos(source,plan_lock)>0 AND strpos(source,plan_claim)>0 THEN RETURN; END IF;
 IF (length(source)-length(replace(source,prior_lock,'')))<>length(prior_lock) OR
    (length(source)-length(replace(source,prior_claim,'')))<>length(prior_claim) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='standalone test plan predecessor changed';
 END IF;
 EXECUTE replace(replace(source,prior_lock,plan_lock),prior_claim,plan_claim||chr(10)||prior_claim);
END $standalone_test_claim$;

-- Check the plan again when renewing the worker's authority to start a
-- provider read. Keep the historical scan-validity predicate available for
-- existing evidence and cleanup.
CREATE OR REPLACE FUNCTION zasp_code_cloud.github_current(o text,w text,e text,j text,token uuid)
RETURNS jsonb LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog,public AS $current$
 SELECT to_jsonb(COALESCE((SELECT (p.capabilities->'hosted_code_assessment'->>'enabled')::boolean
   FROM zasp_org_plan.effective(o) p),false) AND EXISTS(SELECT FROM zasp_code_cloud.github_assessments h
   WHERE (h.organization_id,h.workspace_id,h.environment_id,h.id,h.lease,h.status)=(o,w,e,j,token,'running')
   AND h.lease_expires_at>clock_timestamp() AND zasp_code_cloud.github_scan_valid(h)))
$current$;

-- V9 managed enrollment reaches the database from a certificate-authorized
-- machine flow. Gate net-new deployments and devices inside their native
-- transactions. Existing receipts, credential renewal and roster cleanup
-- retain their normal authorities.
DO $managed_endpoint_admission$
DECLARE
 source text;
 deployment_anchor text:=$anchor$ IF op='createManagedEndpointDeployment' THEN
  IF q->>'sponsor_id'=a$anchor$;
 deployment_gate text:=$gate$ IF op='createManagedEndpointDeployment' THEN
  PERFORM zasp_org_plan.require_capability(o,'managed_endpoints');
  IF q->>'sponsor_id'=a$gate$;
 group_anchor text:=' SELECT * INTO g FROM public.zasp_managed_endpoint_groups WHERE id=group_value AND active FOR SHARE;';
 group_gate text:=$gate$ SELECT * INTO g FROM public.zasp_managed_endpoint_groups WHERE id=group_value AND active;
 IF NOT FOUND THEN RETURN '"forbidden"'::jsonb; END IF;
 PERFORM zasp_org_plan.lock_organization(g.organization_id);
 SELECT * INTO g FROM public.zasp_managed_endpoint_groups WHERE id=group_value AND organization_id=g.organization_id AND active FOR SHARE;$gate$;
 device_anchor text:=' IF NOT recovered THEN';
 device_gate text:=$gate$ IF m.device_id IS NULL THEN
  PERFORM zasp_org_plan.require_capability(g.organization_id,'managed_endpoints');
 END IF;
 IF NOT recovered THEN$gate$;
BEGIN
 SELECT pg_get_functiondef('zasp_authorization80.managed_endpoint_admin(text,text,text,text,text,text,text,bigint,jsonb)'::regprocedure) INTO STRICT source;
 IF strpos(source,deployment_gate)=0 THEN
  IF (length(source)-length(replace(source,deployment_anchor,'')))<>length(deployment_anchor) THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='managed deployment plan predecessor changed';
  END IF;
  EXECUTE replace(source,deployment_anchor,deployment_gate);
 END IF;
 SELECT pg_get_functiondef('zasp_authorization80.managed_endpoint_claim(text,text,text,text,text,bigint,text,bigint,text,text,text)'::regprocedure) INTO STRICT source;
 IF strpos(source,group_gate)>0 AND strpos(source,device_gate)>0 THEN RETURN; END IF;
 IF (length(source)-length(replace(source,group_anchor,'')))<>length(group_anchor) OR
    (length(source)-length(replace(source,device_anchor,'')))<>length(device_anchor) THEN
  RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='managed device plan predecessor changed';
 END IF;
 EXECUTE replace(replace(source,group_anchor,group_gate),device_anchor,device_gate);
END $managed_endpoint_admission$;
