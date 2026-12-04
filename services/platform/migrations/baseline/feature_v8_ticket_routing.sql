-- Bind the retained ticket delivery protocol to the current product operation
-- and leave its historical function bodies and readiness fingerprints intact.
CREATE OR REPLACE FUNCTION zasp_code_cloud.authorize_finding_ticket(o text,w text,e text,actor text,f text,delivery_value text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $authorize$
DECLARE proof jsonb;
BEGIN
 proof:=zasp_authorization80.product_request(o,w,e,actor,'createFindingTicket','manage_findings','finding',f,true,false,false,true);
 IF NOT zasp_code_cloud.finding_visible(o,w,e,f) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='finding ticket authority unavailable';
 END IF;
 IF delivery_value IS NOT NULL THEN
  PERFORM 1 FROM public.zasp_finding_ticket_deliveries d
  WHERE (d.organization_id,d.workspace_id,d.environment_id,d.principal_id,d.finding_id,d.delivery_id)=(o,w,e,actor,f,delivery_value) FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='finding ticket delivery authority unavailable'; END IF;
 END IF;
 RETURN proof;
END $authorize$;
ALTER FUNCTION zasp_code_cloud.authorize_finding_ticket(text,text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.authorize_finding_ticket(text,text,text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_ticket_reserve(o text,w text,e text,actor text,f text,
 expected bigint,key_value text,correlation_value text,delivery_value text,lease_value text,lease_seconds integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $reserve$
DECLARE proof jsonb; reservation jsonb; route_id text;
BEGIN
 proof:=zasp_code_cloud.authorize_finding_ticket(o,w,e,actor,f,NULL);
 reservation:=public.zasp_finding_ticket_reserve(o,w,e,actor,f,expected,key_value,correlation_value,delivery_value,lease_value,lease_seconds);
 IF reservation->>'state'='dispatch' THEN
  BEGIN
   SELECT r.id INTO STRICT route_id FROM public.zasp_workflow_records r
   WHERE (r.organization_id,r.workspace_id,r.environment_id,r.kind)=(o,w,e,'integration')
    AND r.deleted_at IS NULL AND r.body->>'connector_key'='generic-webhook' AND r.body->>'status'='configured'
    AND (r.body#>>'{configuration,destination_url}',r.body#>>'{configuration,signing_secret_reference}')=
      (reservation->>'destination_url',reservation->>'secret_reference') FOR SHARE;
  EXCEPTION WHEN no_data_found OR too_many_rows THEN
   RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='finding ticket webhook unavailable';
  END;
 END IF;
 PERFORM zasp_authorization80.product_settled(proof);
 RETURN reservation;
END $reserve$;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_ticket_complete(o text,w text,e text,actor text,f text,
 delivery_value text,lease_value text,digest_value text,ticket_value text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $complete$
DECLARE proof jsonb; completed jsonb;
BEGIN
 proof:=zasp_code_cloud.authorize_finding_ticket(o,w,e,actor,f,delivery_value);
 completed:=public.zasp_finding_ticket_complete(o,w,e,delivery_value,lease_value,digest_value,ticket_value);
 PERFORM zasp_authorization80.product_settled(proof);
 RETURN completed;
END $complete$;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_ticket_release(o text,w text,e text,actor text,f text,
 delivery_value text,lease_value text,digest_value text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $release$
DECLARE proof jsonb; released boolean;
BEGIN
 proof:=zasp_code_cloud.authorize_finding_ticket(o,w,e,actor,f,delivery_value);
 released:=public.zasp_finding_ticket_release(o,w,e,delivery_value,lease_value,digest_value);
 PERFORM zasp_authorization80.product_settled(proof);
 RETURN released;
END $release$;

ALTER FUNCTION zasp_authorization80.finding_ticket_reserve(text,text,text,text,text,bigint,text,text,text,text,integer) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.finding_ticket_complete(text,text,text,text,text,text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_authorization80.finding_ticket_release(text,text,text,text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_ticket_reserve(text,text,text,text,text,bigint,text,text,text,text,integer),
 zasp_authorization80.finding_ticket_complete(text,text,text,text,text,text,text,text,text),
 zasp_authorization80.finding_ticket_release(text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_ticket_reserve(text,text,text,text,text,bigint,text,text,text,text,integer),
 zasp_authorization80.finding_ticket_complete(text,text,text,text,text,text,text,text,text),
 zasp_authorization80.finding_ticket_release(text,text,text,text,text,text,text,text) TO zasp_discovery_api;
