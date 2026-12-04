-- The ticket provider can request verification for one acknowledged delivery.
-- The receipt carries no verification result and cannot change risk or rollout state.
CREATE TABLE IF NOT EXISTS zasp_code_cloud.ticket_verification_requests (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 delivery_id text NOT NULL, route_id text NOT NULL, route_version bigint NOT NULL CHECK (route_version>0),
 closed_at timestamptz NOT NULL, requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 body_digest bytea NOT NULL CHECK (octet_length(body_digest)=32),
 PRIMARY KEY (organization_id,workspace_id,environment_id,delivery_id),
 FOREIGN KEY (organization_id,workspace_id,environment_id,delivery_id)
   REFERENCES public.zasp_finding_ticket_deliveries ON DELETE CASCADE
);
ALTER TABLE zasp_code_cloud.ticket_verification_requests OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_code_cloud.ticket_verification_requests FROM PUBLIC;
CREATE INDEX IF NOT EXISTS zasp_finding_ticket_completed_delivery_lookup
 ON public.zasp_finding_ticket_deliveries (delivery_id,ticket_id) WHERE state='completed';

-- Legacy deliveries persist the original route destination and reference.
-- Match both in their exact scope and recheck the current route version before any write.
CREATE OR REPLACE VIEW zasp_code_cloud.ticket_closure_routes AS
 SELECT d.organization_id,d.workspace_id,d.environment_id,d.delivery_id,d.ticket_id,d.created_at,d.completed_at,
        r.id AS route_id,r.version AS route_version,d.secret_reference
 FROM public.zasp_finding_ticket_deliveries d
 JOIN public.zasp_workflow_records r ON
  r.organization_id=d.organization_id AND r.workspace_id=d.workspace_id AND r.environment_id=d.environment_id AND r.kind='integration'
  AND r.deleted_at IS NULL AND r.body->>'connector_key'='generic-webhook' AND r.body->>'status'='configured'
  AND (r.body#>>'{configuration,destination_url}',r.body#>>'{configuration,signing_secret_reference}')=(d.destination_url,d.secret_reference)
 JOIN public.zasp_risk_findings f ON (f.organization_id,f.workspace_id,f.environment_id,f.id,f.version)=
  (d.organization_id,d.workspace_id,d.environment_id,d.finding_id,d.expected_version)
 WHERE d.state='completed' AND f.status IN ('open','under_review');
ALTER VIEW zasp_code_cloud.ticket_closure_routes OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_code_cloud.ticket_closure_routes FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.finding_ticket_closure_binding(delivery_value text,ticket_value text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,public AS $binding$
DECLARE route zasp_code_cloud.ticket_closure_routes%ROWTYPE;
BEGIN
 IF delivery_value IS NULL OR NOT zasp_valid_product_id(delivery_value)
  OR ticket_value IS NULL OR ticket_value!~'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$' THEN RETURN NULL; END IF;
 SELECT * INTO STRICT route FROM zasp_code_cloud.ticket_closure_routes
 WHERE (delivery_id,ticket_id)=(delivery_value,ticket_value);
 RETURN jsonb_build_object('route_id',route.route_id,'route_version',route.route_version,'secret_reference',route.secret_reference);
EXCEPTION WHEN no_data_found OR too_many_rows THEN RETURN NULL;
END $binding$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.record_finding_ticket_closure(delivery_value text,ticket_value text,
 route_value text,version_value bigint,reference_value text,closed_value timestamptz,digest_value text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $record$
DECLARE route zasp_code_cloud.ticket_closure_routes%ROWTYPE;
BEGIN
 IF delivery_value IS NULL OR NOT zasp_valid_product_id(delivery_value)
  OR ticket_value IS NULL OR ticket_value!~'^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$'
  OR route_value IS NULL OR NOT zasp_valid_product_id(route_value) OR version_value IS NULL OR version_value<1
  OR reference_value IS NULL OR reference_value!~'^secret_ref_[A-Za-z0-9][A-Za-z0-9._/-]{0,115}$'
  OR digest_value IS NULL OR digest_value!~'^sha256:[0-9a-f]{64}$'
  OR closed_value IS NULL OR closed_value>clock_timestamp()+interval '1 minute' THEN RETURN false; END IF;
 SELECT * INTO STRICT route FROM zasp_code_cloud.ticket_closure_routes
 WHERE (delivery_id,ticket_id)=(delivery_value,ticket_value) FOR SHARE;
 IF (route.route_id,route.route_version,route.secret_reference) IS DISTINCT FROM (route_value,version_value,reference_value)
  OR closed_value<greatest(route.created_at,route.completed_at-interval '5 minutes') THEN RETURN false; END IF;
 INSERT INTO zasp_code_cloud.ticket_verification_requests
  (organization_id,workspace_id,environment_id,delivery_id,route_id,route_version,closed_at,body_digest)
 VALUES (route.organization_id,route.workspace_id,route.environment_id,route.delivery_id,route.route_id,route.route_version,
  closed_value,decode(substr(digest_value,8),'hex'))
 ON CONFLICT (organization_id,workspace_id,environment_id,delivery_id) DO NOTHING;
 RETURN true;
EXCEPTION WHEN no_data_found OR too_many_rows THEN RETURN false;
END $record$;

ALTER FUNCTION zasp_code_cloud.finding_ticket_closure_binding(text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_code_cloud.record_finding_ticket_closure(text,text,text,bigint,text,timestamptz,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.finding_ticket_closure_binding(text,text),
 zasp_code_cloud.record_finding_ticket_closure(text,text,text,bigint,text,timestamptz,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_code_cloud.finding_ticket_closure_binding(text,text),
 zasp_code_cloud.record_finding_ticket_closure(text,text,text,bigint,text,timestamptz,text) TO zasp_discovery_api;

-- Attach only the ticket receipt already visible to the authenticated reader
-- of this finding and version.
DO $integration$
DECLARE
 definition text:=pg_get_functiondef('zasp_authorization80.finding_with_ticket(text,text,text,text,text)'::regprocedure);
 prior text:=$before$ IF ticket IS NOT NULL THEN RETURN item||jsonb_build_object('current_ticket_id',ticket); END IF;$before$;
 successor text:=$after$ IF ticket IS NOT NULL THEN RETURN item||jsonb_strip_nulls(jsonb_build_object('current_ticket_id',ticket,'ticket_verification_request',(
  SELECT jsonb_build_object('delivery_id',r.delivery_id,'closed_at',r.closed_at,'requested_at',r.requested_at)
  FROM zasp_code_cloud.ticket_verification_requests r WHERE (r.organization_id,r.workspace_id,r.environment_id,r.delivery_id)=(o,w,e,(
   SELECT d.delivery_id FROM public.zasp_finding_ticket_deliveries d
   WHERE (d.organization_id,d.workspace_id,d.environment_id,d.principal_id,d.finding_id,d.expected_version,d.ticket_id)=(o,w,e,actor,f,(item->>'version')::bigint,ticket)
   AND d.state='completed' ORDER BY d.updated_at DESC,d.delivery_id LIMIT 1))
 ))); END IF;$after$;
BEGIN
 IF strpos(definition,successor)>0 THEN RETURN; END IF;
 IF length(definition)-length(replace(definition,prior,''))<>length(prior)
 THEN RAISE EXCEPTION USING ERRCODE='55000',MESSAGE='finding ticket closure predecessor changed'; END IF;
 EXECUTE replace(definition,prior,successor);
END $integration$;
