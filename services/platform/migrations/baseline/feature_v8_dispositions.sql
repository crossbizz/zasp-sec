CREATE TABLE IF NOT EXISTS zasp_code_cloud.finding_exception_requests (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 request_id text NOT NULL CHECK(public.zasp_valid_product_id(request_id)),
 finding_id text NOT NULL, occurrence_id text NOT NULL,
 requester_id text NOT NULL CHECK(public.zasp_valid_product_id(requester_id)),
 reason text NOT NULL CHECK(octet_length(reason) BETWEEN 1 AND 512),
 evidence_id text NOT NULL, source_revision text,
 expires_at timestamptz NOT NULL, requested_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 state text NOT NULL CHECK(state IN('pending','approved','declined','expired')),
 reviewer_id text CHECK(reviewer_id<>requester_id), review_reason text, reviewed_at timestamptz,
 PRIMARY KEY(organization_id,workspace_id,environment_id,request_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,finding_id) REFERENCES zasp_code_cloud.finding_groups ON DELETE CASCADE,
 FOREIGN KEY(organization_id,workspace_id,environment_id,occurrence_id) REFERENCES zasp_code_cloud.finding_occurrences ON DELETE CASCADE,
 CHECK(expires_at>requested_at),
 CHECK((state IN('approved','declined'))=(reviewer_id IS NOT NULL AND review_reason IS NOT NULL AND reviewed_at IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS finding_exception_pending
 ON zasp_code_cloud.finding_exception_requests(organization_id,workspace_id,environment_id,occurrence_id) WHERE state='pending';

CREATE TABLE IF NOT EXISTS zasp_code_cloud.occurrence_action_receipts (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 actor_id text NOT NULL, idempotency_key text NOT NULL,
 receipt_id text NOT NULL CHECK(public.zasp_valid_product_id(receipt_id)),
 finding_id text NOT NULL, occurrence_id text NOT NULL,
 operation text NOT NULL CHECK(operation IN('restore','request_exception','assign_owner','approve_exception','decline_exception')),
 reason text NOT NULL CHECK(octet_length(reason) BETWEEN 1 AND 512),
 evidence_id text NOT NULL, source_revision text,
 previous_disposition text NOT NULL, previous_rule_version text,
 intent_digest bytea NOT NULL CHECK(octet_length(intent_digest)=32),
 response jsonb NOT NULL CHECK(jsonb_typeof(response)='object'),
 recorded_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY(organization_id,workspace_id,environment_id,actor_id,idempotency_key),
 UNIQUE(organization_id,workspace_id,environment_id,receipt_id),
 FOREIGN KEY(organization_id,workspace_id,environment_id,finding_id) REFERENCES zasp_code_cloud.finding_groups ON DELETE CASCADE,
 FOREIGN KEY(organization_id,workspace_id,environment_id,occurrence_id) REFERENCES zasp_code_cloud.finding_occurrences ON DELETE CASCADE
);
ALTER TABLE zasp_code_cloud.finding_exception_requests OWNER TO zasp_discovery_authority;
ALTER TABLE zasp_code_cloud.occurrence_action_receipts OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_code_cloud.finding_exception_requests,zasp_code_cloud.occurrence_action_receipts FROM PUBLIC;

DO $isolate$
DECLARE relation_name text;
BEGIN
 FOREACH relation_name IN ARRAY ARRAY['finding_exception_requests','occurrence_action_receipts'] LOOP
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I ENABLE ROW LEVEL SECURITY',relation_name);
  EXECUTE format('ALTER TABLE zasp_code_cloud.%I FORCE ROW LEVEL SECURITY',relation_name);
  IF NOT EXISTS(SELECT FROM pg_policies WHERE schemaname='zasp_code_cloud' AND tablename=relation_name AND policyname='authority') THEN
   EXECUTE format('CREATE POLICY authority ON zasp_code_cloud.%I TO zasp_discovery_authority USING (true) WITH CHECK (true)',relation_name);
  END IF;
 END LOOP;
END $isolate$;

CREATE OR REPLACE FUNCTION zasp_code_cloud.exception_request_value(request zasp_code_cloud.finding_exception_requests,current_evidence text,current_revision text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $value$
 SELECT jsonb_strip_nulls(jsonb_build_object('id',request.request_id,'state',CASE
  WHEN request.state IN('pending','approved') AND (request.expires_at<=transaction_timestamp()
   OR (request.evidence_id,request.source_revision) IS DISTINCT FROM (current_evidence,current_revision)) THEN 'expired' ELSE request.state END,
  'requester_id',request.requester_id,'reason',request.reason,'expires_at',request.expires_at,
  'reviewer_id',request.reviewer_id,'review_reason',request.review_reason))
$value$;
ALTER FUNCTION zasp_code_cloud.exception_request_value(zasp_code_cloud.finding_exception_requests,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.exception_request_value(zasp_code_cloud.finding_exception_requests,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_code_cloud.current_exception_request(o text,w text,e text,i text) RETURNS jsonb
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $value$
 SELECT zasp_code_cloud.exception_request_value(r,c.evidence_id,c.revision)
 FROM zasp_code_cloud.finding_occurrences c JOIN zasp_code_cloud.finding_exception_requests r
 USING(organization_id,workspace_id,environment_id,occurrence_id)
 WHERE (c.organization_id,c.workspace_id,c.environment_id,c.occurrence_id)=(o,w,e,i)
 AND zasp_code_cloud.occurrence_visible(o,w,e,i)
 ORDER BY r.requested_at DESC,r.request_id DESC LIMIT 1
$value$;
ALTER FUNCTION zasp_code_cloud.current_exception_request(text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_code_cloud.current_exception_request(text,text,text,text) FROM PUBLIC;

CREATE OR REPLACE FUNCTION zasp_authorization80.finding_occurrence_action(o text,w text,e text,actor text,f text,i text,
 expected_version bigint,key_value text,action jsonb) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $action$
DECLARE proof jsonb:=zasp_authorization80.context(); action_name text:=action->>'action'; why text:=action->>'reason';
 requested_expires timestamptz; next_version bigint; result jsonb; prior zasp_code_cloud.occurrence_action_receipts%ROWTYPE;
 occurrence zasp_code_cloud.finding_occurrences%ROWTYPE; review zasp_code_cloud.finding_exception_requests%ROWTYPE;
 effective text; receipt text; fingerprint bytea; replacement_owner text; is_review boolean; group_version bigint;
BEGIN
 is_review:=action_name IN('approve_exception','decline_exception');
 PERFORM zasp_authorization80.require_read(o,w,e,
  CASE WHEN is_review THEN ARRAY['reviewFindingOccurrence'] ELSE ARRAY['mutateFindingOccurrence'] END,
  CASE WHEN is_review THEN 'manage_workflows' ELSE 'manage_findings' END,true,actor);
 IF NOT COALESCE(proof->'path_parameters'->>'id'=f AND proof->'path_parameters'->>'occurrenceId'=i
   AND zasp_code_cloud.occurrence_visible(o,w,e,i),false) THEN
  RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='finding occurrence unavailable';
 END IF;
 IF NOT coalesce(jsonb_typeof(action)='object' AND action ?& ARRAY['action','reason']
  AND action-ARRAY['action','reason','expires_at','request_id','owner']='{}'::jsonb
  AND action_name IN('restore','request_exception','assign_owner','approve_exception','decline_exception')
  AND (action ? 'request_id')=is_review AND (NOT is_review OR public.zasp_valid_product_id(action->>'request_id'))
  AND (action ? 'expires_at')=(action_name='request_exception') AND (NOT action ? 'owner' OR action_name='assign_owner')
  AND expected_version BETWEEN 1 AND 1000000 AND key_value~'^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$'
  AND octet_length(why) BETWEEN 1 AND 512 AND btrim(why)=why AND why!~'[[:cntrl:]]',false)
 THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='finding occurrence action rejected'; END IF;
 fingerprint:=public.digest(convert_to(jsonb_build_array(f,i,expected_version,action)::text,'UTF8'),'sha256');
 PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'zasp-occurrence-action',o,w,e,actor,key_value),0));
 SELECT * INTO prior FROM zasp_code_cloud.occurrence_action_receipts r
 WHERE (r.organization_id,r.workspace_id,r.environment_id,r.actor_id,r.idempotency_key)=(o,w,e,actor,key_value);
 IF FOUND THEN RETURN CASE WHEN prior.intent_digest=fingerprint THEN prior.response ELSE '"conflict"'::jsonb END; END IF;

 SELECT x.version INTO group_version FROM public.zasp_risk_findings x
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.id,x.source)=(o,w,e,f,'code_cloud') FOR UPDATE;
 IF group_version IS DISTINCT FROM expected_version THEN RETURN '"conflict"'::jsonb; END IF;
 SELECT * INTO occurrence FROM zasp_code_cloud.finding_occurrences c
 WHERE (c.organization_id,c.workspace_id,c.environment_id,c.finding_id,c.occurrence_id)=(o,w,e,f,i) FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='finding occurrence unavailable'; END IF;
 effective:=CASE WHEN occurrence.expires_at<=transaction_timestamp() THEN 'active' ELSE occurrence.disposition END;
 receipt:=public.zasp_discovery_canonical_id(o,w,e,'occurrence_action',concat_ws(chr(31),actor,key_value));
 IF action_name='restore' THEN
  IF effective<>'auto_ignored' THEN RETURN '"conflict"'::jsonb; END IF;
  UPDATE zasp_code_cloud.finding_occurrences c SET disposition='active',expires_at=NULL,rule_version=NULL
  WHERE (c.organization_id,c.workspace_id,c.environment_id,c.occurrence_id)=(o,w,e,i);
  effective:='active';
 ELSIF action_name='request_exception' THEN
  requested_expires:=(action->>'expires_at')::timestamptz;
  IF NOT coalesce(isfinite(requested_expires) AND requested_expires>transaction_timestamp()
   AND requested_expires<=transaction_timestamp()+interval '365 days',false)
  THEN RAISE EXCEPTION USING ERRCODE='22023',MESSAGE='exception expiry rejected'; END IF;
  IF effective<>'active' THEN RETURN '"conflict"'::jsonb; END IF;
  UPDATE zasp_code_cloud.finding_exception_requests r SET state='expired'
  WHERE (r.organization_id,r.workspace_id,r.environment_id,r.occurrence_id,r.state)=(o,w,e,i,'pending')
   AND (r.expires_at<=transaction_timestamp() OR (r.evidence_id,r.source_revision) IS DISTINCT FROM (occurrence.evidence_id,occurrence.revision));
  IF EXISTS(SELECT 1 FROM zasp_code_cloud.finding_exception_requests r
   WHERE (r.organization_id,r.workspace_id,r.environment_id,r.occurrence_id,r.state)=(o,w,e,i,'pending'))
  THEN RETURN '"conflict"'::jsonb; END IF;
  INSERT INTO zasp_code_cloud.finding_exception_requests(organization_id,workspace_id,environment_id,request_id,finding_id,occurrence_id,requester_id,reason,evidence_id,source_revision,expires_at,state)
  VALUES(o,w,e,receipt,f,i,actor,why,occurrence.evidence_id,occurrence.revision,requested_expires,'pending') RETURNING * INTO review;
 ELSIF action_name='assign_owner' THEN
  replacement_owner:=action->>'owner';
  IF replacement_owner IS NOT NULL AND NOT (public.zasp_valid_product_id(replacement_owner) AND EXISTS(
   SELECT 1 FROM public.zasp_identity_admin_effective_scopes(replacement_owner,o) s WHERE (s.workspace_id,s.environment_id)=(w,e)))
  THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='finding owner unavailable'; END IF;
  UPDATE zasp_code_cloud.finding_groups g SET owner=replacement_owner
  WHERE (g.organization_id,g.workspace_id,g.environment_id,g.finding_id)=(o,w,e,f);
 ELSE
  SELECT * INTO review FROM zasp_code_cloud.finding_exception_requests r
  WHERE (r.organization_id,r.workspace_id,r.environment_id,r.finding_id,r.occurrence_id,r.request_id)=(o,w,e,f,i,action->>'request_id') FOR UPDATE;
  IF NOT FOUND OR review.requester_id=actor THEN RAISE EXCEPTION USING ERRCODE='42501',MESSAGE='independent exception reviewer required'; END IF;
  IF review.state<>'pending' OR effective<>'active' OR review.expires_at<=transaction_timestamp()
   OR (review.evidence_id,review.source_revision) IS DISTINCT FROM (occurrence.evidence_id,occurrence.revision)
  THEN RETURN '"conflict"'::jsonb; END IF;
  UPDATE zasp_code_cloud.finding_exception_requests r SET
   state=CASE WHEN action_name='approve_exception' THEN 'approved' ELSE 'declined' END,reviewer_id=actor,review_reason=why,reviewed_at=transaction_timestamp()
   WHERE (r.organization_id,r.workspace_id,r.environment_id,r.request_id)=(o,w,e,review.request_id) RETURNING * INTO review;
  IF review.state='approved' THEN
   UPDATE zasp_code_cloud.finding_occurrences c SET disposition='accepted_exception',expires_at=review.expires_at,rule_version='risk-exception-v1'
    WHERE (c.organization_id,c.workspace_id,c.environment_id,c.occurrence_id)=(o,w,e,i);
   effective:='accepted_exception';
  END IF;
 END IF;
 UPDATE public.zasp_risk_findings x SET version=version+1,updated_at=greatest(transaction_timestamp(),updated_at)
 WHERE (x.organization_id,x.workspace_id,x.environment_id,x.id)=(o,w,e,f) RETURNING version INTO next_version;
 result:=jsonb_strip_nulls(jsonb_build_object('finding_id',f,'occurrence_id',i,'version',next_version,'disposition',effective,'receipt_id',receipt,
  'exception_request',CASE WHEN review.request_id IS NOT NULL THEN zasp_code_cloud.exception_request_value(review,occurrence.evidence_id,occurrence.revision) END));
 INSERT INTO zasp_code_cloud.occurrence_action_receipts(organization_id,workspace_id,environment_id,actor_id,idempotency_key,receipt_id,
  finding_id,occurrence_id,operation,reason,evidence_id,source_revision,previous_disposition,previous_rule_version,intent_digest,response)
 VALUES(o,w,e,actor,key_value,receipt,f,i,action_name,why,occurrence.evidence_id,occurrence.revision,occurrence.disposition,occurrence.rule_version,fingerprint,result);
 RETURN result;
END $action$;
ALTER FUNCTION zasp_authorization80.finding_occurrence_action(text,text,text,text,text,text,bigint,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.finding_occurrence_action(text,text,text,text,text,text,bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.finding_occurrence_action(text,text,text,text,text,text,bigint,text,jsonb) TO zasp_discovery_api;
