-- The managed MCP overlay has independent intent, bundle and acknowledgment
-- revisions. The legacy policy bundle and heartbeat columns remain unchanged.
DO $issuer_role$
BEGIN
 IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname='zasp_svc_endpoint_mcp_issuer') THEN
  CREATE ROLE zasp_svc_endpoint_mcp_issuer LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 END IF;
END $issuer_role$;
GRANT USAGE ON SCHEMA zasp_authorization80 TO zasp_svc_endpoint_mcp_issuer;

CREATE TABLE IF NOT EXISTS public.zasp_endpoint_mcp_policy_intents (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 cohort text NOT NULL, revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 1000000),
 rules jsonb NOT NULL CHECK (jsonb_typeof(rules)='array' AND jsonb_array_length(rules)<=32),
 actor text NOT NULL, request_key text NOT NULL, request_body jsonb NOT NULL,
 audit_id text NOT NULL, created_at timestamptz NOT NULL DEFAULT transaction_timestamp(),
 PRIMARY KEY (organization_id,workspace_id,environment_id,cohort,revision),
 UNIQUE (organization_id,workspace_id,environment_id,actor,request_key)
);

CREATE TABLE IF NOT EXISTS public.zasp_endpoint_mcp_policy_jobs (
 organization_id text NOT NULL, workspace_id text NOT NULL, environment_id text NOT NULL,
 device_id text NOT NULL, generation bigint NOT NULL CHECK (generation>0), cohort text NOT NULL,
 revision bigint NOT NULL CHECK (revision BETWEEN 1 AND 9007199254740992), intent_revision bigint NOT NULL,
 state text NOT NULL DEFAULT 'queued' CHECK (state IN('queued','signing','issued','superseded','failed')),
 next_retry_at timestamptz DEFAULT transaction_timestamp(), last_attempt_at timestamptz,
 attempts integer NOT NULL DEFAULT 0, error_code text,
 lease_key text, lease_until timestamptz,
 issued_at timestamptz, expires_at timestamptz, bundle jsonb, digest text,
 delivered_at timestamptz, acknowledged_at timestamptz, acknowledgment jsonb,
 PRIMARY KEY (organization_id,workspace_id,environment_id,device_id,revision),
 FOREIGN KEY (organization_id,workspace_id,environment_id,cohort,intent_revision)
  REFERENCES public.zasp_endpoint_mcp_policy_intents(organization_id,workspace_id,environment_id,cohort,revision)
);

ALTER TABLE public.zasp_endpoint_mcp_policy_intents OWNER TO zasp_discovery_authority;
ALTER TABLE public.zasp_endpoint_mcp_policy_jobs OWNER TO zasp_discovery_authority;
ALTER TABLE public.zasp_endpoint_mcp_policy_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.zasp_endpoint_mcp_policy_intents FORCE ROW LEVEL SECURITY;
ALTER TABLE public.zasp_endpoint_mcp_policy_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.zasp_endpoint_mcp_policy_jobs FORCE ROW LEVEL SECURITY;
REVOKE ALL ON public.zasp_endpoint_mcp_policy_intents,public.zasp_endpoint_mcp_policy_jobs FROM PUBLIC;
DO $issuer_rls$
BEGIN
 IF NOT EXISTS (SELECT FROM pg_policies WHERE schemaname='public' AND tablename='zasp_endpoint_mcp_policy_intents' AND policyname='mcp_policy_authority') THEN
  CREATE POLICY mcp_policy_authority ON public.zasp_endpoint_mcp_policy_intents TO zasp_discovery_authority USING(true) WITH CHECK(true);
  CREATE POLICY mcp_policy_authority ON public.zasp_endpoint_mcp_policy_jobs TO zasp_discovery_authority USING(true) WITH CHECK(true);
 END IF;
END $issuer_rls$;

CREATE OR REPLACE FUNCTION zasp_authorization80.mcp_policy_cohort_lock(o text,w text,e text,c text)
RETURNS void LANGUAGE sql VOLATILE SET search_path=pg_catalog,public AS $mcp_lock$
 SELECT pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'mcp-policy-cohort',o,w,e,c),0))
$mcp_lock$;
REVOKE ALL ON FUNCTION zasp_authorization80.mcp_policy_cohort_lock(text,text,text,text) FROM PUBLIC;
ALTER FUNCTION zasp_authorization80.mcp_policy_cohort_lock(text,text,text,text) OWNER TO zasp_discovery_authority;

-- The coverage digest includes the exact active device generations in the
-- cohort. Status changes such as coming online or fetching a bundle do not
-- change the selector scope reviewed by the administrator.
CREATE OR REPLACE FUNCTION zasp_authorization80.mcp_policy_coverage(o text,w text,e text,c text)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $mcp_coverage$
 WITH eligible_group AS (
  SELECT g.id,g.mcp_policy_key,CASE g.provider WHEN 'jamf' THEN 'macos_claude_mcp' WHEN 'intune' THEN 'windows_claude_mcp' END adapter
  FROM public.zasp_managed_endpoint_groups g
  WHERE (g.organization_id,g.workspace_id,g.environment_id,g.cohort)=(o,w,e,c) AND g.active
 ), assigned AS (
  SELECT d.id,d.generation,GREATEST(d.last_seen,h.reported_at) last_seen,h.adapter
  FROM public.zasp_endpoint_devices d
  LEFT JOIN public.zasp_managed_endpoint_identities i ON (i.organization_id,i.workspace_id,i.environment_id,i.device_id)=(o,w,e,d.id)
  LEFT JOIN eligible_group g ON g.id=i.group_id
  LEFT JOIN public.zasp_endpoint_mcp_health h ON
   (h.organization_id,h.workspace_id,h.environment_id,h.device_id,h.credential_generation)=(o,w,e,d.id,d.generation)
   AND h.adapter=g.adapter AND h.client_status IN('active','degraded','policy_expired')
  WHERE (d.organization_id,d.workspace_id,d.environment_id,d.cohort)=(o,w,e,c) AND d.state='active'
 )
 SELECT jsonb_build_object(
  'adapter',(SELECT adapter FROM eligible_group),
  'device_count',count(*) FILTER(WHERE adapter IS NOT NULL),
  'unsupported_device_count',count(*) FILTER(WHERE adapter IS NULL),
  'offline_device_count',count(*) FILTER(WHERE adapter IS NOT NULL AND (last_seen IS NULL OR last_seen<statement_timestamp()-interval '15 minutes')),
  'coverage_digest',encode(sha256(convert_to(jsonb_build_array(o,w,e,c,(SELECT jsonb_build_array(id,adapter,mcp_policy_key) FROM eligible_group),
   coalesce(jsonb_agg(jsonb_build_array(id,generation,adapter) ORDER BY id COLLATE "C"),'[]'::jsonb))::text,'UTF8')),'hex'))
 FROM assigned
$mcp_coverage$;
REVOKE ALL ON FUNCTION zasp_authorization80.mcp_policy_coverage(text,text,text,text) FROM PUBLIC;
ALTER FUNCTION zasp_authorization80.mcp_policy_coverage(text,text,text,text) OWNER TO zasp_discovery_authority;

-- Internal read helper. Only browser-proof-checked entry points use it.
CREATE OR REPLACE FUNCTION zasp_authorization80.mcp_policy_device_status(o text,w text,e text,dev text)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $mcp_status$
 SELECT jsonb_build_object(
  'device_id',d.id,
  'desired_revision',COALESCE(intent.revision,0),
  'delivered_revision',COALESCE(delivery.revision,0),'delivered_at',delivery.delivered_at,
  'delivered_intent_revision',COALESCE(delivery.intent_revision,0),
  'acknowledged_revision',COALESCE(ack.revision,0),'acknowledged_at',ack.acknowledged_at,
  'acknowledged_intent_revision',COALESCE(ack.intent_revision,0),
  'expires_at',COALESCE(ack.expires_at,delivery.expires_at),
  'last_attempt_at',job.last_attempt_at,'next_retry_at',job.next_retry_at,'last_error_code',job.error_code,
  'state',CASE
   WHEN d.state='retired' THEN 'retired'
   WHEN NOT g.active THEN 'unsupported'
   WHEN h.client_status IS NULL OR h.client_status='client_pending' THEN 'client_pending'
   WHEN h.client_status='unsupported' THEN 'unsupported'
   WHEN d.state<>'active' OR GREATEST(d.last_seen,h.reported_at) IS NULL
    OR GREATEST(d.last_seen,h.reported_at)<statement_timestamp()-interval '15 minutes' THEN 'offline'
   WHEN intent.revision IS NULL THEN 'unpublished'
   WHEN ack.expires_at>statement_timestamp() AND ack.intent_revision=intent.revision THEN 'applied'
   WHEN job.state='failed' THEN 'failed'
   WHEN COALESCE(ack.expires_at,delivery.expires_at)<=statement_timestamp() THEN 'stale'
   ELSE 'pending_delivery'
  END)
 FROM public.zasp_endpoint_devices d
 JOIN public.zasp_managed_endpoint_identities i ON (i.organization_id,i.workspace_id,i.environment_id,i.device_id)=(o,w,e,d.id)
 JOIN public.zasp_managed_endpoint_groups g ON (g.organization_id,g.workspace_id,g.environment_id,g.id,g.cohort)=(o,w,e,i.group_id,d.cohort)
 LEFT JOIN public.zasp_endpoint_mcp_health h ON
  (h.organization_id,h.workspace_id,h.environment_id,h.device_id,h.credential_generation)=(o,w,e,d.id,d.generation)
  AND h.adapter=CASE g.provider WHEN 'jamf' THEN 'macos_claude_mcp' WHEN 'intune' THEN 'windows_claude_mcp' END
 LEFT JOIN LATERAL (
  SELECT p.revision FROM public.zasp_endpoint_mcp_policy_intents p
  WHERE (p.organization_id,p.workspace_id,p.environment_id,p.cohort)=(o,w,e,d.cohort)
  ORDER BY p.revision DESC LIMIT 1
 ) intent ON true
 LEFT JOIN LATERAL (
  SELECT j.* FROM public.zasp_endpoint_mcp_policy_jobs j
  WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.generation)=(o,w,e,d.id,d.generation)
  ORDER BY j.revision DESC LIMIT 1
 ) job ON true
 LEFT JOIN LATERAL (
  SELECT j.* FROM public.zasp_endpoint_mcp_policy_jobs j
  WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.generation)=(o,w,e,d.id,d.generation) AND j.delivered_at IS NOT NULL
  ORDER BY j.revision DESC LIMIT 1
 ) delivery ON true
 LEFT JOIN LATERAL (
  SELECT j.* FROM public.zasp_endpoint_mcp_policy_jobs j
  WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.generation)=(o,w,e,d.id,d.generation) AND j.acknowledged_at IS NOT NULL
  ORDER BY j.revision DESC LIMIT 1
 ) ack ON true
 WHERE (d.organization_id,d.workspace_id,d.environment_id,d.id)=(o,w,e,dev)
$mcp_status$;
REVOKE ALL ON FUNCTION zasp_authorization80.mcp_policy_device_status(text,text,text,text) FROM PUBLIC;
ALTER FUNCTION zasp_authorization80.mcp_policy_device_status(text,text,text,text) OWNER TO zasp_discovery_authority;

CREATE OR REPLACE FUNCTION zasp_authorization80.mcp_policy_intent(o text,w text,e text,a text,op text,c text,idem text,audit text,corr text,q jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $mcp_intent$
DECLARE
 p jsonb; coverage jsonb; intent public.zasp_endpoint_mcp_policy_intents%ROWTYPE;
 prior public.zasp_endpoint_mcp_policy_intents%ROWTYPE; rules jsonb; devices jsonb;
 mut boolean:=op='updateEndpointMCPPolicyIntent'; current_rev bigint; replayed boolean:=false;
BEGIN
 IF op IS NULL OR op NOT IN('getEndpointMCPPolicyIntent','updateEndpointMCPPolicyIntent') OR NOT COALESCE(c~'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$',false) THEN RAISE invalid_parameter_value; END IF;
 p:=zasp_authorization80.product_request(o,w,e,a,op,CASE WHEN mut THEN 'manage_workflows' ELSE 'view' END,'environment',e,false,true,mut,mut);
 IF p#>>'{path_parameters,cohort}' IS DISTINCT FROM c THEN RAISE insufficient_privilege; END IF;
 IF mut THEN
  IF NOT COALESCE(idem~'^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$' AND public.zasp_valid_product_id(audit) AND public.zasp_valid_product_id(corr)
   AND jsonb_typeof(q)='object' AND octet_length(q::text)<1024
   AND q-ARRAY['expected_revision','action','client','adapter','tool','mode','coverage_digest']='{}'::jsonb
   AND jsonb_typeof(q->'expected_revision')='number' AND (q->>'expected_revision')::bigint BETWEEN 0 AND 999999
   AND q->>'coverage_digest'~'^[a-f0-9]{64}$' AND q->>'client'='claude_code'
   AND q->>'adapter' IN('macos_claude_mcp','windows_claude_mcp')
   AND q->>'tool'~'^mcp__[A-Za-z0-9_-]{1,64}__[A-Za-z0-9_-]{1,80}$'
   AND ((q->>'action'='block' AND q->>'mode' IN('monitor','enforce')) OR (q->>'action'='remove_block' AND NOT q?'mode')),false)
  THEN RAISE invalid_parameter_value; END IF;
  PERFORM pg_advisory_xact_lock(hashtextextended(concat_ws(chr(31),'mcp-policy-idempotency',o,w,e,a,idem),0));
  PERFORM zasp_authorization80.mcp_policy_cohort_lock(o,w,e,c);
  SELECT * INTO prior FROM public.zasp_endpoint_mcp_policy_intents i
   WHERE (i.organization_id,i.workspace_id,i.environment_id,i.actor,i.request_key)=(o,w,e,a,idem);
  IF FOUND THEN
   IF prior.cohort<>c OR prior.request_body<>q THEN RETURN '"conflict"'::jsonb; END IF;
   replayed:=true;
  END IF;
 END IF;
 coverage:=zasp_authorization80.mcp_policy_coverage(o,w,e,c);
 SELECT * INTO intent FROM public.zasp_endpoint_mcp_policy_intents i
  WHERE (i.organization_id,i.workspace_id,i.environment_id,i.cohort)=(o,w,e,c) ORDER BY i.revision DESC LIMIT 1;
 current_rev:=COALESCE(intent.revision,0);
 rules:=COALESCE(intent.rules,'[]'::jsonb);
 IF mut AND NOT replayed THEN
  IF current_rev<>(q->>'expected_revision')::bigint OR coverage->>'coverage_digest' IS DISTINCT FROM q->>'coverage_digest' THEN
   RETURN '"conflict"'::jsonb;
  END IF;
  IF coverage->>'adapter' IS DISTINCT FROM q->>'adapter' THEN RETURN '"forbidden"'::jsonb; END IF;
  IF q->>'action'='remove_block' AND NOT EXISTS (SELECT FROM jsonb_array_elements(rules) r WHERE r-'mode'=q-ARRAY['expected_revision','action','mode','coverage_digest'])
  THEN RETURN '"conflict"'::jsonb; END IF;
  SELECT COALESCE(jsonb_agg(r ORDER BY (r->>'adapter') COLLATE "C",(r->>'tool') COLLATE "C"),'[]'::jsonb) INTO rules FROM (
   SELECT r FROM jsonb_array_elements(rules) r WHERE r-'mode'<>q-ARRAY['expected_revision','action','mode','coverage_digest']
   UNION ALL SELECT q-ARRAY['expected_revision','action','coverage_digest'] WHERE q->>'action'='block'
  ) selected;
  IF jsonb_array_length(rules)>32 THEN RETURN '"policy_size_exceeded"'::jsonb; END IF;
  current_rev:=current_rev+1;
  INSERT INTO public.zasp_endpoint_mcp_policy_intents
   (organization_id,workspace_id,environment_id,cohort,revision,rules,actor,request_key,request_body,audit_id)
  VALUES(o,w,e,c,current_rev,rules,a,idem,q,audit) RETURNING * INTO intent;
  INSERT INTO public.zasp_workflow_audit(organization_id,workspace_id,environment_id,audit_id,correlation_id,principal_id,operation,resource_kind,resource_id,resource_version)
  VALUES(o,w,e,audit,corr,a,op,'environment',e,current_rev);
  INSERT INTO public.zasp_endpoint_mcp_policy_jobs(organization_id,workspace_id,environment_id,device_id,generation,cohort,revision,intent_revision)
  SELECT o,w,e,d.id,d.generation,c,COALESCE(last_rev.revision,0)+1,current_rev
  FROM public.zasp_endpoint_devices d
  JOIN public.zasp_managed_endpoint_identities i ON (i.organization_id,i.workspace_id,i.environment_id,i.device_id)=(o,w,e,d.id)
  JOIN public.zasp_managed_endpoint_groups g ON (g.organization_id,g.workspace_id,g.environment_id,g.id,g.cohort)=(o,w,e,i.group_id,c) AND g.active
  JOIN public.zasp_endpoint_mcp_health h ON (h.organization_id,h.workspace_id,h.environment_id,h.device_id,h.credential_generation)=(o,w,e,d.id,d.generation)
   AND h.adapter=q->>'adapter' AND h.client_status IN('active','degraded','policy_expired')
  LEFT JOIN LATERAL (
   SELECT j.revision FROM public.zasp_endpoint_mcp_policy_jobs j
   WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id)=(o,w,e,d.id) ORDER BY j.revision DESC LIMIT 1
  ) last_rev ON true
  WHERE (d.organization_id,d.workspace_id,d.environment_id,d.cohort)=(o,w,e,c) AND d.state='active';
 END IF;
 IF replayed THEN
  current_rev:=prior.revision;
  rules:=prior.rules;
  audit:=prior.audit_id;
 END IF;
 SELECT COALESCE(jsonb_agg(zasp_authorization80.mcp_policy_device_status(o,w,e,device.id) ORDER BY device.id COLLATE "C"),'[]'::jsonb) INTO devices
 FROM (SELECT d.id FROM public.zasp_endpoint_devices d JOIN public.zasp_managed_endpoint_identities i ON
  (i.organization_id,i.workspace_id,i.environment_id,i.device_id)=(o,w,e,d.id)
  WHERE (d.organization_id,d.workspace_id,d.environment_id,d.cohort)=(o,w,e,c) ORDER BY d.id COLLATE "C" LIMIT 100) device;
 PERFORM zasp_authorization80.product_settled(p);
 RETURN coverage||jsonb_build_object('cohort',c,'revision',current_rev,'rules',rules,'devices',devices)
  ||CASE WHEN mut THEN jsonb_build_object('audit_id',audit) ELSE '{}'::jsonb END;
END $mcp_intent$;
ALTER FUNCTION zasp_authorization80.mcp_policy_intent(text,text,text,text,text,text,text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.mcp_policy_intent(text,text,text,text,text,text,text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.mcp_policy_intent(text,text,text,text,text,text,text,text,text,jsonb) TO zasp_discovery_api;

CREATE OR REPLACE FUNCTION zasp_authorization80.mcp_policy_machine(o text,w text,e text,a text,op text,dev text,gen bigint,phase text,q jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $mcp_machine$
DECLARE
 p jsonb; d public.zasp_endpoint_devices%ROWTYPE; prior public.zasp_endpoint_deliveries%ROWTYPE;
 job public.zasp_endpoint_mcp_policy_jobs%ROWTYPE; response_value jsonb;
 v jsonb:=q->'input'; ack jsonb:=v->'ack'; signed jsonb:=v->'signed'; received timestamptz:=clock_timestamp();
BEGIN
 IF op IS NULL OR op NOT IN('fetchEndpointMCPPolicy','recordEndpointMCPPolicyAck') THEN RAISE insufficient_privilege; END IF;
 p:=zasp_authorization80.product_request(o,w,e,a,op,'sync_endpoint','environment',e,false,false,false,true);
 IF p->>'credential_kind' IS DISTINCT FROM '2' OR p->'pat_ceiling' IS DISTINCT FROM '["sync_endpoint"]'::jsonb
 OR p#>>'{path_parameters,id}' IS DISTINCT FROM dev OR NOT COALESCE(public.zasp_valid_product_id(dev) AND gen>0,false)
 THEN RAISE insufficient_privilege; END IF;
 SELECT device.* INTO d FROM public.zasp_endpoint_devices device
 JOIN public.zasp_managed_endpoint_identities i ON (i.organization_id,i.workspace_id,i.environment_id,i.device_id)=(o,w,e,dev)
 JOIN public.zasp_managed_endpoint_groups g ON (g.organization_id,g.workspace_id,g.environment_id,g.id,g.cohort)=(o,w,e,i.group_id,device.cohort)
 WHERE (device.organization_id,device.workspace_id,device.environment_id,device.id,device.credential_id,device.generation)=(o,w,e,dev,p->>'credential_id',gen)
  AND device.state='active' AND g.active FOR UPDATE OF device;
 IF NOT FOUND THEN RETURN '"forbidden"'::jsonb; END IF;
 IF phase='key' THEN
  PERFORM zasp_authorization80.product_settled(p);
  RETURN jsonb_build_object('device_public_key',d.device_key);
 END IF;
 IF phase IS DISTINCT FROM 'apply' OR q->>'verified_key' IS DISTINCT FROM d.device_key
  OR NOT COALESCE(q->>'nonce'~'^[0-9a-f]{32}$' AND q->>'digest'~'^[0-9a-f]{64}$'
   AND (q->>'unix')::bigint BETWEEN extract(epoch FROM received)::bigint-120 AND extract(epoch FROM received)::bigint+30,false)
  OR octet_length(q::text)>4096 THEN RAISE insufficient_privilege; END IF;
 SELECT * INTO prior FROM public.zasp_endpoint_deliveries
 WHERE (organization_id,workspace_id,environment_id,device_id,generation,nonce)=(o,w,e,dev,gen,q->>'nonce');
 IF FOUND THEN
  IF (prior.operation,prior.digest) IS DISTINCT FROM (op,q->>'digest') THEN RETURN '"conflict"'::jsonb; END IF;
  PERFORM zasp_authorization80.product_settled(p);
  RETURN prior.receipt;
 END IF;
 DELETE FROM public.zasp_endpoint_deliveries WHERE (organization_id,workspace_id,environment_id,device_id)=(o,w,e,dev)
  AND recorded_at<received-interval '3 minutes';
 IF (SELECT count(*)>=512 FROM public.zasp_endpoint_deliveries WHERE (organization_id,workspace_id,environment_id,device_id)=(o,w,e,dev))
 THEN RETURN '"capacity"'::jsonb; END IF;
 IF op='fetchEndpointMCPPolicy' THEN
  IF v IS DISTINCT FROM '{}'::jsonb THEN RAISE invalid_parameter_value; END IF;
  SELECT j.* INTO job FROM public.zasp_endpoint_mcp_policy_jobs j
  WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.generation,j.cohort)=(o,w,e,dev,gen,d.cohort)
   AND j.state='issued' AND j.expires_at>received
   AND j.intent_revision=(SELECT max(i.revision) FROM public.zasp_endpoint_mcp_policy_intents i
    WHERE (i.organization_id,i.workspace_id,i.environment_id,i.cohort)=(o,w,e,d.cohort))
  ORDER BY j.revision DESC LIMIT 1;
  IF FOUND AND job.delivered_at IS NULL THEN
   UPDATE public.zasp_endpoint_mcp_policy_jobs SET delivered_at=received
    WHERE (organization_id,workspace_id,environment_id,device_id,revision)=(o,w,e,dev,job.revision);
  END IF;
  response_value:=jsonb_build_object('bundle',job.bundle);
 ELSE
  IF NOT COALESCE(
   jsonb_typeof(v)='object' AND v-ARRAY['ack','signed']='{}'::jsonb
   AND ack-ARRAY['audience','binding','revision','digest','observed_at']='{}'::jsonb
   AND ack->>'audience'='zasp.endpoint-mcp-policy-ack.v1'
   AND ack->'binding'=jsonb_build_object('organization_id',o,'workspace_id',w,'environment_id',e,'device_id',dev,'credential_generation',gen)
   AND jsonb_typeof(ack->'revision')='number' AND (ack->>'revision')::bigint BETWEEN 1 AND 9007199254740992
   AND ack->>'digest'~'^[a-f0-9]{64}$' AND (ack->>'observed_at')::timestamptz<=received+interval '30 seconds'
   AND signed-ARRAY['payload','signature']='{}'::jsonb AND signed->>'signature'~'^[A-Za-z0-9+/]{86}==$'
   AND length(signed->>'payload')<=2048
   AND convert_from(decode(signed->>'payload','base64'),'UTF8')::jsonb=ack,false) THEN RAISE invalid_parameter_value; END IF;
  SELECT j.* INTO job FROM public.zasp_endpoint_mcp_policy_jobs j
   WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.generation,j.cohort,j.revision)
    =(o,w,e,dev,gen,d.cohort,(ack->>'revision')::bigint);
  IF NOT FOUND OR job.state<>'issued' OR job.delivered_at IS NULL OR job.digest IS DISTINCT FROM ack->>'digest'
   OR (ack->>'observed_at')::timestamptz < job.issued_at-interval '30 seconds'
   OR (ack->>'observed_at')::timestamptz >= job.expires_at
   OR EXISTS(SELECT FROM public.zasp_endpoint_mcp_policy_jobs j
    WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.generation)=(o,w,e,dev,gen)
     AND j.revision>job.revision AND j.acknowledged_at IS NOT NULL)
  THEN RETURN '"conflict"'::jsonb; END IF;
  IF job.acknowledged_at IS NULL THEN
   UPDATE public.zasp_endpoint_mcp_policy_jobs SET acknowledged_at=received,acknowledgment=signed
    WHERE (organization_id,workspace_id,environment_id,device_id,revision)=(o,w,e,dev,job.revision);
  END IF;
  response_value:='{"recorded":true}'::jsonb;
 END IF;
 INSERT INTO public.zasp_endpoint_deliveries(organization_id,workspace_id,environment_id,device_id,generation,nonce,operation,digest,receipt)
 VALUES(o,w,e,dev,gen,q->>'nonce',op,q->>'digest',response_value);
 PERFORM zasp_authorization80.product_settled(p);
 RETURN response_value;
END $mcp_machine$;
ALTER FUNCTION zasp_authorization80.mcp_policy_machine(text,text,text,text,text,text,bigint,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.mcp_policy_machine(text,text,text,text,text,text,bigint,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.mcp_policy_machine(text,text,text,text,text,text,bigint,text,jsonb) TO zasp_discovery_api;

-- The issuer connection may reserve only an assigned device's durable work.
-- It releases the transaction before calling OpenBao. A bounded lease and
-- rechecked completion fence both competing issuers and stale product intent.
CREATE OR REPLACE FUNCTION zasp_authorization80.mcp_policy_claim(o text,w text,e text,c text,pub text,lease text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $mcp_claim$
DECLARE
 d public.zasp_endpoint_devices%ROWTYPE;
 intent public.zasp_endpoint_mcp_policy_intents%ROWTYPE;
 job public.zasp_endpoint_mcp_policy_jobs%ROWTYPE;
 current_time_value timestamptz:=clock_timestamp(); next_revision bigint;
BEGIN
 IF session_user<>'zasp_svc_endpoint_mcp_issuer' OR NOT zasp_baseline.intact() OR NOT COALESCE(public.zasp_valid_product_id(o) AND public.zasp_valid_product_id(w)
  AND public.zasp_valid_product_id(e) AND c~'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'
  AND pub~'^[A-Za-z0-9+/]{43}=$' AND lease~'^[a-f0-9]{32}$',false) THEN RAISE insufficient_privilege; END IF;
 SELECT device.* INTO d FROM public.zasp_endpoint_devices device
 JOIN public.zasp_managed_endpoint_identities i ON (i.organization_id,i.workspace_id,i.environment_id,i.device_id)=(o,w,e,device.id)
 JOIN public.zasp_managed_endpoint_groups g ON (g.organization_id,g.workspace_id,g.environment_id,g.id,g.cohort)=(o,w,e,i.group_id,c)
 JOIN public.zasp_endpoint_mcp_health h ON (h.organization_id,h.workspace_id,h.environment_id,h.device_id,h.credential_generation)=(o,w,e,device.id,device.generation)
  AND h.adapter=CASE g.provider WHEN 'jamf' THEN 'macos_claude_mcp' WHEN 'intune' THEN 'windows_claude_mcp' END
  AND h.client_status IN('active','degraded','policy_expired')
 JOIN LATERAL (
  SELECT p.revision FROM public.zasp_endpoint_mcp_policy_intents p
   WHERE (p.organization_id,p.workspace_id,p.environment_id,p.cohort)=(o,w,e,c) ORDER BY p.revision DESC LIMIT 1
 ) wanted ON true
 LEFT JOIN LATERAL (
  SELECT j.* FROM public.zasp_endpoint_mcp_policy_jobs j
   WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.generation,j.cohort)=(o,w,e,device.id,device.generation,c)
   ORDER BY j.revision DESC LIMIT 1
 ) latest ON true
 WHERE (device.organization_id,device.workspace_id,device.environment_id,device.cohort)=(o,w,e,c)
  AND device.state='active' AND g.active AND g.mcp_policy_key=pub
  AND (latest.revision IS NULL OR latest.intent_revision<>wanted.revision
   OR latest.state='issued' AND latest.issued_at<=current_time_value-interval '6 hours'
   OR latest.state='queued' AND latest.next_retry_at<=current_time_value
   OR latest.state='signing' AND latest.lease_until<=current_time_value)
 ORDER BY COALESCE(latest.next_retry_at,latest.issued_at+interval '6 hours','-infinity'::timestamptz),device.id COLLATE "C"
 LIMIT 1 FOR UPDATE OF device SKIP LOCKED;
 IF NOT FOUND THEN RETURN 'null'::jsonb; END IF;
 PERFORM zasp_authorization80.mcp_policy_cohort_lock(o,w,e,c);
 current_time_value:=clock_timestamp();
 SELECT * INTO intent FROM public.zasp_endpoint_mcp_policy_intents p
  WHERE (p.organization_id,p.workspace_id,p.environment_id,p.cohort)=(o,w,e,c) ORDER BY p.revision DESC LIMIT 1;
 SELECT * INTO job FROM public.zasp_endpoint_mcp_policy_jobs j
  WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.generation,j.cohort)=(o,w,e,d.id,d.generation,c)
  ORDER BY j.revision DESC LIMIT 1;
 IF job.state='issued' AND job.intent_revision=intent.revision AND job.issued_at>current_time_value-interval '6 hours'
  OR job.intent_revision=intent.revision AND (job.state='signing' AND job.lease_until>current_time_value OR job.state='queued' AND job.next_retry_at>current_time_value OR job.state='failed')
 THEN RETURN 'null'::jsonb; END IF;
 UPDATE public.zasp_endpoint_mcp_policy_jobs j SET state='superseded',next_retry_at=NULL,lease_key=NULL,lease_until=NULL
  WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id)=(o,w,e,d.id)
   AND j.state IN('queued','signing') AND ((j.generation,j.intent_revision,j.cohort) IS DISTINCT FROM (d.generation,intent.revision,c)
    OR j.issued_at<=current_time_value-interval '18 hours');
 IF job.revision IS NULL OR job.intent_revision<>intent.revision OR job.state IN('issued','superseded')
  OR job.issued_at<=current_time_value-interval '18 hours' THEN
  SELECT COALESCE(max(j.revision),0)+1 INTO next_revision FROM public.zasp_endpoint_mcp_policy_jobs j
   WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id)=(o,w,e,d.id);
  INSERT INTO public.zasp_endpoint_mcp_policy_jobs(organization_id,workspace_id,environment_id,device_id,generation,cohort,revision,intent_revision)
   VALUES(o,w,e,d.id,d.generation,c,next_revision,intent.revision) RETURNING * INTO job;
 END IF;
 UPDATE public.zasp_endpoint_mcp_policy_jobs j SET state='signing',lease_key=lease,lease_until=current_time_value+interval '1 minute',
  issued_at=COALESCE(j.issued_at,current_time_value),last_attempt_at=current_time_value,next_retry_at=NULL,attempts=j.attempts+1
  WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.revision)=(o,w,e,d.id,job.revision) RETURNING * INTO job;
 RETURN jsonb_build_object('binding',jsonb_build_object('organization_id',o,'workspace_id',w,'environment_id',e,'device_id',d.id,'credential_generation',d.generation),
  'cohort',c,'revision',job.revision,'intent_revision',job.intent_revision,'issued_at',job.issued_at,'rules',intent.rules);
END $mcp_claim$;
ALTER FUNCTION zasp_authorization80.mcp_policy_claim(text,text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.mcp_policy_claim(text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.mcp_policy_claim(text,text,text,text,text,text) TO zasp_svc_endpoint_mcp_issuer;

CREATE OR REPLACE FUNCTION zasp_authorization80.mcp_policy_complete(o text,w text,e text,c text,dev text,gen bigint,rev bigint,pub text,lease text,result text,signed jsonb)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $mcp_complete$
DECLARE
 d public.zasp_endpoint_devices%ROWTYPE;
 intent public.zasp_endpoint_mcp_policy_intents%ROWTYPE;
 job public.zasp_endpoint_mcp_policy_jobs%ROWTYPE;
 current_time_value timestamptz:=clock_timestamp(); payload jsonb; payload_bytes bytea; expires timestamptz;
BEGIN
 IF session_user<>'zasp_svc_endpoint_mcp_issuer' OR NOT zasp_baseline.intact() OR NOT COALESCE(public.zasp_valid_product_id(o) AND public.zasp_valid_product_id(w)
  AND public.zasp_valid_product_id(e) AND c~'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' AND public.zasp_valid_product_id(dev)
  AND gen>0 AND rev>0 AND pub~'^[A-Za-z0-9+/]{43}=$' AND lease~'^[a-f0-9]{32}$'
  AND result IN ('signed','signer_unavailable','invalid_snapshot'),false) THEN RAISE insufficient_privilege; END IF;
 SELECT * INTO d FROM public.zasp_endpoint_devices device
  WHERE (device.organization_id,device.workspace_id,device.environment_id,device.id)=(o,w,e,dev) FOR UPDATE;
 IF NOT FOUND THEN RETURN 'superseded'; END IF;
 PERFORM zasp_authorization80.mcp_policy_cohort_lock(o,w,e,c);
 current_time_value:=clock_timestamp();
 SELECT * INTO job FROM public.zasp_endpoint_mcp_policy_jobs j
  WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.generation,j.revision,j.cohort)=(o,w,e,dev,gen,rev,c) FOR UPDATE;
 IF NOT FOUND THEN RETURN 'superseded'; END IF;
 -- Never rewrite valid immutable bytes, including after an ambiguous commit.
 IF job.state='issued' AND result='signed' AND job.lease_key=lease AND signed=job.bundle THEN RETURN 'issued'; END IF;
 IF job.state<>'signing' OR job.lease_key IS DISTINCT FROM lease OR job.lease_until<=current_time_value THEN RETURN 'lease_lost'; END IF;
 SELECT * INTO intent FROM public.zasp_endpoint_mcp_policy_intents p
  WHERE (p.organization_id,p.workspace_id,p.environment_id,p.cohort)=(o,w,e,c) ORDER BY p.revision DESC LIMIT 1;
 IF (d.cohort,d.generation,d.state,job.intent_revision) IS DISTINCT FROM (c,gen,'active'::text,intent.revision)
  OR NOT EXISTS(SELECT FROM public.zasp_managed_endpoint_identities i
   JOIN public.zasp_managed_endpoint_groups g ON (g.organization_id,g.workspace_id,g.environment_id,g.id,g.cohort)=(o,w,e,i.group_id,c)
   JOIN public.zasp_endpoint_mcp_health h ON (h.organization_id,h.workspace_id,h.environment_id,h.device_id,h.credential_generation)=(o,w,e,dev,gen)
    AND h.adapter=CASE g.provider WHEN 'jamf' THEN 'macos_claude_mcp' WHEN 'intune' THEN 'windows_claude_mcp' END
    AND h.client_status IN('active','degraded','policy_expired')
   WHERE (i.organization_id,i.workspace_id,i.environment_id,i.device_id)=(o,w,e,dev) AND g.active AND g.mcp_policy_key=pub) THEN
  UPDATE public.zasp_endpoint_mcp_policy_jobs j SET state='superseded',lease_key=NULL,lease_until=NULL,next_retry_at=NULL
   WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.revision)=(o,w,e,dev,rev);
  RETURN 'superseded';
 END IF;
 IF result='signer_unavailable' THEN
  UPDATE public.zasp_endpoint_mcp_policy_jobs j SET state='queued',error_code=result,lease_key=NULL,lease_until=NULL,
   next_retry_at=current_time_value+make_interval(secs=>least(900,5*(1<<least(job.attempts,8))))
   WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.revision)=(o,w,e,dev,rev);
  RETURN 'retry';
 END IF;
 IF result='invalid_snapshot' THEN
  UPDATE public.zasp_endpoint_mcp_policy_jobs j SET state='failed',error_code=result,lease_key=NULL,lease_until=NULL,next_retry_at=NULL
   WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.revision)=(o,w,e,dev,rev);
  RETURN 'failed';
 END IF;
 IF NOT COALESCE(jsonb_typeof(signed)='object' AND signed-ARRAY['payload','signature']='{}'::jsonb
  AND signed->>'signature'~'^[A-Za-z0-9+/]{86}==$' AND length(signed->>'payload')<=43692,false)
 THEN RAISE invalid_parameter_value; END IF;
 payload_bytes:=decode(signed->>'payload','base64');
 IF octet_length(payload_bytes)>32768 THEN RAISE invalid_parameter_value; END IF;
 payload:=convert_from(payload_bytes,'UTF8')::jsonb;
 expires:=job.issued_at+interval '24 hours';
 IF NOT COALESCE(payload-ARRAY['issued_at','expires_at']=jsonb_build_object(
  'audience','zasp.endpoint-mcp-policy.v1','revision',rev,'intent_revision',job.intent_revision,'rules',intent.rules,
  'binding',jsonb_build_object('organization_id',o,'workspace_id',w,'environment_id',e,'device_id',dev,'credential_generation',gen))
  AND (payload->>'issued_at')::timestamptz=job.issued_at AND (payload->>'expires_at')::timestamptz=expires AND expires>current_time_value,
 false) THEN RAISE invalid_parameter_value; END IF;
 UPDATE public.zasp_endpoint_mcp_policy_jobs j SET state='issued',bundle=signed,digest=encode(sha256(payload_bytes),'hex'),
  expires_at=expires,error_code=NULL,lease_until=NULL,next_retry_at=NULL
  WHERE (j.organization_id,j.workspace_id,j.environment_id,j.device_id,j.revision)=(o,w,e,dev,rev);
 RETURN 'issued';
END $mcp_complete$;
ALTER FUNCTION zasp_authorization80.mcp_policy_complete(text,text,text,text,text,bigint,bigint,text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.mcp_policy_complete(text,text,text,text,text,bigint,bigint,text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.mcp_policy_complete(text,text,text,text,text,bigint,bigint,text,text,text,jsonb) TO zasp_svc_endpoint_mcp_issuer;
