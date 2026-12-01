-- Keep the destination's own result independent of the gateway's access
-- decision. Older records contain neither the upstream route nor its result.
ALTER TABLE public.zasp_gateway_decisions
 ADD COLUMN IF NOT EXISTS graph_route_digest text CHECK (graph_route_digest ~ '^sha256:[0-9a-f]{64}$'),
 ADD COLUMN IF NOT EXISTS destination_result text CHECK (destination_result IN ('succeeded','failed')),
 ADD COLUMN IF NOT EXISTS graph_tool_id text,
 ADD COLUMN IF NOT EXISTS graph_caller_id text;
ALTER TABLE public.zasp_mcp_gateway_tools
 ADD COLUMN IF NOT EXISTS graph_route_digest text CHECK (graph_route_digest ~ '^sha256:[0-9a-f]{64}$'),
 ADD COLUMN IF NOT EXISTS graph_listing_id text,
 ADD COLUMN IF NOT EXISTS graph_listing_caller text;
CREATE INDEX IF NOT EXISTS gateway_graph_tool_idx ON public.zasp_gateway_decisions
 (organization_id,workspace_id,environment_id,graph_tool_id) WHERE graph_tool_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS gateway_graph_caller_idx ON public.zasp_gateway_decisions
 (organization_id,workspace_id,environment_id,graph_caller_id) WHERE graph_caller_id IS NOT NULL;

CREATE OR REPLACE FUNCTION zasp_authorization80.gateway_record_v7(o text,w text,e text,actor text,op text,server_value text,q jsonb)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public AS $record$
DECLARE proof jsonb; result jsonb; original_batch jsonb;
BEGIN
 proof:=zasp_authorization80.gateway_request(o,w,e,actor,op,server_value,true);
 IF octet_length(q::text)>131072 OR EXISTS (SELECT FROM jsonb_array_elements(q->'tools') t WHERE t ? 'route_digest' AND
     NOT coalesce(t->>'route_digest' ~ '^sha256:[0-9a-f]{64}$',false)) OR EXISTS (SELECT FROM jsonb_array_elements(q->'records') r
   WHERE (r ? 'destination_result' AND NOT coalesce(r ? 'route_digest' AND r->>'direction'='response'
      AND r->>'destination_result' IN ('succeeded','failed'),false))
    OR (r ? 'route_digest' AND NOT coalesce(r->>'surface'='mcp' AND r->>'operation'='tools/call'
      AND jsonb_typeof(r->'tool_name')='string' AND r->>'route_digest' ~ '^sha256:[0-9a-f]{64}$',false))) THEN
  RAISE EXCEPTION USING ERRCODE='22023', MESSAGE='invalid MCP evidence';
 END IF;
 -- Keep the original closed record contract, authorization and insertion
 -- checks. Enrich only records this same checked batch actually wrote.
 original_batch:=jsonb_set(q,'{records}',coalesce((SELECT jsonb_agg(r-ARRAY['route_digest','destination_result'] ORDER BY n)
   FROM jsonb_array_elements(q->'records') WITH ORDINALITY items(r,n)),'[]'::jsonb),false);
 original_batch:=jsonb_set(original_batch,'{tools}',coalesce((SELECT jsonb_agg(t-'route_digest' ORDER BY n)
  FROM jsonb_array_elements(q->'tools') WITH ORDINALITY items(t,n)),'[]'::jsonb),false);
 result:=zasp_authorization80.gateway_record_write(o,w,e,actor,server_value,original_batch);
 UPDATE public.zasp_gateway_decisions d SET graph_route_digest=r->>'route_digest',destination_result=r->>'destination_result',
   graph_tool_id=public.zasp_discovery_canonical_id(o,w,e,'mcp_route_tool',jsonb_build_array(server_value,r->>'route_digest',r->>'tool_name')::text),
   graph_caller_id=CASE WHEN d.bound_session_id IS NOT NULL THEN d.agent_id ELSE public.zasp_discovery_canonical_id(o,w,e,'mcp_caller',proof->>'credential_id') END
 FROM jsonb_array_elements(q->'records') r
 WHERE (d.organization_id,d.workspace_id,d.environment_id,d.id)=(o,w,e,r->>'id') AND r ? 'route_digest';
 UPDATE public.zasp_mcp_gateway_tools t SET graph_route_digest=item->>'route_digest',
   graph_listing_caller=public.zasp_discovery_canonical_id(o,w,e,'mcp_caller',proof->>'credential_id'),
   graph_listing_id=(SELECT min(r->>'id') FROM jsonb_array_elements(q->'records') r
    WHERE r->>'operation'='tools/list' AND r->>'direction'='response' HAVING count(*)=1)
 FROM jsonb_array_elements(q->'tools') item
 WHERE (t.organization_id,t.workspace_id,t.environment_id,t.server_id,t.name)=(o,w,e,server_value,item->>'name');
 PERFORM zasp_authorization80.product_settled(proof);
 RETURN result;
END $record$;
ALTER FUNCTION zasp_authorization80.gateway_record_v7(text,text,text,text,text,text,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.gateway_record_v7(text,text,text,text,text,text,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.gateway_record_v7(text,text,text,text,text,text,jsonb) TO zasp_discovery_api;

-- A tool listing carries the route captured at request time, even if an
-- administrator changes the registration while the request is in flight.
CREATE OR REPLACE VIEW zasp_graph.mcp_tools AS
 SELECT t.organization_id,t.workspace_id,t.environment_id,t.server_id,t.name,t.tool_id,t.last_seen_at,
  coalesce(t.graph_route_digest,'unrecorded') AS route_digest,
  public.zasp_discovery_canonical_id(t.organization_id,t.workspace_id,t.environment_id,'mcp_route_tool',
    jsonb_build_array(t.server_id,coalesce(t.graph_route_digest,'unrecorded'),t.name)::text) AS node_id,t.graph_listing_id,t.graph_listing_caller
 FROM public.zasp_mcp_gateway_tools t;

-- Restrict a remediation to exactly the configured attachment or guardrail
-- version its readback identified. Use the same native role/policy pair as
-- the inventory connector; another policy on the role is a different fact.
CREATE OR REPLACE VIEW zasp_graph.aws_readbacks AS
 WITH rem AS (
  SELECT r.*,a.approval_id,a.approver_id,CASE WHEN r.action_key='detach_role_administrator_policy' THEN r.observed->>'role_arn'
    ELSE r.target->>'agent_arn' END AS authority_scope,
    CASE WHEN r.action_key='detach_role_administrator_policy' THEN r.observed->>'policy_arn'
    ELSE r.observed#>>'{guardrail_configuration,guardrail_identifier}'||':'|| (r.observed#>>'{guardrail_configuration,guardrail_version}') END AS record_id
  FROM public.zasp_security_agent_provider_remediations r LEFT JOIN public.zasp_security_agent_approvals a
  ON (a.organization_id,a.workspace_id,a.environment_id,a.run_id,a.step_id,a.state)=(r.organization_id,r.workspace_id,r.environment_id,r.run_id,r.step_id,'approved')
  WHERE r.state='verified' AND r.completed_at IS NOT NULL AND (
   (r.action_key='attach_bedrock_guardrail' AND r.observed->>'agent_id'=r.target->>'agent_id'
     AND r.observed#>>'{guardrail_configuration,guardrail_identifier}'<>'' AND r.observed#>>'{guardrail_configuration,guardrail_version}'<>'')
   OR (r.action_key='detach_role_administrator_policy' AND r.observed->'attached'='false'::jsonb AND r.prior->'attached'='true'::jsonb
     AND r.observed->>'role_arn'=r.prior->>'role_arn' AND r.observed->>'policy_arn'=r.prior->>'policy_arn'))
 )
 SELECT r.organization_id,r.workspace_id,r.environment_id,r.run_id,r.step_id,r.entity_id,r.finding_id,r.integration_id,r.completed_at,
  r.approval_id,r.approver_id,r.authority_scope,r.record_id,r.action_key,
  CASE r.action_key WHEN 'attach_bedrock_guardrail' THEN 'protected_by' ELSE 'uses_policy' END AS kind,
  coalesce(role_entity.id,r.entity_id) AS from_id,
  coalesce(policy_entity.id,public.zasp_discovery_canonical_id(r.organization_id,r.workspace_id,r.environment_id,'aws_attachment',
    jsonb_build_array(r.integration_id,r.entity_id,r.authority_scope,r.record_id)::text)) AS to_id,
  policy_entity.id IS NULL AS synthetic,
  CASE r.action_key WHEN 'detach_role_administrator_policy' THEN 'removed' ELSE 'present' END AS state,
  CASE r.action_key WHEN 'detach_role_administrator_policy' THEN 'iam:ListAttachedRolePolicies' ELSE 'bedrock:GetAgent (working draft)' END AS source,
  CASE r.action_key WHEN 'detach_role_administrator_policy' THEN 'managed policy attachment'
   ELSE 'draft guardrail configuration' END AS operation,
  CASE WHEN r.action_key='detach_role_administrator_policy' OR jsonb_typeof(r.prior->'guardrail_configuration')='object' THEN 'present'
   WHEN r.prior->'guardrail_configuration'='null'::jsonb THEN 'removed' END AS prior_state,
  CASE WHEN r.action_key='detach_role_administrator_policy' THEN r.record_id ELSE
    r.prior#>>'{guardrail_configuration,guardrail_identifier}'||':'||(r.prior#>>'{guardrail_configuration,guardrail_version}') END AS prior_record_id
 FROM rem r
 LEFT JOIN public.zasp_inventory_source_observations role_ob ON
  r.action_key='detach_role_administrator_policy'
  AND role_ob.organization_id=r.organization_id
  AND role_ob.workspace_id=r.workspace_id
  AND role_ob.environment_id=r.environment_id
  AND role_ob.integration_id=r.integration_id
  AND role_ob.provider='aws'
  AND role_ob.source_kind='aws_role'
  AND role_ob.source_native_id=r.authority_scope
 LEFT JOIN public.zasp_inventory_entities role_entity ON (role_entity.organization_id,role_entity.workspace_id,role_entity.environment_id,role_entity.id,role_entity.state)=
   (r.organization_id,r.workspace_id,r.environment_id,role_ob.entity_id,'active')
 LEFT JOIN public.zasp_inventory_source_observations policy_ob ON
  r.action_key='detach_role_administrator_policy'
  AND policy_ob.organization_id=r.organization_id
  AND policy_ob.workspace_id=r.workspace_id
  AND policy_ob.environment_id=r.environment_id
  AND policy_ob.integration_id=r.integration_id
  AND policy_ob.provider='aws'
  AND policy_ob.source_kind='aws_policy'
  AND policy_ob.source_native_id=r.record_id
 LEFT JOIN public.zasp_inventory_entities policy_entity ON (policy_entity.organization_id,policy_entity.workspace_id,policy_entity.environment_id,policy_entity.id,policy_entity.state)=
   (r.organization_id,r.workspace_id,r.environment_id,policy_ob.entity_id,'active');

CREATE OR REPLACE VIEW zasp_graph.owners AS
 SELECT a.organization_id,a.workspace_id,a.environment_id,a.entity_id,a.owner_value,a.updated_at,a.version,i.product_kind,
  public.zasp_discovery_canonical_id(a.organization_id,a.workspace_id,a.environment_id,'inventory_owner',jsonb_build_array(a.entity_id,a.owner_value)::text) AS owner_id
 FROM public.zasp_inventory_annotations a JOIN public.zasp_inventory_entities i
 ON (i.organization_id,i.workspace_id,i.environment_id,i.id)=(a.organization_id,a.workspace_id,a.environment_id,a.entity_id)
 WHERE a.owner_value<>'';

-- The API checks authorization_kind and authorization_id before presenting
-- these nodes. An asserted owner label is local to its inventory annotation.
CREATE OR REPLACE FUNCTION zasp_graph.provider_node(o text,w text,e text,i text)
RETURNS jsonb LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $node$
 SELECT jsonb_build_object('name',n.name,'kind',n.kind,'provider',n.provider,'source_kind',n.source_kind,
   'authorization_kind',n.auth_kind,'authorization_id',n.auth_id) FROM (
   SELECT s.name,'tool'::text kind,'mcp'::text provider,'gateway_server'::text source_kind,'environment'::text auth_kind,e auth_id
    FROM public.zasp_mcp_gateway_servers s WHERE (s.organization_id,s.workspace_id,s.environment_id,s.id)=(o,w,e,i)
   UNION ALL SELECT t.name,'tool','mcp','gateway_tool','environment',e FROM zasp_graph.mcp_tools t
    WHERE (t.organization_id,t.workspace_id,t.environment_id,t.node_id)=(o,w,e,i)
   UNION ALL SELECT d.tool_name,'tool','mcp','gateway_tool','environment',e FROM public.zasp_gateway_decisions d
    WHERE (d.organization_id,d.workspace_id,d.environment_id,d.graph_tool_id)=(o,w,e,i)
   UNION ALL SELECT 'Gateway caller '||i,'identity','mcp','authenticated_gateway_credential','environment',e FROM public.zasp_gateway_decisions d
    WHERE (d.organization_id,d.workspace_id,d.environment_id,d.graph_caller_id)=(o,w,e,i) AND d.bound_session_id IS NULL
   UNION ALL SELECT r.record_id,'asset','aws',r.action_key,'security_agent_run',r.run_id FROM zasp_graph.aws_readbacks r
    WHERE (r.organization_id,r.workspace_id,r.environment_id,r.to_id)=(o,w,e,i) AND r.synthetic
    AND zasp_authorization80.allowed(o,w,e,'security_agent_run',r.run_id)
   UNION ALL SELECT a.owner_value,'identity','zasp','ownership_annotation',a.product_kind,a.entity_id FROM zasp_graph.owners a
    WHERE (a.organization_id,a.workspace_id,a.environment_id,a.owner_id)=(o,w,e,i)
  ) n LIMIT 1
$node$;

CREATE OR REPLACE FUNCTION zasp_graph.all_relationships(o text,w text,e text,root_id text,direction text)
RETURNS TABLE(id text,from_id text,to_id text,kind text,provider text,integration_id text,record_id text,
 authority_scope text,evidence_kind text,operation text,state text,observed_at timestamptz,checked_at timestamptz,coverage text,history jsonb)
LANGUAGE sql STABLE SET search_path=pg_catalog,public AS $relationships$
 WITH inventory AS MATERIALIZED (SELECT * FROM zasp_graph.relationships(o,w,e,root_id,direction)),
 -- A verified IAM readback is another observation of the same attachment.
 -- Match both endpoints and their source connection; no other policy is affected.
 receipts AS (
  SELECT coalesce(g.id,public.zasp_discovery_canonical_id(o,w,e,'aws_relationship',
   jsonb_build_array(r.integration_id,r.kind,r.authority_scope,r.record_id)::text)) AS id,
   r.from_id,r.to_id,r.kind,'aws'::text provider,r.integration_id,r.record_id,r.authority_scope,'configured'::text evidence_kind,
   r.operation,r.state,r.completed_at AS observed_at,'complete'::text coverage,
   jsonb_strip_nulls(jsonb_build_object('source',r.source,'origin','zasp_run','run_id',r.run_id,'approval_id',r.approval_id,'actor',r.approver_id,
     'prior_state',r.prior_state,'prior_record_id',r.prior_record_id,'change',CASE WHEN r.state='removed' THEN 'removed' ELSE 'verified' END)) AS detail
  FROM zasp_graph.aws_readbacks r LEFT JOIN inventory g ON g.provider='aws' AND
   (g.integration_id,g.kind,g.from_id,g.to_id)=(r.integration_id,r.kind,r.from_id,r.to_id)
  WHERE (r.organization_id,r.workspace_id,r.environment_id)=(o,w,e)
   AND (($5 IN ('outgoing','both') AND r.from_id=root_id) OR ($5 IN ('incoming','both') AND r.to_id=root_id))
   AND zasp_authorization80.allowed(o,w,e,'security_agent_run',r.run_id)
 ), gateway AS (
  SELECT d.id,d.graph_caller_id,d.graph_tool_id,
    CASE WHEN d.direction='response' THEN 'destination_'||d.destination_result
     WHEN d.decision='block' THEN 'denied_at_gateway' ELSE 'permitted_at_gateway' END AS kind,
    concat_ws(' / ',coalesce(d.bound_session_id,d.graph_caller_id),d.server_id,d.graph_route_digest,d.tool_name,
      'gateway caller; upstream principal unobserved') AS scope,
    d.created_at,d.direction
  FROM public.zasp_gateway_decisions d WHERE (d.organization_id,d.workspace_id,d.environment_id)=(o,w,e)
   AND d.graph_tool_id IS NOT NULL AND d.graph_caller_id IS NOT NULL
   AND (d.direction='request' OR d.destination_result IS NOT NULL)
   AND (($5 IN ('outgoing','both') AND d.graph_caller_id=root_id) OR ($5 IN ('incoming','both') AND d.graph_tool_id=root_id))
 ), facts AS (
  SELECT * FROM receipts
  UNION ALL SELECT public.zasp_discovery_canonical_id(o,w,e,'mcp_relationship',jsonb_build_array(g.graph_caller_id,g.graph_tool_id,g.scope,g.kind)::text),
   g.graph_caller_id,g.graph_tool_id,g.kind,'mcp',NULL,g.id,g.scope,
   CASE WHEN g.direction='request' THEN 'gateway_decision' ELSE 'destination_result' END,'tools/call','present',g.created_at,'single_call',
   jsonb_build_object('source',CASE WHEN g.direction='request' THEN 'MCP gateway request decision' ELSE 'MCP upstream tools/call result' END,'change','observed')
  FROM gateway g
  UNION ALL SELECT public.zasp_discovery_canonical_id(o,w,e,'mcp_listing',t.node_id),t.server_id,t.node_id,'lists_tool','mcp',NULL,coalesce(t.graph_listing_id,t.tool_id),
   concat_ws(' / ',coalesce(t.graph_listing_caller,'caller unrecorded'),t.server_id,t.route_digest,t.name),'inventory','tools/list','present',t.last_seen_at,'listed_tool',
   jsonb_build_object('source','MCP upstream tools/list','change','listed')
  FROM zasp_graph.mcp_tools t WHERE (t.organization_id,t.workspace_id,t.environment_id)=(o,w,e)
   AND (($5 IN ('outgoing','both') AND t.server_id=root_id) OR ($5 IN ('incoming','both') AND t.node_id=root_id))
  UNION ALL SELECT public.zasp_discovery_canonical_id(o,w,e,'ownership',a.owner_id),a.entity_id,a.owner_id,'owned_by','zasp',NULL,
   coalesce(audit.audit_id,a.entity_id||'/ownership/'||a.version),a.entity_id,'inventory','inventory owner annotation','present',a.updated_at,'recorded_annotation',
   jsonb_strip_nulls(jsonb_build_object('source','Zasp inventory annotation v'||a.version,'change','recorded','actor',audit.principal_id))
  FROM zasp_graph.owners a LEFT JOIN public.zasp_workflow_audit audit ON
   (audit.organization_id,audit.workspace_id,audit.environment_id,audit.resource_kind,audit.resource_id,audit.resource_version,audit.operation)=
   (a.organization_id,a.workspace_id,a.environment_id,a.product_kind,a.entity_id,a.version,'updateAgent')
  WHERE (a.organization_id,a.workspace_id,a.environment_id)=(o,w,e)
   AND (($5 IN ('outgoing','both') AND a.entity_id=root_id) OR ($5 IN ('incoming','both') AND a.owner_id=root_id))
 ), observations AS (
  SELECT f.id,f.from_id,f.to_id,f.kind,f.provider,f.integration_id,f.record_id,f.authority_scope,f.evidence_kind,f.operation,f.state,
   f.observed_at, f.observed_at AS checked_at, f.coverage, f.detail||jsonb_build_object('state',f.state,'coverage',f.coverage,
    'observed_at',f.observed_at,'record_id',f.record_id,'authority_scope',f.authority_scope,'evidence_kind',f.evidence_kind) AS event
  FROM facts f
  UNION ALL
  SELECT g.id,g.from_id,g.to_id,g.kind,g.provider,g.integration_id,g.record_id,g.authority_scope,g.evidence_kind,g.operation,
   obs->>'state', CASE WHEN obs->>'state'<>'unknown' THEN (obs->>'observed_at')::timestamptz
    WHEN (obs->>'observed_at')::timestamptz=g.checked_at THEN g.observed_at END,
   (obs->>'observed_at')::timestamptz,obs->>'coverage',obs
  FROM inventory g CROSS JOIN LATERAL jsonb_array_elements(g.history) obs WHERE EXISTS(SELECT FROM receipts r WHERE r.id=g.id)
 ), ranked AS (
  SELECT b.*,row_number() OVER(PARTITION BY b.id ORDER BY b.checked_at DESC,b.event::text DESC) AS position,
   max(b.observed_at) OVER(PARTITION BY b.id) AS confirmed_at,
   lag(b.state) OVER(PARTITION BY b.id ORDER BY b.checked_at,b.event::text) AS previous_state
  FROM observations b
 ), histories AS (
  SELECT b.id,jsonb_agg(CASE WHEN b.previous_state='removed' AND b.state='present' THEN b.event||'{"change":"recurrence"}'::jsonb ELSE b.event END
    ORDER BY b.position DESC) FILTER(WHERE b.position<=25) AS history FROM ranked b GROUP BY b.id
 )
 SELECT g.* FROM inventory g WHERE NOT EXISTS(SELECT FROM receipts r WHERE r.id=g.id)
 UNION ALL SELECT b.id,b.from_id,b.to_id,b.kind,b.provider,b.integration_id,b.record_id,b.authority_scope,b.evidence_kind,b.operation,
  b.state,b.confirmed_at,b.checked_at,b.coverage,h.history FROM ranked b JOIN histories h ON b.id=h.id WHERE b.position=1
$relationships$;

ALTER VIEW zasp_graph.mcp_tools OWNER TO zasp_discovery_authority;
ALTER VIEW zasp_graph.aws_readbacks OWNER TO zasp_discovery_authority;
ALTER VIEW zasp_graph.owners OWNER TO zasp_discovery_authority;
REVOKE ALL ON zasp_graph.mcp_tools,zasp_graph.aws_readbacks,zasp_graph.owners FROM PUBLIC;
ALTER FUNCTION zasp_graph.provider_node(text,text,text,text) OWNER TO zasp_discovery_authority;
ALTER FUNCTION zasp_graph.all_relationships(text,text,text,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_graph.provider_node(text,text,text,text),zasp_graph.all_relationships(text,text,text,text,text) FROM PUBLIC;
