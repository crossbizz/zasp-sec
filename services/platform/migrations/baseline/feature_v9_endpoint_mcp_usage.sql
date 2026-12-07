-- Raw receipt digests and a typed, longer-lived call projection share the
-- existing endpoint proof transaction. Neither stores hook input or results.
CREATE TABLE public.zasp_endpoint_mcp_event_digests (
  organization_id text NOT NULL,
  workspace_id text NOT NULL,
  environment_id text NOT NULL,
  device_id text NOT NULL,
  credential_generation bigint NOT NULL,
  event_id text COLLATE "C" NOT NULL,
  digest text NOT NULL,
  observed_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id,workspace_id,environment_id,device_id,credential_generation,event_id)
);
CREATE INDEX zasp_endpoint_mcp_event_expiry ON public.zasp_endpoint_mcp_event_digests (observed_at);

CREATE TABLE public.zasp_endpoint_mcp_calls (
  organization_id text NOT NULL,
  workspace_id text NOT NULL,
  environment_id text NOT NULL,
  device_id text NOT NULL,
  credential_generation bigint NOT NULL,
  call_id text COLLATE "C" NOT NULL,
  client text COLLATE "C" NOT NULL,
  adapter text COLLATE "C" NOT NULL,
  tool text COLLATE "C" NOT NULL,
  source_class text NOT NULL,
  transport text NOT NULL,
  server_alias text,
  pre_at timestamptz,
  pre_outcome text CHECK (pre_outcome IN ('attempted','would_block','blocked')),
  pre_revision bigint,
  post_at timestamptz,
  post_outcome text CHECK (post_outcome IN ('completed','client_error','outcome_unknown')),
  observed_at timestamptz GENERATED ALWAYS AS (greatest(pre_at,post_at)) STORED,
  received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (organization_id,workspace_id,environment_id,device_id,credential_generation,call_id),
  FOREIGN KEY (organization_id,workspace_id,environment_id,device_id)
    REFERENCES public.zasp_endpoint_devices (organization_id,workspace_id,environment_id,id),
  CHECK (pre_at IS NOT NULL OR post_at IS NOT NULL)
);
CREATE INDEX zasp_endpoint_mcp_calls_window ON public.zasp_endpoint_mcp_calls
  (organization_id,workspace_id,environment_id,device_id,observed_at);
CREATE INDEX zasp_endpoint_mcp_calls_device_page ON public.zasp_endpoint_mcp_calls
  (organization_id,workspace_id,environment_id,device_id,received_at DESC,call_id DESC,credential_generation DESC);
CREATE INDEX zasp_endpoint_mcp_calls_expiry ON public.zasp_endpoint_mcp_calls (observed_at);

CREATE TABLE public.zasp_endpoint_mcp_configuration (
  organization_id text NOT NULL,
  workspace_id text NOT NULL,
  environment_id text NOT NULL,
  device_id text NOT NULL,
  credential_generation bigint NOT NULL,
  client text COLLATE "C" NOT NULL,
  adapter text COLLATE "C" NOT NULL,
  tool text COLLATE "C" NOT NULL,
  transport text NOT NULL,
  server_alias text NOT NULL,
  observed_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id,workspace_id,environment_id,device_id,credential_generation,client,adapter,tool,transport,server_alias)
);
CREATE INDEX zasp_endpoint_mcp_configuration_window ON public.zasp_endpoint_mcp_configuration
  (organization_id,workspace_id,environment_id,device_id,observed_at);
CREATE INDEX zasp_endpoint_mcp_configuration_expiry ON public.zasp_endpoint_mcp_configuration (observed_at);

-- A conflict persists its scoped request identity without recording contents.
CREATE TABLE public.zasp_endpoint_mcp_rejections (
  organization_id text NOT NULL,
  workspace_id text NOT NULL,
  environment_id text NOT NULL,
  device_id text NOT NULL,
  credential_generation bigint NOT NULL,
  nonce text NOT NULL,
  rejected_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (organization_id,workspace_id,environment_id,device_id,credential_generation,nonce)
);
CREATE INDEX zasp_endpoint_mcp_rejections_expiry ON public.zasp_endpoint_mcp_rejections (rejected_at);

CREATE TABLE public.zasp_endpoint_mcp_health (
  organization_id text NOT NULL,
  workspace_id text NOT NULL,
  environment_id text NOT NULL,
  device_id text NOT NULL,
  credential_generation bigint NOT NULL,
  client text NOT NULL,
  adapter text NOT NULL,
  client_status text NOT NULL,
  bundle_revision bigint NOT NULL,
  queued_events integer NOT NULL,
  dropped_events bigint NOT NULL,
  reported_at timestamptz NOT NULL,
  PRIMARY KEY (organization_id,workspace_id,environment_id,device_id)
);

DO $mcp_tables$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['zasp_endpoint_mcp_event_digests','zasp_endpoint_mcp_calls','zasp_endpoint_mcp_configuration','zasp_endpoint_mcp_rejections','zasp_endpoint_mcp_health'] LOOP
    EXECUTE format('ALTER TABLE public.%I OWNER TO zasp_discovery_authority',t);
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',t);
    EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY',t);
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC',t);
    EXECUTE format('CREATE POLICY endpoint_mcp_authority ON public.%I TO zasp_discovery_authority USING (true) WITH CHECK (true)',t);
  END LOOP;
END $mcp_tables$;

CREATE FUNCTION zasp_authorization80.endpoint_mcp_ingest(o text,w text,e text,dev text,gen bigint,events jsonb)
RETURNS boolean LANGUAGE plpgsql SET search_path=pg_catalog AS $mcp_ingest$
DECLARE
  item jsonb;
  event jsonb;
  stage text;
  observed timestamptz;
  revision bigint;
  event_key text;
  call_key text;
  prior_digest text;
  bound jsonb:=jsonb_build_object('organization_id',o,'workspace_id',w,'environment_id',e,'device_id',dev,'credential_generation',gen);
BEGIN
  IF jsonb_typeof(events) IS DISTINCT FROM 'array' OR jsonb_array_length(events) NOT BETWEEN 1 AND 16 THEN RAISE invalid_parameter_value; END IF;
  FOR item IN SELECT value FROM jsonb_array_elements(events) LOOP
    event:=item->'event';
    IF NOT coalesce(jsonb_typeof(item)='object' AND item-ARRAY['event','digest','size']='{}'::jsonb
      AND item->>'digest'~'^[0-9a-f]{64}$' AND (item->>'size')::integer BETWEEN 1 AND 4096
      AND jsonb_typeof(event)='object' AND octet_length(event::text)<=4096
      AND event-ARRAY['audience','binding','client','adapter','event_id','call_id','tool_name','server_alias','source_class','transport','stage','observed_at','outcome','bundle_revision']='{}'::jsonb
      AND event->>'audience'='zasp.endpoint-mcp-usage.v1' AND event->'binding'=bound
      AND event->>'event_id'~'^[0-9a-f]{64}$' AND event->>'tool_name'~'^mcp__[A-Za-z0-9_-]{1,64}__[A-Za-z0-9_-]{1,80}$'
      AND event->>'client'='claude_code' AND event->>'adapter' IN ('macos_claude_mcp','windows_claude_mcp','linux_claude_mcp_simulation')
      AND event->>'source_class' IN ('unknown','client_reported','configured')
      AND event->>'transport' IN ('unknown','stdio','streamable_http','sse')
      AND (NOT event?'server_alias' OR event->>'server_alias'~'^[A-Za-z0-9_-]{1,64}$')
      AND (event->>'source_class'<>'unknown' OR (event->>'transport'='unknown' AND NOT event?'server_alias'))
      AND (NOT event?'bundle_revision' OR (jsonb_typeof(event->'bundle_revision')='number' AND event->>'bundle_revision'~'^[0-9]{1,16}$'))
      AND jsonb_typeof(event->'observed_at')='string'
      AND (event->>'observed_at')::timestamptz BETWEEN clock_timestamp()-interval '7 days' AND clock_timestamp()+interval '30 seconds',false)
    THEN RAISE invalid_parameter_value; END IF;

    stage:=event->>'stage';
    observed:=(event->>'observed_at')::timestamptz;
    revision:=coalesce((event->>'bundle_revision')::bigint,0);
    event_key:=event->>'event_id';
    call_key:=event->>'call_id';
    IF NOT coalesce(
      (stage='configured' AND event->>'source_class'='configured' AND call_key IS NULL AND NOT event?'outcome' AND revision=0)
      OR (stage IN ('pre','post') AND event->>'source_class'<>'configured' AND call_key~'^[0-9a-f]{64}$'
        AND event_key=encode(sha256(convert_to('zasp.endpoint-mcp-stage.v1','UTF8')||decode('00','hex')||
          convert_to(call_key,'UTF8')||decode('00','hex')||convert_to(stage,'UTF8')),'hex')
        AND ((stage='pre' AND revision BETWEEN 0 AND 9007199254740992
          AND (event->>'outcome'='attempted' OR (event->>'outcome' IN ('would_block','blocked') AND revision>0)))
          OR (stage='post' AND revision=0 AND event->>'outcome' IN ('completed','client_error','outcome_unknown')))),false)
    THEN RAISE invalid_parameter_value; END IF;

    -- The parent holds the matching endpoint row lock, so each device's
    -- dedup check, evidence update and delivery receipt are serialized.
    SELECT d.digest INTO prior_digest FROM public.zasp_endpoint_mcp_event_digests d
      WHERE (d.organization_id,d.workspace_id,d.environment_id,d.device_id,d.credential_generation,d.event_id)=(o,w,e,dev,gen,event_key);
    IF FOUND THEN
      IF prior_digest<>item->>'digest' THEN RAISE SQLSTATE 'ZC001'; END IF;
      CONTINUE;
    END IF;
    INSERT INTO public.zasp_endpoint_mcp_event_digests
      VALUES (o,w,e,dev,gen,event_key,item->>'digest',observed);

    IF stage='configured' THEN
      INSERT INTO public.zasp_endpoint_mcp_configuration AS prior
        VALUES (o,w,e,dev,gen,event->>'client',event->>'adapter',event->>'tool_name',event->>'transport',coalesce(event->>'server_alias',''),observed)
      ON CONFLICT (organization_id,workspace_id,environment_id,device_id,credential_generation,client,adapter,tool,transport,server_alias)
      DO UPDATE SET observed_at=greatest(prior.observed_at,excluded.observed_at);
      CONTINUE;
    END IF;

    INSERT INTO public.zasp_endpoint_mcp_calls AS prior
      (organization_id,workspace_id,environment_id,device_id,credential_generation,call_id,client,adapter,tool,
       source_class,transport,server_alias,pre_at,pre_outcome,pre_revision,post_at,post_outcome)
    VALUES (o,w,e,dev,gen,call_key,event->>'client',event->>'adapter',event->>'tool_name',
      event->>'source_class',event->>'transport',event->>'server_alias',
      CASE WHEN stage='pre' THEN observed END,
      CASE WHEN stage='pre' THEN event->>'outcome' END,
      CASE WHEN stage='pre' THEN revision END,
      CASE WHEN stage='post' THEN observed END,
      CASE WHEN stage='post' THEN event->>'outcome' END)
    ON CONFLICT (organization_id,workspace_id,environment_id,device_id,credential_generation,call_id)
    DO UPDATE SET pre_at=coalesce(prior.pre_at,excluded.pre_at),pre_outcome=coalesce(prior.pre_outcome,excluded.pre_outcome),
      pre_revision=coalesce(prior.pre_revision,excluded.pre_revision),post_at=coalesce(prior.post_at,excluded.post_at),
      post_outcome=coalesce(prior.post_outcome,excluded.post_outcome),
      source_class=coalesce(nullif(prior.source_class,'unknown'),excluded.source_class),
      transport=coalesce(nullif(prior.transport,'unknown'),excluded.transport),
      server_alias=coalesce(prior.server_alias,excluded.server_alias)
    WHERE (prior.client,prior.adapter,prior.tool)=(excluded.client,excluded.adapter,excluded.tool)
      AND (prior.pre_at IS NULL OR excluded.pre_at IS NULL)
      AND (prior.post_at IS NULL OR excluded.post_at IS NULL)
      AND (prior.server_alias IS NULL OR excluded.server_alias IS NULL OR prior.server_alias=excluded.server_alias)
      AND (prior.transport='unknown' OR excluded.transport='unknown' OR prior.transport=excluded.transport)
      AND NOT coalesce(coalesce(prior.pre_outcome,excluded.pre_outcome)='blocked'
        AND coalesce(prior.post_outcome,excluded.post_outcome) IN ('completed','client_error'),false);
    IF NOT FOUND THEN RAISE SQLSTATE 'ZC001'; END IF;
  END LOOP;
  RETURN true;
EXCEPTION WHEN SQLSTATE 'ZC001' THEN
  RETURN false;
END $mcp_ingest$;
ALTER FUNCTION zasp_authorization80.endpoint_mcp_ingest(text,text,text,text,bigint,jsonb) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.endpoint_mcp_ingest(text,text,text,text,bigint,jsonb) FROM PUBLIC;

-- Extend the existing request proof, active-device binding and replay ledger
-- with one operation. Previous operations retain their validated code paths.
DO $mcp_transport$
DECLARE
  source text:=pg_get_functiondef('zasp_authorization80.endpoint_machine(text,text,text,text,text,text,bigint,text,jsonb)'::regprocedure);
  updated text;
  operation_anchor constant text:=$anchor$'recordEndpointInventory','recordEndpointObservations') THEN$anchor$;
  size_anchor constant text:=$anchor$octet_length(q::text)>(CASE WHEN op='recordEndpointInventory' THEN 98304 ELSE 65536 END)$anchor$;
  action_anchor constant text:=$anchor$ WHEN 'recordEndpointObservations' THEN$anchor$;
BEGIN
  updated:=replace(source,operation_anchor,$replacement$'recordEndpointInventory','recordEndpointObservations','recordEndpointMCPEvents','recordEndpointMCPHealth') THEN$replacement$);
  IF updated=source THEN RAISE EXCEPTION 'MCP event operation anchor unavailable'; END IF;
  source:=updated;
  updated:=replace(source,size_anchor,$replacement$octet_length(q::text)>(CASE WHEN op IN ('recordEndpointInventory','recordEndpointMCPEvents') THEN 98304 ELSE 65536 END)
    OR (op='recordEndpointMCPEvents' AND NOT coalesce((q->>'body_bytes')::integer BETWEEN 1 AND 98304,false))$replacement$);
  IF updated=source THEN RAISE EXCEPTION 'MCP event size anchor unavailable'; END IF;
  source:=updated;
  updated:=replace(source,action_anchor,$replacement$ WHEN 'recordEndpointMCPEvents' THEN
  IF NOT zasp_authorization80.endpoint_mcp_ingest(o,w,e,target_id,gen,v) THEN
    INSERT INTO public.zasp_endpoint_mcp_rejections (organization_id,workspace_id,environment_id,device_id,credential_generation,nonce)
      VALUES (o,w,e,target_id,gen,q->>'nonce') ON CONFLICT DO NOTHING;
    response_value:='"conflict"'::jsonb;
  END IF;
 WHEN 'recordEndpointMCPHealth' THEN
  IF NOT coalesce(jsonb_typeof(v)='object'
    AND v-ARRAY['client','adapter','client_status','bundle_revision','queued_events','dropped_events']='{}'::jsonb
    AND v->>'client'='claude_code' AND v->>'adapter' IN ('macos_claude_mcp','windows_claude_mcp','linux_claude_mcp_simulation')
    AND v->>'client_status' IN ('client_pending','active','unsupported','degraded','policy_expired')
    AND jsonb_typeof(v->'bundle_revision')='number' AND (v->>'bundle_revision')::bigint BETWEEN 0 AND 9007199254740992
    AND jsonb_typeof(v->'queued_events')='number' AND (v->>'queued_events')::integer BETWEEN 0 AND 256
    AND jsonb_typeof(v->'dropped_events')='number' AND (v->>'dropped_events')::bigint BETWEEN 0 AND 9007199254740992,false)
  THEN RAISE invalid_parameter_value; END IF;
  INSERT INTO public.zasp_endpoint_mcp_health AS prior
    VALUES (o,w,e,target_id,gen,v->>'client',v->>'adapter',v->>'client_status',(v->>'bundle_revision')::bigint,
      (v->>'queued_events')::integer,(v->>'dropped_events')::bigint,clock_timestamp())
    ON CONFLICT (organization_id,workspace_id,environment_id,device_id) DO UPDATE SET
      credential_generation=excluded.credential_generation,client=excluded.client,adapter=excluded.adapter,
      client_status=excluded.client_status,bundle_revision=excluded.bundle_revision,queued_events=excluded.queued_events,
      dropped_events=CASE WHEN prior.credential_generation=excluded.credential_generation
        THEN greatest(prior.dropped_events,excluded.dropped_events) ELSE excluded.dropped_events END,reported_at=excluded.reported_at;
$replacement$||action_anchor);
  IF updated=source THEN RAISE EXCEPTION 'MCP event storage anchor unavailable'; END IF;
  EXECUTE updated;
END $mcp_transport$;

CREATE FUNCTION zasp_authorization80.endpoint_mcp_usage(o text,w text,e text,a text,op text,dev text,after_value text,lim integer,days integer,cohort_filter text,adapter_filter text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $mcp_usage$
DECLARE
  proof jsonb;
  reply jsonb;
  selected_cohort text;
  cursor_scope text;
  cursor_key text;
  after_time timestamptz;
  after_call text;
  after_generation bigint;
  window_start timestamptz:=statement_timestamp()-make_interval(days=>days);
BEGIN
  IF op IS NULL OR op NOT IN ('listEndpointMCPUsage','getEndpointMCPDeviceUsage') THEN RAISE insufficient_privilege; END IF;
  proof:=zasp_authorization80.product_request(o,w,e,a,op,'view','environment',e,false,true,false,false);
  IF NOT coalesce(lim BETWEEN 1 AND 100 AND days BETWEEN 1 AND CASE WHEN op='listEndpointMCPUsage' THEN 90 ELSE 30 END
    AND after_value IS NOT NULL AND (cohort_filter='' OR cohort_filter~'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')
    AND adapter_filter IN ('','macos_claude_mcp','windows_claude_mcp','linux_claude_mcp_simulation'),false) THEN RAISE invalid_parameter_value; END IF;
  cursor_scope:=encode(sha256(convert_to(concat_ws(chr(31),o,w,e,op,dev,days,cohort_filter,adapter_filter),'UTF8')),'hex');
  IF after_value<>'' AND left(after_value,65)<>cursor_scope||':' THEN RAISE invalid_parameter_value; END IF;
  cursor_key:=substring(after_value FROM 66);

  IF op='listEndpointMCPUsage' THEN
    IF dev IS DISTINCT FROM '' OR proof#>>'{path_parameters,id}' IS NOT NULL THEN RAISE insufficient_privilege; END IF;
    IF cursor_key<>'' AND cursor_key!~'^[0-9a-f]{64}$' THEN RAISE invalid_parameter_value; END IF;
    -- First resolve the scoped device set, then read each device's indexed
    -- window. Keep the lateral boundary even before fresh-install statistics
    -- are available so an empty catalog estimate cannot choose a cross scan.
    WITH devices AS MATERIALIZED (
      SELECT d.id,d.cohort,d.generation,d.state,d.last_seen FROM public.zasp_endpoint_devices d
      WHERE (d.organization_id,d.workspace_id,d.environment_id)=(o,w,e)
        AND (cohort_filter='' OR d.cohort=cohort_filter)
    ), scoped AS (
      SELECT d.cohort,c.client,c.adapter,c.tool,c.device_id,c.observed_at,c.source_class,c.transport,c.server_alias,c.pre_at,
        c.pre_outcome,c.post_outcome,false AS configured,
        (c.pre_outcome IN ('attempted','would_block') AND c.post_at>=c.pre_at AND c.post_outcome IN ('completed','client_error')) IS TRUE AS usable
      FROM devices d CROSS JOIN LATERAL (
        SELECT c.* FROM public.zasp_endpoint_mcp_calls c
        WHERE (c.organization_id,c.workspace_id,c.environment_id,c.device_id)=(o,w,e,d.id)
          AND c.observed_at>=window_start AND (adapter_filter='' OR c.adapter=adapter_filter)
        OFFSET 0
      ) c
      UNION ALL
      SELECT d.cohort,s.client,s.adapter,s.tool,s.device_id,s.observed_at,'configured',s.transport,nullif(s.server_alias,''),NULL,
        NULL,NULL,true,false
      FROM devices d CROSS JOIN LATERAL (
        SELECT s.* FROM public.zasp_endpoint_mcp_configuration s
        WHERE (s.organization_id,s.workspace_id,s.environment_id,s.device_id,s.credential_generation)=(o,w,e,d.id,d.generation)
          AND s.observed_at>=greatest(window_start,statement_timestamp()-interval '30 days') AND d.state='active'
          AND (adapter_filter='' OR s.adapter=adapter_filter)
        OFFSET 0
      ) s
    ), counts AS (
      SELECT encode(sha256(convert_to(concat_ws(chr(31),o,w,e,cohort,client,adapter,tool),'UTF8')),'hex') COLLATE "C" AS selector_id,
        cohort,client,adapter,tool,count(pre_at) AS attempts,
        count(*) FILTER (WHERE configured) AS configured,
        count(*) FILTER (WHERE usable) AS used,
        count(*) FILTER (WHERE usable AND post_outcome='completed') AS succeeded,
        count(*) FILTER (WHERE usable AND post_outcome='client_error') AS failed,
        count(*) FILTER (WHERE NOT configured AND NOT usable AND pre_outcome IS DISTINCT FROM 'blocked') AS unknown,
        count(*) FILTER (WHERE pre_outcome='blocked') AS denied,
        count(*) FILTER (WHERE pre_outcome='would_block') AS would_block,
        count(DISTINCT device_id) AS device_count,
        (array_agg(DISTINCT device_id ORDER BY device_id))[1:12] AS device_ids,
        array_agg(DISTINCT source_class ORDER BY source_class) AS source_classes,
        array_agg(DISTINCT transport ORDER BY transport) AS transports,
        coalesce((array_agg(DISTINCT server_alias ORDER BY server_alias) FILTER (WHERE server_alias IS NOT NULL))[1:12],ARRAY[]::text[]) AS server_aliases,
        max(observed_at) AS last_observed_at
      FROM scoped GROUP BY cohort,client,adapter,tool
    ), groups AS (
      SELECT * FROM counts WHERE selector_id>cursor_key COLLATE "C" ORDER BY selector_id LIMIT lim+1
    ), page AS (
      SELECT groups.*,row_number() OVER (ORDER BY selector_id) AS n FROM groups
    )
    SELECT jsonb_build_object('items',coalesce(jsonb_agg(to_jsonb(page)-'n'||jsonb_build_object('origin_scope','all_matching_aliases') ORDER BY selector_id) FILTER (WHERE n<=lim),'[]'::jsonb),
      'next_after',CASE WHEN max(n)>lim THEN cursor_scope||':'||max(selector_id) FILTER (WHERE n=lim) END,
      'coverage',(SELECT jsonb_build_object(
        'expected',count(*),'online',count(*) FILTER (WHERE d.state='active' AND greatest(h.reported_at,d.last_seen)>=statement_timestamp()-interval '15 minutes'),
        'stale',count(*) FILTER (WHERE d.state='active' AND (greatest(h.reported_at,d.last_seen) IS NULL OR greatest(h.reported_at,d.last_seen)<statement_timestamp()-interval '15 minutes')),
        'active',count(*) FILTER (WHERE d.state='active' AND h.client_status='active' AND h.reported_at>=statement_timestamp()-interval '15 minutes'),
        'client_pending',count(*) FILTER (WHERE h.client_status IS NULL OR h.client_status='client_pending'),
        'unsupported',count(*) FILTER (WHERE h.client_status='unsupported'),
        'degraded',count(*) FILTER (WHERE h.client_status IN ('degraded','policy_expired')),
        'queued_events',coalesce(sum(h.queued_events),0),'dropped_receipts',coalesce(sum(h.dropped_events),0))
        FROM devices d LEFT JOIN public.zasp_endpoint_mcp_health h
          ON (h.organization_id,h.workspace_id,h.environment_id,h.device_id,h.credential_generation)=(o,w,e,d.id,d.generation)
        WHERE d.state<>'retired' AND (adapter_filter='' OR h.adapter IS NULL OR h.adapter=adapter_filter))) INTO reply FROM page;
    RETURN reply;
  END IF;

  IF proof#>>'{path_parameters,id}' IS DISTINCT FROM dev OR NOT coalesce(public.zasp_valid_product_id(dev),false)
    OR cohort_filter<>'' OR adapter_filter<>'' THEN RAISE insufficient_privilege; END IF;
  SELECT d.cohort INTO selected_cohort FROM public.zasp_endpoint_devices d WHERE (d.organization_id,d.workspace_id,d.environment_id,d.id)=(o,w,e,dev);
  IF NOT FOUND THEN RETURN 'null'::jsonb; END IF;
  IF cursor_key<>'' THEN
    IF cursor_key!~'^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z:[0-9a-f]{64}:[1-9][0-9]{0,15}$' THEN RAISE invalid_parameter_value; END IF;
    after_time:=left(cursor_key,27)::timestamptz;
    after_call:=substring(cursor_key FROM 29 FOR 64);
    after_generation:=substring(cursor_key FROM 94)::bigint;
  END IF;
  WITH candidates AS (
    SELECT c.*,(c.pre_outcome IN ('attempted','would_block') AND c.post_at>=c.pre_at AND c.post_outcome IN ('completed','client_error')) IS TRUE AS usable
    FROM public.zasp_endpoint_mcp_calls c WHERE (c.organization_id,c.workspace_id,c.environment_id,c.device_id)=(o,w,e,dev)
      AND c.observed_at>=window_start
      AND (cursor_key='' OR (c.received_at,c.call_id,c.credential_generation)<(after_time,after_call COLLATE "C",after_generation))
    ORDER BY c.received_at DESC,c.call_id DESC,c.credential_generation DESC LIMIT lim+1
  ), page AS (
    SELECT c.*,row_number() OVER (ORDER BY c.received_at DESC,c.call_id DESC,c.credential_generation DESC) AS n FROM candidates c
  )
  SELECT jsonb_build_object('device_id',dev,'cohort',selected_cohort,
    'items',coalesce(jsonb_agg(jsonb_build_object('call_id',call_id,'credential_generation',credential_generation,
      'client',client,'tool',tool,'adapter',adapter,'attempted_at',pre_at,'completed_at',CASE WHEN usable THEN post_at END,
      'outcome',CASE WHEN usable AND post_outcome='completed' THEN 'succeeded' WHEN usable THEN 'failed' ELSE 'unknown' END,
      'verdict',CASE pre_outcome WHEN 'attempted' THEN 'continue' WHEN 'would_block' THEN 'would_block' WHEN 'blocked' THEN 'deny' ELSE 'unknown' END,
      'policy_revision',coalesce(pre_revision,0),'destination_effect','unknown','source_class',source_class,
      'transport',transport,'server_alias',server_alias) ORDER BY n) FILTER (WHERE n<=lim),'[]'::jsonb),
    'next_after',CASE WHEN max(n)>lim THEN cursor_scope||':'||max(to_char(received_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"')||':'||call_id||':'||credential_generation) FILTER (WHERE n=lim) END,
    'mcp_policy',zasp_authorization80.mcp_policy_device_status(o,w,e,dev),
    'health',(SELECT jsonb_build_object('client',h.client,'adapter',h.adapter,'client_status',h.client_status,
      'bundle_revision',h.bundle_revision,'queued_events',h.queued_events,'dropped_events',h.dropped_events,'reported_at',h.reported_at)
        FROM public.zasp_endpoint_mcp_health h JOIN public.zasp_endpoint_devices d
          ON (h.organization_id,h.workspace_id,h.environment_id,h.device_id,h.credential_generation)=(d.organization_id,d.workspace_id,d.environment_id,d.id,d.generation)
        WHERE (h.organization_id,h.workspace_id,h.environment_id,h.device_id)=(o,w,e,dev))) INTO reply FROM page;
  RETURN reply;
END $mcp_usage$;
ALTER FUNCTION zasp_authorization80.endpoint_mcp_usage(text,text,text,text,text,text,text,integer,integer,text,text) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION zasp_authorization80.endpoint_mcp_usage(text,text,text,text,text,text,text,integer,integer,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION zasp_authorization80.endpoint_mcp_usage(text,text,text,text,text,text,text,integer,integer,text,text) TO zasp_discovery_api;

-- The established scheduler calls this bounded maintenance operation. Keeping
-- receipts for 30 days covers every admissible 7-day retry before aggregation
-- ages call projections at 90 days.
CREATE FUNCTION public.zasp_endpoint_mcp_retention(limit_value integer)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $mcp_retention$
DECLARE
  removed integer:=0;
  affected integer;
BEGIN
  IF limit_value IS NULL OR limit_value NOT BETWEEN 1 AND 1000 THEN RAISE invalid_parameter_value; END IF;
  DELETE FROM public.zasp_endpoint_mcp_event_digests d WHERE d.ctid IN (
    SELECT ctid FROM public.zasp_endpoint_mcp_event_digests
    WHERE observed_at<statement_timestamp()-interval '30 days'
    ORDER BY observed_at LIMIT limit_value FOR UPDATE SKIP LOCKED);
  GET DIAGNOSTICS affected=ROW_COUNT;
  removed:=removed+affected;
  DELETE FROM public.zasp_endpoint_mcp_configuration c WHERE c.ctid IN (
    SELECT ctid FROM public.zasp_endpoint_mcp_configuration
    WHERE observed_at<statement_timestamp()-interval '30 days'
    ORDER BY observed_at LIMIT (limit_value-removed) FOR UPDATE SKIP LOCKED);
  GET DIAGNOSTICS affected=ROW_COUNT;
  removed:=removed+affected;
  DELETE FROM public.zasp_endpoint_mcp_rejections r WHERE r.ctid IN (
    SELECT ctid FROM public.zasp_endpoint_mcp_rejections
    WHERE rejected_at<statement_timestamp()-interval '30 days'
    ORDER BY rejected_at LIMIT (limit_value-removed) FOR UPDATE SKIP LOCKED);
  GET DIAGNOSTICS affected=ROW_COUNT;
  removed:=removed+affected;
  DELETE FROM public.zasp_endpoint_mcp_calls c WHERE c.ctid IN (
    SELECT ctid FROM public.zasp_endpoint_mcp_calls
    WHERE observed_at<statement_timestamp()-interval '90 days'
    ORDER BY observed_at LIMIT (limit_value-removed) FOR UPDATE SKIP LOCKED);
  GET DIAGNOSTICS affected=ROW_COUNT;
  RETURN removed+affected;
END $mcp_retention$;
ALTER FUNCTION public.zasp_endpoint_mcp_retention(integer) OWNER TO zasp_discovery_authority;
REVOKE ALL ON FUNCTION public.zasp_endpoint_mcp_retention(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.zasp_endpoint_mcp_retention(integer) TO zasp_discovery_scheduler;
