CREATE SCHEMA IF NOT EXISTS zasp_org_plan AUTHORIZATION zasp_discovery_authority;

-- Only organizations present at this migration receive a compatibility grant.
-- On a fresh catalog the INSERT has no rows.
DO $plan_grants$
BEGIN
 IF to_regclass('zasp_org_plan.grants') IS NULL THEN
  CREATE TABLE zasp_org_plan.grants (
   organization_id text NOT NULL REFERENCES public.zasp_organizations(id) ON DELETE CASCADE,
   revision bigint NOT NULL CHECK (revision > 0),
   tier text CHECK (tier IN ('free','startup','enterprise')),
   source text NOT NULL CHECK (source IN ('compatibility','signup','operator')),
   starts_at timestamptz,
   ends_at timestamptz,
   effective_at timestamptz NOT NULL,
   transition_until timestamptz,
   contract_reference text NOT NULL,
   actor text NOT NULL,
   reason text NOT NULL,
   overrides jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(overrides) = 'object'),
   replace_current boolean NOT NULL DEFAULT false,
   start_defaulted boolean NOT NULL DEFAULT false,
   recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
   PRIMARY KEY (organization_id, revision),
   CHECK ((tier IS NULL) = (source = 'compatibility')),
   CHECK (ends_at IS NULL OR ends_at > starts_at),
   CHECK (transition_until IS NULL OR transition_until > ends_at)
  );
  INSERT INTO zasp_org_plan.grants
   (organization_id,revision,source,effective_at,contract_reference,actor,reason)
   SELECT id,1,'compatibility','-infinity','','zasp_operator','Preserve installed organization coverage'
   FROM public.zasp_organizations;
 END IF;
END;
$plan_grants$;
ALTER TABLE zasp_org_plan.grants OWNER TO zasp_operator;

CREATE OR REPLACE FUNCTION zasp_org_plan.lock_organization(o text) RETURNS void
LANGUAGE sql VOLATILE STRICT SET search_path = pg_catalog AS $$
 SELECT pg_advisory_xact_lock(hashtextextended('zasp-org-plan:' || o, 0))
$$;

-- Commercial defaults live in PostgreSQL. The operator and product read from
-- the same catalog used for mutation and worker admission.
CREATE OR REPLACE FUNCTION zasp_org_plan.defaults(plan_tier text)
RETURNS TABLE(discovery_connections integer, workspaces integer, environments integer,
              sync_interval_seconds integer, sync_history_days integer)
LANGUAGE sql IMMUTABLE STRICT SET search_path = pg_catalog AS $$
 SELECT d.connections,d.workspaces,d.environments,d.cadence,d.history
 FROM (VALUES
  ('free',0,1,3,0,0),
  ('startup',5,1,3,86400,30),
  ('enterprise',20,3,9,86400,90)
 ) AS d(tier,connections,workspaces,environments,cadence,history)
 WHERE d.tier = plan_tier
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.overrides_valid(plan_tier text, values_json jsonb) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE SET search_path = pg_catalog AS $$
DECLARE entry record; amount numeric; minimum integer; maximum integer;
BEGIN
 IF values_json IS NULL OR jsonb_typeof(values_json) <> 'object' THEN RETURN false; END IF;
 IF plan_tier <> 'enterprise' THEN RETURN values_json = '{}'::jsonb; END IF;
 FOR entry IN SELECT * FROM jsonb_each(values_json) LOOP
  IF jsonb_typeof(entry.value) <> 'number' OR (entry.value #>> '{}') !~ '^[0-9]+$' THEN RETURN false; END IF;
  amount := (entry.value #>> '{}')::numeric;
  SELECT bounds.low,bounds.high INTO minimum,maximum FROM (VALUES
   ('discovery_connections',20,2147483647),
   ('workspaces',3,2147483647),
   ('environments',9,2147483647),
   ('sync_interval_seconds',300,86400),
   ('sync_history_days',90,3650),
   ('managed_endpoints_capacity',1,2147483647),
   ('hosted_runtime_capacity',1,2147483647),
   ('scheduled_testing_capacity',1,2147483647),
   ('hosted_code_assessment_capacity',1,2147483647),
   ('delivery_enabled',1,1)
  ) AS bounds(key,low,high) WHERE bounds.key = entry.key;
  IF NOT FOUND OR amount NOT BETWEEN minimum AND maximum THEN RETURN false; END IF;
 END LOOP;
 RETURN true;
END
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.capability(enabled boolean, reason text DEFAULT 'plan_required') RETURNS jsonb
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
 SELECT CASE WHEN enabled THEN jsonb_build_object('enabled',true)
             ELSE jsonb_build_object('enabled',false,'reason',reason) END
$$;

-- A recorded allowance is part of the audited contract. Enable new hosted
-- work only when its admission boundary can enforce the contracted scope.
CREATE OR REPLACE FUNCTION zasp_org_plan.workload_capability(legacy boolean, eligible boolean, recorded boolean) RETURNS jsonb
LANGUAGE sql IMMUTABLE SET search_path = pg_catalog AS $$
 SELECT zasp_org_plan.capability(legacy, CASE
  WHEN eligible AND recorded THEN 'release_unavailable'
  WHEN eligible THEN 'scope_not_configured'
  ELSE 'plan_required'
 END)
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.effective(o text)
RETURNS TABLE(tier text, status text, starts_at timestamptz, ends_at timestamptz, discovery_enabled boolean,
              discovery_connections integer, workspaces integer, environments integer,
              sync_interval_seconds integer, sync_history_days integer, historical_discovery_enabled boolean,
              historical_sync_history_days integer, capabilities jsonb)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
 grant_row zasp_org_plan.grants%ROWTYPE;
 history_row zasp_org_plan.grants%ROWTYPE;
 default_limits record;
 history_default integer;
 allowance jsonb := '{}'::jsonb;
 current_time_db timestamptz := clock_timestamp();
 limits_tier text := 'free';
 legacy boolean;
 qualified boolean;
 posture boolean;
 governance boolean;
BEGIN
 SELECT * INTO grant_row FROM zasp_org_plan.grants g
 WHERE g.organization_id = o AND g.effective_at <= current_time_db
 ORDER BY g.revision DESC LIMIT 1;
 IF NOT FOUND THEN
  status := 'missing';
 ELSE
  starts_at := grant_row.starts_at;
  ends_at := grant_row.ends_at;
  IF grant_row.source = 'compatibility' THEN
   status := 'legacy';
  ELSIF ends_at <= current_time_db THEN
   status := 'expired';
  ELSE
   status := 'active';
  END IF;
  IF grant_row.tier IS NOT NULL AND (status = 'active' OR grant_row.transition_until > current_time_db) THEN
   limits_tier := grant_row.tier;
   allowance := grant_row.overrides;
  END IF;
  IF status IN ('active','expired') THEN tier := limits_tier; END IF;
 END IF;

 SELECT * INTO history_row FROM zasp_org_plan.grants g
 WHERE g.organization_id = o AND g.effective_at <= current_time_db
   AND (g.tier IN ('startup','enterprise') OR g.source = 'compatibility')
   AND NOT EXISTS (
    SELECT FROM zasp_org_plan.grants cutover
    WHERE cutover.organization_id = o AND cutover.revision > g.revision
      AND cutover.effective_at <= g.effective_at
   )
 ORDER BY g.revision DESC LIMIT 1;
 historical_discovery_enabled := FOUND;
 SELECT d.sync_history_days INTO history_default FROM zasp_org_plan.defaults(history_row.tier) d;
 historical_sync_history_days := COALESCE((history_row.overrides->>'sync_history_days')::integer,history_default,0);

 legacy := status = 'legacy';
 qualified := limits_tier = 'enterprise';
 discovery_enabled := legacy OR limits_tier IN ('startup','enterprise');
 SELECT * INTO default_limits FROM zasp_org_plan.defaults(limits_tier);
 discovery_connections := CASE WHEN legacy THEN 2147483647 ELSE COALESCE((allowance->>'discovery_connections')::integer,default_limits.discovery_connections) END;
 workspaces := CASE WHEN legacy THEN 2147483647 ELSE COALESCE((allowance->>'workspaces')::integer,default_limits.workspaces) END;
 environments := CASE WHEN legacy THEN 2147483647 ELSE COALESCE((allowance->>'environments')::integer,default_limits.environments) END;
 sync_interval_seconds := COALESCE((allowance->>'sync_interval_seconds')::integer,default_limits.sync_interval_seconds);
 sync_history_days := COALESCE((allowance->>'sync_history_days')::integer,default_limits.sync_history_days);

 posture := discovery_enabled OR historical_discovery_enabled;
 governance := legacy OR qualified OR COALESCE(history_row.tier = 'enterprise' OR history_row.source = 'compatibility', false);
 capabilities := jsonb_build_object(
  'discovery',zasp_org_plan.capability(discovery_enabled),
  'posture',zasp_org_plan.capability(posture),
  'outbound_invitations',zasp_org_plan.capability(discovery_enabled),
  'corporate_sso',zasp_org_plan.capability(false,CASE WHEN legacy OR qualified THEN 'release_unavailable' ELSE 'plan_required' END),
  'generated_evidence_packs',zasp_org_plan.capability(legacy OR qualified),
  'framework_views',zasp_org_plan.capability(governance),
  'audit_views',zasp_org_plan.capability(governance),
  'governance_write',zasp_org_plan.capability(legacy OR qualified),
  'managed_endpoints',zasp_org_plan.workload_capability(legacy,qualified,allowance ? 'managed_endpoints_capacity'),
  'hosted_runtime',zasp_org_plan.workload_capability(legacy,qualified,allowance ? 'hosted_runtime_capacity'),
  'scheduled_testing',zasp_org_plan.workload_capability(legacy,qualified,allowance ? 'scheduled_testing_capacity'),
  'hosted_code_assessment',zasp_org_plan.workload_capability(legacy,qualified,allowance ? 'hosted_code_assessment_capacity'),
  'delivery',zasp_org_plan.capability(legacy OR COALESCE((allowance->>'delivery_enabled')::integer = 1,false),
       CASE WHEN qualified THEN 'scope_not_configured' ELSE 'plan_required' END)
 );
 RETURN NEXT;
END
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.require_capability(o text, capability_name text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE access jsonb;
BEGIN
 PERFORM zasp_org_plan.lock_organization(o);
 SELECT e.capabilities->capability_name INTO access FROM zasp_org_plan.effective(o) e;
 IF access IS NULL OR (access->>'enabled')::boolean IS DISTINCT FROM true THEN
  RAISE EXCEPTION USING ERRCODE = 'ZP001', MESSAGE = 'organization plan does not grant this capability',
    DETAIL = COALESCE(access->>'reason','plan_required');
 END IF;
END
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.connection_usage(o text)
RETURNS TABLE(active_connections bigint, reserved_connections bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
 SELECT count(*) FILTER (WHERE i.state IN ('active','degraded')),
        count(*) FILTER (WHERE i.state IN ('pending','authorizing'))
 FROM public.zasp_integrations i WHERE i.organization_id = o
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.snapshot(o text) RETURNS jsonb
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
 SELECT jsonb_build_object(
  'organization_id',o,'tier',e.tier,'status',e.status,
  'starts_at',e.starts_at,'ends_at',e.ends_at,
  'limits',jsonb_build_object('discovery_connections',e.discovery_connections,'workspaces',e.workspaces,
    'environments',e.environments,'sync_interval_seconds',e.sync_interval_seconds,'sync_history_days',e.sync_history_days),
  'usage',jsonb_build_object('active_connections',u.active_connections,'reserved_connections',u.reserved_connections,
    'workspaces',(SELECT count(*) FROM public.zasp_workspaces w WHERE w.organization_id = o),
    'environments',(SELECT count(*) FROM public.zasp_environments n WHERE n.organization_id = o)),
  'capabilities',e.capabilities - ARRAY['delivery','governance_write'])
 FROM zasp_org_plan.effective(o) e CROSS JOIN zasp_org_plan.connection_usage(o) u
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.read_authorized(o text, w text, e text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
 IF NOT COALESCE(public.zasp_discovery_principal_ready('zasp_discovery_api'),false) THEN
  RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'plan reads require the API service principal';
 END IF;
 PERFORM zasp_authorization80.require_read(o,w,e,ARRAY['getOrganizationPlan'],'view',true);
 IF NOT COALESCE(zasp_authorization80.allowed(o,w,e,'organization',o),false) THEN
  RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'current organization authorization required';
 END IF;
 PERFORM zasp_org_plan.lock_organization(o);
 IF NOT EXISTS (SELECT FROM public.zasp_organizations org WHERE org.id = o) THEN
  RAISE EXCEPTION USING ERRCODE = 'P0002', MESSAGE = 'organization missing';
 END IF;
 RETURN zasp_org_plan.snapshot(o);
END
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.initialize_free(o text) RETURNS void
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE applied_at timestamptz := transaction_timestamp();
BEGIN
 PERFORM zasp_org_plan.lock_organization(o);
 INSERT INTO zasp_org_plan.grants
  (organization_id,revision,tier,source,starts_at,effective_at,contract_reference,actor,reason)
  VALUES (o,1,'free','signup',applied_at,applied_at,'','signup','Initial Free organization plan')
  ON CONFLICT (organization_id,revision) DO NOTHING;
END
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.require_operator() RETURNS void
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
 IF session_user <> 'zasp_operator' OR NOT EXISTS (
  SELECT FROM pg_database WHERE datname = current_database() AND datdba = 'zasp_operator'::regrole
 ) THEN
  RAISE EXCEPTION USING ERRCODE = '42501', MESSAGE = 'plan operations require the database operator';
 END IF;
END
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.operator_show(o text) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE latest zasp_org_plan.grants%ROWTYPE;
BEGIN
 PERFORM zasp_org_plan.require_operator();
 IF NOT EXISTS (SELECT FROM public.zasp_organizations org WHERE org.id = o) THEN
  RAISE EXCEPTION USING ERRCODE = 'ZP004', MESSAGE = 'organization does not exist';
 END IF;
 PERFORM zasp_org_plan.lock_organization(o);
 SELECT * INTO latest FROM zasp_org_plan.grants g WHERE g.organization_id = o ORDER BY g.revision DESC LIMIT 1;
 RETURN jsonb_build_object('revision',coalesce(latest.revision,0),'plan',zasp_org_plan.snapshot(o),
   'latest_grant',CASE WHEN latest.revision IS NOT NULL THEN to_jsonb(latest) - 'organization_id' - 'effective_at' - 'start_defaulted' END);
END
$$;

CREATE OR REPLACE FUNCTION zasp_org_plan.operator_set(
 o text, requested_tier text, requested_start timestamptz, requested_end timestamptz,
 requested_reference text, requested_reason text, expected_revision bigint, requested_overrides jsonb,
 replace_open_term boolean, requested_transition_until timestamptz
) RETURNS jsonb
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE latest zasp_org_plan.grants%ROWTYPE; recorded zasp_org_plan.grants%ROWTYPE;
        db_now timestamptz; applied_start timestamptz; applied_effective timestamptz;
BEGIN
 PERFORM zasp_org_plan.require_operator();
 IF NOT COALESCE(
  public.zasp_valid_product_id(o) AND requested_tier IN ('free','startup','enterprise')
  AND (requested_start IS NULL OR isfinite(requested_start))
  AND (requested_tier = 'free' AND requested_end IS NULL AND requested_transition_until IS NULL
       OR requested_tier <> 'free' AND isfinite(requested_start) AND isfinite(requested_end)
       AND requested_end > requested_start AND length(requested_reference) > 0
       AND (requested_transition_until IS NULL OR isfinite(requested_transition_until)
            AND requested_transition_until > requested_end))
  AND length(requested_reference) <= 256 AND requested_reference = btrim(requested_reference) AND requested_reference !~ '[[:cntrl:]]'
  AND length(requested_reason) BETWEEN 1 AND 512 AND requested_reason = btrim(requested_reason) AND requested_reason !~ '[[:cntrl:]]'
  AND expected_revision BETWEEN 0 AND 9223372036854775806 AND replace_open_term IS NOT NULL
  AND zasp_org_plan.overrides_valid(requested_tier,requested_overrides),false)
 THEN
  RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'invalid plan grant';
 END IF;
 PERFORM zasp_org_plan.lock_organization(o);
 db_now := clock_timestamp();
 IF NOT EXISTS (SELECT FROM public.zasp_organizations org WHERE org.id = o) THEN
  RAISE EXCEPTION USING ERRCODE = 'ZP004', MESSAGE = 'organization does not exist';
 END IF;
 SELECT * INTO latest FROM zasp_org_plan.grants g WHERE g.organization_id = o ORDER BY g.revision DESC LIMIT 1;
 IF COALESCE(latest.revision,0) <> expected_revision THEN
  IF latest.revision = expected_revision + 1 AND latest.source = 'operator'
     AND latest.tier = requested_tier AND (requested_start IS NULL) = latest.start_defaulted
     AND (latest.start_defaulted OR latest.starts_at = requested_start)
     AND latest.ends_at IS NOT DISTINCT FROM requested_end AND latest.transition_until IS NOT DISTINCT FROM requested_transition_until
     AND latest.contract_reference = requested_reference AND latest.reason = requested_reason
     AND latest.overrides = requested_overrides AND latest.replace_current = replace_open_term THEN
   RETURN to_jsonb(latest) - 'effective_at' - 'start_defaulted';
  END IF;
  RAISE EXCEPTION USING ERRCODE = 'ZP003', MESSAGE = 'organization plan revision conflict';
 END IF;

 applied_start := COALESCE(requested_start,db_now);
 applied_effective := applied_start;
 IF replace_open_term THEN
  -- An explicit cutover with the latest revision supersedes any pending
  -- renewal at the same time it changes the active plan.
  IF applied_start > db_now THEN
   RAISE EXCEPTION USING ERRCODE = 'ZP003', MESSAGE = 'organization plan term conflict';
  END IF;
  applied_effective := db_now;
 ELSIF latest.source = 'signup' OR latest.tier = 'free' AND latest.effective_at <= db_now THEN
  applied_effective := GREATEST(applied_start,latest.effective_at);
 ELSIF applied_start < latest.effective_at OR applied_start < latest.ends_at THEN
  RAISE EXCEPTION USING ERRCODE = 'ZP003', MESSAGE = 'organization plan term conflict';
 END IF;

 INSERT INTO zasp_org_plan.grants AS grant_row
  (organization_id,revision,tier,source,starts_at,ends_at,effective_at,transition_until,
   contract_reference,actor,reason,overrides,replace_current,start_defaulted)
 VALUES
  (o,expected_revision+1,requested_tier,'operator',applied_start,requested_end,applied_effective,requested_transition_until,
   requested_reference,session_user,requested_reason,requested_overrides,replace_open_term,requested_start IS NULL)
 RETURNING grant_row.* INTO recorded;
 RETURN to_jsonb(recorded) - 'effective_at' - 'start_defaulted';
END
$$;

ALTER FUNCTION zasp_org_plan.lock_organization(text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.defaults(text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.overrides_valid(text,jsonb) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.capability(boolean,text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.workload_capability(boolean,boolean,boolean) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.effective(text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.require_capability(text,text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.connection_usage(text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.snapshot(text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.read_authorized(text,text,text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.initialize_free(text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.require_operator() OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.operator_show(text) OWNER TO zasp_operator;
ALTER FUNCTION zasp_org_plan.operator_set(text,text,timestamptz,timestamptz,text,text,bigint,jsonb,boolean,timestamptz) OWNER TO zasp_operator;
REVOKE ALL ON SCHEMA zasp_org_plan FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA zasp_org_plan FROM PUBLIC;
REVOKE ALL ON zasp_org_plan.grants FROM PUBLIC;
GRANT USAGE ON SCHEMA zasp_org_plan TO zasp_discovery_api,zasp_discovery_authority;
GRANT EXECUTE ON FUNCTION zasp_org_plan.read_authorized(text,text,text) TO zasp_discovery_api;
GRANT EXECUTE ON FUNCTION zasp_org_plan.lock_organization(text),zasp_org_plan.effective(text),
 zasp_org_plan.require_capability(text,text),zasp_org_plan.connection_usage(text),zasp_org_plan.initialize_free(text)
 TO zasp_discovery_authority;
