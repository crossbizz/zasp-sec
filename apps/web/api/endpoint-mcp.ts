import { APITransportError, requireAPIData, type APIClient } from "./client";
import type {
  EndpointMcpAdapter, EndpointMcpCall, EndpointMcpDevicePolicy, EndpointMcpDeviceUsage, EndpointMcpHealth,
  EndpointMcpPolicyIntent, EndpointMcpPolicyIntentUpdate, EndpointMcpPolicyRule, EndpointMcpTransport, EndpointMcpUsage, EndpointMcpUsageItem,
} from "./generated";

export const mcpAdapterLabels = {
  macos_claude_mcp: "macOS · Claude Code",
  windows_claude_mcp: "Windows · Claude Code",
  linux_claude_mcp_simulation: "Linux · Claude Code simulation",
} as const;

const productID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const hexDigest = /^[a-f0-9]{64}$/;
const cohortLabel = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const toolName = /^mcp__[A-Za-z0-9_-]{1,64}__[A-Za-z0-9_-]{1,80}$/;
const idempotency = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const sourceAlias = /^[A-Za-z0-9_-]{1,64}$/;
const statePattern = /^(pending_delivery|applied|stale|offline|failed|retired|unpublished|unsupported|client_pending)$/;
const healthPattern = /^(active|client_pending|unsupported|degraded|policy_expired)$/;
const limit = 50;

function invalid(): never {
  throw new APITransportError("invalid_response", "Invalid managed MCP response");
}

function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return invalid();
  return value as Record<string, unknown>;
}

function text(value: unknown, pattern: RegExp): string {
  if (typeof value !== "string" || !pattern.test(value)) return invalid();
  return value;
}

function count(value: unknown, minimum = 0): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum) return invalid();
  return value;
}

function timestamp(value: unknown): string {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T/.test(value) || !Number.isFinite(Date.parse(value))) return invalid();
  return value;
}

function optionalTime(value: unknown): string | null { return value === null ? null : timestamp(value); }

function list<T>(value: unknown, max: number, decode: (entry: unknown) => T): T[] {
  if (!Array.isArray(value) || value.length > max) return invalid();
  return value.map(decode);
}

function nextCursor(value: unknown, previous?: string): string | null {
  if (value === null) return null;
  if (value === previous) return invalid();
  return text(value, /^[0-9A-Za-z._:-]{1,512}$/);
}

function adapter(value: unknown): EndpointMcpAdapter {
  if (typeof value !== "string" || !Object.hasOwn(mcpAdapterLabels, value)) return invalid();
  return value as EndpointMcpAdapter;
}

function transport(value: unknown): EndpointMcpTransport {
  if (value !== "unknown" && value !== "stdio" && value !== "streamable_http" && value !== "sse") return invalid();
  return value;
}

function source(value: unknown): EndpointMcpCall["source_class"] {
  if (value !== "unknown" && value !== "client_reported") return invalid();
  return value;
}

function selector(row: Record<string, unknown>) {
  if (row.client !== "claude_code") return invalid();
  return { client: row.client, adapter: adapter(row.adapter), tool: text(row.tool, toolName) } as const;
}

function usageItem(value: unknown): EndpointMcpUsageItem {
  const row = record(value);
  const attempts = count(row.attempts), used = count(row.used), succeeded = count(row.succeeded), failed = count(row.failed), denied = count(row.denied);
  const device_count = count(row.device_count);
  const device_ids = list(row.device_ids, 12, value => text(value, productID));
  if (row.origin_scope !== "all_matching_aliases" || used !== succeeded + failed || used + denied > attempts ||
    device_ids.length > device_count || new Set(device_ids).size !== device_ids.length) return invalid();
  return { ...selector(row), selector_id: text(row.selector_id, hexDigest), cohort: text(row.cohort, cohortLabel),
    origin_scope: row.origin_scope, attempts, used, succeeded, failed, denied, unknown: count(row.unknown),
    would_block: count(row.would_block), configured: count(row.configured), device_count, device_ids, last_observed_at: timestamp(row.last_observed_at),
    server_aliases: list(row.server_aliases, 12, value => text(value, sourceAlias)),
    source_classes: list(row.source_classes, 3, value => value === "configured" ? value : source(value)), transports: list(row.transports, 4, transport) };
}

function call(value: unknown): EndpointMcpCall {
  const row = record(value);
  const attempted_at = optionalTime(row.attempted_at), completed_at = optionalTime(row.completed_at);
  const { outcome, verdict, destination_effect } = row;
  if (outcome !== "succeeded" && outcome !== "failed" && outcome !== "unknown" ||
    verdict !== "continue" && verdict !== "would_block" && verdict !== "deny" && verdict !== "unknown" ||
    destination_effect !== "unknown" || (outcome !== "unknown") !== (completed_at !== null) ||
    (verdict === "unknown") !== (attempted_at === null) || (verdict === "deny" && completed_at !== null)) return invalid();
  return { ...selector(row), call_id: text(row.call_id, hexDigest), credential_generation: count(row.credential_generation, 1),
    attempted_at, completed_at, outcome, verdict, destination_effect, policy_revision: count(row.policy_revision),
    server_alias: row.server_alias === null ? null : text(row.server_alias, sourceAlias), source_class: source(row.source_class), transport: transport(row.transport) };
}

function devicePolicy(value: unknown): EndpointMcpDevicePolicy {
  const row = record(value);
  const desired_revision = count(row.desired_revision), delivered_revision = count(row.delivered_revision), acknowledged_revision = count(row.acknowledged_revision);
  const delivered_at = optionalTime(row.delivered_at), acknowledged_at = optionalTime(row.acknowledged_at);
  const { last_error_code } = row;
  if (last_error_code !== null && last_error_code !== "signer_unavailable" && last_error_code !== "invalid_snapshot") return invalid();
  if ((delivered_revision === 0) !== (delivered_at === null) || (acknowledged_revision === 0) !== (acknowledged_at === null)) return invalid();
  return { device_id: text(row.device_id, productID), desired_revision, delivered_revision, acknowledged_revision, delivered_at, acknowledged_at,
    state: text(row.state, statePattern) as EndpointMcpDevicePolicy["state"],
    delivered_intent_revision: count(row.delivered_intent_revision), acknowledged_intent_revision: count(row.acknowledged_intent_revision),
    expires_at: optionalTime(row.expires_at), last_attempt_at: optionalTime(row.last_attempt_at), next_retry_at: optionalTime(row.next_retry_at), last_error_code };
}

function policyRule(value: unknown): EndpointMcpPolicyRule {
  const row = record(value);
  if (row.mode !== "monitor" && row.mode !== "enforce") return invalid();
  return { ...selector(row), mode: row.mode };
}

function policy(value: unknown, cohort: string): EndpointMcpPolicyIntent {
  const row = record(value);
  const devices = list(row.devices, 100, devicePolicy), device_count = count(row.device_count);
  const rules = list(row.rules, 32, policyRule);
  if (row.cohort !== cohort || new Set(devices.map(row => row.device_id)).size !== devices.length ||
    new Set(rules.map(rule => `${rule.adapter}/${rule.tool}`)).size !== rules.length) return invalid();
  const audit = row.audit_id !== undefined ? text(row.audit_id, productID) : undefined;
  return { cohort, revision: count(row.revision), rules, devices, device_count, adapter: row.adapter === null ? null : adapter(row.adapter),
    unsupported_device_count: count(row.unsupported_device_count), offline_device_count: count(row.offline_device_count),
    coverage_digest: text(row.coverage_digest, hexDigest), ...(audit && { audit_id: audit }) };
}

function coverage(value: unknown): EndpointMcpUsage["coverage"] {
  const row = record(value);
  return { expected: count(row.expected), online: count(row.online), stale: count(row.stale), active: count(row.active),
    client_pending: count(row.client_pending), unsupported: count(row.unsupported), degraded: count(row.degraded),
    queued_events: count(row.queued_events), dropped_receipts: count(row.dropped_receipts) };
}

function health(value: unknown): EndpointMcpHealth {
  const row = record(value);
  const queued_events = count(row.queued_events);
  if (row.client !== "claude_code" || queued_events > 256) return invalid();
  return { client: row.client, adapter: adapter(row.adapter), client_status: text(row.client_status, healthPattern) as EndpointMcpHealth["client_status"],
    bundle_revision: count(row.bundle_revision), queued_events, dropped_events: count(row.dropped_events), reported_at: timestamp(row.reported_at) };
}

function noStore<T>(result: { data?: unknown; error?: unknown; response: Response }, decode: (body: unknown) => T): T {
  const data = requireAPIData(result, decode);
  if (result.response.headers.get("Cache-Control") !== "no-store") return invalid();
  return data;
}

export type MCPUsageFilter = { cohort?: string; adapter?: EndpointMcpAdapter; days?: number };

export function createEndpointMCPAPI(client: APIClient) {
  return {
    async listUsage(after?: string, signal?: AbortSignal, filter?: MCPUsageFilter): Promise<EndpointMcpUsage> {
      const result = await client.GET("/api/v1/endpoint-mcp/usage", { params: { query: { after, limit, ...filter } }, signal });
      return noStore(result, value => {
        const page = record(value);
        return { items: list(page.items, limit, usageItem), next_after: nextCursor(page.next_after, after),
          coverage: coverage(page.coverage) };
      });
    },
    async getDeviceUsage(id: string, after?: string, signal?: AbortSignal): Promise<EndpointMcpDeviceUsage> {
      const result = await client.GET("/api/v1/devices/{id}/mcp-usage", { params: { path: { id }, query: { after, limit } }, signal });
      return noStore(result, value => {
        const page = record(value);
        const status = page.mcp_policy === null ? null : devicePolicy(page.mcp_policy);
        if (page.device_id !== id || (status && status.device_id !== id)) return invalid();
        return { device_id: id, cohort: text(page.cohort, cohortLabel), items: list(page.items, limit, call),
          next_after: nextCursor(page.next_after, after), mcp_policy: status, health: page.health === null ? null : health(page.health) };
      });
    },
    async getPolicy(cohort: string, signal?: AbortSignal): Promise<EndpointMcpPolicyIntent> {
      const result = await client.GET("/api/v1/endpoint-mcp/cohorts/{cohort}/tool-policy", { params: { path: { cohort } }, signal });
      return noStore(result, value => policy(value, cohort));
    },
    async updatePolicy(cohort: string, body: EndpointMcpPolicyIntentUpdate, key: string, signal?: AbortSignal): Promise<EndpointMcpPolicyIntent> {
      if (!cohortLabel.test(cohort) || !idempotency.test(key) || !hexDigest.test(body.coverage_digest) || !toolName.test(body.tool) || !Object.hasOwn(mcpAdapterLabels, body.adapter) ||
        !Number.isSafeInteger(body.expected_revision) || body.expected_revision < 0 || body.expected_revision >= 1_000_000 ||
        (body.action === "block" ? body.mode !== "enforce" && body.mode !== "monitor" : body.action !== "remove_block" || body.mode !== undefined)) {
        throw new APITransportError("invalid_configuration", "Invalid managed MCP policy intent");
      }
      const result = await client.PUT("/api/v1/endpoint-mcp/cohorts/{cohort}/tool-policy", {
        params: { path: { cohort }, header: { "X-CSRF-Token": "", "X-Zasp-Fresh-Auth": "confirmed", "Idempotency-Key": key } }, body, signal,
      });
      const updated = noStore(result, value => policy(value, cohort));
      const rule = updated.rules.find(r => r.client === body.client && r.adapter === body.adapter && r.tool === body.tool);
      if (!updated.audit_id || result.response.headers.get("X-Audit-ID") !== updated.audit_id ||
        updated.revision !== body.expected_revision + 1 || (body.action === "block" ? rule?.mode !== body.mode : rule !== undefined)) return invalid();
      return updated;
    },
  };
}

export type EndpointMCPAPI = ReturnType<typeof createEndpointMCPAPI>;
