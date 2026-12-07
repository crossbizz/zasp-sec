import { APITransportError, requireAPIData, type APIClient } from "./client";
import type { ManagedEndpointDeployment, ManagedEndpointDeploymentInput, ManagedEndpointRosterInput } from "./generated";

const id = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export const managedDeviceUUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export const deploymentCohort = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
export const providerReference = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const base64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

export function validPublicMaterial(value: string, maximum: number) {
  return value.length >= 4 && value.length <= maximum && base64.test(value);
}

function invalid(): never { throw new APITransportError("invalid_response", "Invalid managed deployment response"); }

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return invalid();
  return value as Record<string, unknown>;
}

function count(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) return invalid();
  return value;
}

function deployment(value: unknown): ManagedEndpointDeployment {
  const row = object(value);
  const { cohort, provider, provider_tenant, provider_group, roster_refreshed_at, roster_status } = row;
  if (typeof row.id !== "string" || !id.test(row.id) || typeof cohort !== "string" || !deploymentCohort.test(cohort) ||
    provider !== "jamf" && provider !== "intune" || typeof provider_tenant !== "string" || !providerReference.test(provider_tenant) ||
    typeof provider_group !== "string" || !providerReference.test(provider_group) ||
    roster_refreshed_at !== null && (typeof roster_refreshed_at !== "string" || !/^\d{4}-\d{2}-\d{2}T/.test(roster_refreshed_at) || !Number.isFinite(Date.parse(roster_refreshed_at))) ||
    roster_status !== "awaiting" && roster_status !== "fresh" && roster_status !== "stale") return invalid();
  return { id: row.id, cohort, provider, provider_tenant, provider_group, roster_refreshed_at, roster_status,
    assigned_count: count(row.assigned_count), retired_count: count(row.retired_count), roster_version: count(row.roster_version) };
}

function nonCacheable<T>(result: { data?: unknown; error?: unknown; response: Response }, decode: (value: unknown) => T): T {
  const data = requireAPIData(result, decode);
  if (result.response.headers.get("Cache-Control") !== "no-store") return invalid();
  return data;
}

function saved(result: { data?: unknown; error?: unknown; response: Response }): ManagedEndpointDeployment {
  const row = nonCacheable(result, deployment);
  if (result.response.headers.get("ETag") !== `"${row.roster_version}"` || !id.test(result.response.headers.get("X-Audit-ID") ?? "")) return invalid();
  return row;
}

export function createManagedEndpointAPI(client: APIClient) {
  return {
    async list(signal?: AbortSignal): Promise<ManagedEndpointDeployment[]> {
      const result = await client.GET("/api/v1/device-enrollments/managed/deployments", { signal });
      return nonCacheable(result, value => {
        const result = object(value);
        if (!Array.isArray(result.items)) return invalid();
        const rows = result.items.map(deployment);
        if (new Set(rows.map(row => row.id)).size !== rows.length) return invalid();
        return rows;
      });
    },
    async create(body: ManagedEndpointDeploymentInput, key: string, signal?: AbortSignal) {
      const row = saved(await client.POST("/api/v1/device-enrollments/managed/deployments", {
        params: { header: { "Idempotency-Key": key, "X-CSRF-Token": "", "X-Zasp-Fresh-Auth": "confirmed" } }, body, signal,
      }));
      if (row.cohort !== body.cohort || row.provider !== body.provider || row.provider_tenant !== body.provider_tenant || row.provider_group !== body.provider_group || row.roster_version !== 0) return invalid();
      return row;
    },
    async replaceRoster(prior: ManagedEndpointDeployment, body: ManagedEndpointRosterInput, key: string, signal?: AbortSignal) {
      const row = saved(await client.PUT("/api/v1/device-enrollments/managed/deployments/{id}/roster", {
        params: { path: { id: prior.id }, header: { "If-Match": `"${prior.roster_version}"`, "Idempotency-Key": key, "X-CSRF-Token": "", "X-Zasp-Fresh-Auth": "confirmed" } }, body, signal,
      }));
      if (row.id !== prior.id || row.roster_version !== prior.roster_version + 1) return invalid();
      return row;
    },
  };
}

export type ManagedEndpointAPI = ReturnType<typeof createManagedEndpointAPI>;
