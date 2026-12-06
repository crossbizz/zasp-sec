import { expect, it, vi } from "vitest";
import { createAPIClient } from "./client";
import { createEndpointMCPAPI } from "./endpoint-mcp";

const id = "pid_00000000-0000-4000-8000-000000000001";
const scope = `${id}/${id}/${id}`;
const cohort = "Mac-Pilot";
const tool = "mcp__Records__Read";
const at = "2026-12-05T23:00:00Z";
const adapter = "macos_claude_mcp" as const;
const coverage_digest = "a".repeat(64);
const intent = { client: "claude_code", adapter, tool, action: "block", mode: "monitor", expected_revision: 5, coverage_digest } as const;
const policy = { cohort, revision: 6, rules: [{ client: "claude_code", adapter, tool, mode: "monitor" }], devices: [], device_count: 0,
  adapter, unsupported_device_count: 0, offline_device_count: 0, coverage_digest, audit_id: id };

const response = (data: unknown, headers: HeadersInit = {}) => new Response(JSON.stringify(data), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers } });

it("sends a scoped, fresh, idempotent policy intent and verifies the audited exact revision", async () => {
  const fetch = vi.fn(async (request: Request) => {
    expect(request.method).toBe("PUT");
    expect(new URL(request.url).pathname).toBe(`/api/v1/endpoint-mcp/cohorts/${cohort}/tool-policy`);
    expect(request.headers.get("X-Zasp-Expected-Scope")).toBe(scope);
    expect(request.headers.get("X-CSRF-Token")).toBe("csrf-test");
    expect(request.headers.get("X-Zasp-Fresh-Auth")).toBe("confirmed");
    expect(request.headers.get("Idempotency-Key")).toBe("endpoint_mcp_exact_test");
    expect(await request.json()).toEqual(intent);
    return response(policy, { "X-Audit-ID": id });
  });
  const api = createEndpointMCPAPI(createAPIClient({ fetch, getCSRFToken: () => "csrf-test", getExpectedScope: () => scope }));
  expect((await api.updatePolicy(cohort, intent, "endpoint_mcp_exact_test")).revision).toBe(6);
  fetch.mockResolvedValueOnce(response(policy, { "X-Audit-ID": "wrong" }));
  await expect(api.updatePolicy(cohort, intent, "endpoint_mcp_exact_test")).rejects.toThrow();
});

it("accepts a signed denied attempt with unknown outcome, strips untrusted extra data, and refuses a different device", async () => {
  const evidence = { device_id: id, cohort, items: [{ call_id: "a".repeat(64), credential_generation: 1, client: "claude_code",
    tool, adapter, source_class: "client_reported", server_alias: "Records", transport: "unknown", attempted_at: at, completed_at: null, outcome: "unknown", verdict: "deny",
    policy_revision: 4, destination_effect: "unknown", result: "forbidden payload" }], next_after: null, mcp_policy: null, health: null };
  const fetch = vi.fn<(_: Request) => Promise<Response>>().mockResolvedValueOnce(response(evidence)).mockResolvedValueOnce(response({ ...evidence, device_id: "pid_00000000-0000-4000-8000-000000000002" }));
  const api = createEndpointMCPAPI(createAPIClient({ fetch }));
  const data = await api.getDeviceUsage(id);
  expect(data.items[0]).toMatchObject({ outcome: "unknown", verdict: "deny", destination_effect: "unknown" });
  expect(data.items[0]).not.toHaveProperty("result");
  await expect(api.getDeviceUsage(id)).rejects.toThrow();
});
