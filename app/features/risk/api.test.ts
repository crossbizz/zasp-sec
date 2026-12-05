import { describe, expect, it, vi } from "vitest";

import { createAPIClient, APITransportError } from "../../../apps/web/api/client";
import type { WorkflowMutationReceipt } from "../../../apps/web/api/generated";
import { createWorkflowReceiptReconciler } from "../workflows/api";
import { createProductionRiskAPI } from "./api";

const scope = "pid_10000001-0000-4000-8000-000000000001/pid_10000002-0000-4000-8000-000000000002/pid_10000003-0000-4000-8000-000000000003";
const finding = { id: "pid_20000001-0000-4000-8000-000000000001", source: "posture", title: "Public tool access", severity: "high", status: "open", evidence_ids: ["pid_20000002-0000-4000-8000-000000000002"], risk_factors: [], version: 1, created_at: "2026-08-19T00:00:00Z", updated_at: "2026-08-19T00:00:01Z" } as const;
const path = { id: "pid_30000001-0000-4000-8000-000000000001", entry_id: "pid_30000002-0000-4000-8000-000000000002", sink_id: "pid_30000003-0000-4000-8000-000000000003", node_ids: ["pid_30000002-0000-4000-8000-000000000002", "pid_30000003-0000-4000-8000-000000000003"], state: "verified", evidence_ids: [finding.evidence_ids[0]], blocked_edge: -1, version: 1, created_at: "2026-08-19T00:00:00Z", updated_at: "2026-08-19T00:00:01Z" } as const;

const response = (body: unknown, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json", ...headers } });

describe("production risk API", () => {
	it("creates one replay-safe finding ticket with an exact bodyless request", async () => {
		const requests: Request[] = [];
		const client = createAPIClient({ getExpectedScope: () => scope, getCSRFToken: () => "csrf", fetch: async (request) => {
			requests.push(request);
			return new Response(JSON.stringify({ ticket_id: "SEC-1234" }), { status: 201, headers: { "Content-Type": "application/json" } });
		} });
		const ticket = await createProductionRiskAPI(client, "browser").createFindingTicket(finding.id, '"1"', { idempotencyKey: "idem-finding-ticket-0001" });
		expect(ticket).toEqual({ ticket_id: "SEC-1234" });
		expect(requests).toHaveLength(1);
		expect(requests[0]!.method).toBe("POST");
		expect(new URL(requests[0]!.url).pathname).toBe(`/api/v1/findings/${finding.id}/ticket`);
		expect(requests[0]!.headers.get("If-Match")).toBe('"1"');
		expect(requests[0]!.headers.get("Idempotency-Key")).toBe("idem-finding-ticket-0001");
		expect(requests[0]!.headers.get("X-CSRF-Token")).toBe("csrf");
		expect(requests[0]!.headers.has("Content-Type")).toBe(false);
		expect(await requests[0]!.text()).toBe("");
	});

  it("reads scoped relationship pages through the browser transport and rejects coverage for a different root", async () => {
    const requests: Request[] = [];
    const page = { items: [], total_count: 0, page_info: { next_cursor: null, has_more: false },
      coverage: [{ provider: "microsoft", entity_id: path.entry_id, authority_scope: "servicePrincipals/pilot/appRoleAssignments", coverage: "denied", checked_at: path.updated_at, record_id: "appRoleAssignments" }] };
    const client = createAPIClient({ getExpectedScope: () => scope, fetch: async request => {
      requests.push(request); return response(page);
    } });
    const read = createProductionRiskAPI(client).readRelationships!;
    const signal = new AbortController().signal;
    expect(await read({ rootID: path.entry_id, direction: "outgoing", state: "unknown", cursor: "YQ" }, signal)).toEqual(page);
    const url = new URL(requests[0].url);
    expect(url.pathname).toBe("/api/v1/relationship-graph");
    expect(Object.fromEntries(url.searchParams)).toEqual({ root_id: path.entry_id, direction: "outgoing", state: "unknown", cursor: "YQ", limit: "10" });
    expect(requests[0].headers.get("X-Zasp-Expected-Scope")).toBe(scope);
    await expect(read({ rootID: path.sink_id, direction: "outgoing" }, signal)).rejects.toBeInstanceOf(APITransportError);
  });

  it("uses exact generated requests, expected scope, stable pagination, and strict response decoding", async () => {
    const requests: Request[] = [];
    const client = createAPIClient({ getExpectedScope: () => scope, fetch: async (request) => {
      requests.push(request);
      const cursor = new URL(request.url).searchParams.get("cursor");
      return response({ items: cursor ? [] : [finding], page_info: cursor ? { next_cursor: null, has_more: false } : { next_cursor: "YQ", has_more: true } });
    } });
    const api = createProductionRiskAPI(client, "browser");
    expect(await api.listFindings()).toEqual([finding]);
    expect(requests).toHaveLength(2);
    expect(new URL(requests[0]!.url).searchParams.get("limit")).toBe("100");
    expect(new URL(requests[1]!.url).searchParams.get("cursor")).toBe("YQ");
    expect(requests[0]!.headers.get("X-Zasp-Expected-Scope")).toBe(scope);
  });

  it("T-F10 reads larger authorized Fix pages without changing the Findings page size", async () => {
    const requests: Request[] = [];
    const empty = {
      items: [], page_info: { has_more: false, next_cursor: null },
      summary: {
        total_groups: 0, prioritized_groups: 0, awaiting_context_groups: 0, fully_suppressed_groups: 0, verified_groups: 0,
        open_groups: 0, auto_ignored_groups: 0, new_groups: 0, recently_verified_groups: 0, filtered_groups: 0, filtered_occurrences: 0,
        window_start: "2026-08-18T00:00:00Z", window_end: "2026-08-25T00:00:00Z", timezone: "UTC",
      },
    };
    const api = createProductionRiskAPI(createAPIClient({ getExpectedScope: () => scope, fetch: async (request) => {
      requests.push(request);
      return response(empty);
    } }));
    await api.listFindingQueue!({ view: "refined" });
    await api.listFindingQueue!({ view: "all", queue: "open" }, "YQ", undefined, 100);
    expect(requests.map((request) => Object.fromEntries(new URL(request.url).searchParams))).toEqual([
      { view: "refined", limit: "25" }, { view: "all", queue: "open", cursor: "YQ", limit: "100" },
    ]);
    expect(requests.every((request) => request.headers.get("X-Zasp-Expected-Scope") === scope)).toBe(true);
  });

  it("requires exact ETag, audit, and browser receipt headers while retaining the caller key", async () => {
    const requests: Request[] = [];
    const client = createAPIClient({ getExpectedScope: () => scope, getCSRFToken: () => "csrf", fetch: async (request) => {
      requests.push(request);
      return response({ ...finding, status: "under_review", version: 2 }, { ETag: '"2"', "X-Audit-ID": "pid_30000001-0000-4000-8000-000000000001", "X-Mutation-Receipt-ID": "pid_30000002-0000-4000-8000-000000000002" });
    } });
    const result = await createProductionRiskAPI(client, "browser").updateFinding(finding.id, "under_review", '"1"', { idempotencyKey: "idem-risk-update-0001" });
    expect(result.value.status).toBe("under_review");
    expect(result.version).toBe('"2"');
    expect(result.receiptID).toMatch(/^pid_/);
    expect(requests[0]!.headers.get("Idempotency-Key")).toBe("idem-risk-update-0001");
    expect(requests[0]!.headers.get("If-Match")).toBe('"1"');
    expect(requests[0]!.headers.get("X-CSRF-Token")).toBe("csrf");
  });

  it("requires PAT mutations to return zero browser receipt", async () => {
    const client = createAPIClient({ getExpectedScope: () => scope, fetch: async () => response({ ...finding, status: "accepted", acceptance_reason: "Approved", version: 2 }, { ETag: '"2"', "X-Audit-ID": "pid_30000001-0000-4000-8000-000000000001", "X-Mutation-Receipt-ID": "pid_30000002-0000-4000-8000-000000000002" }) });
    await expect(createProductionRiskAPI(client, "pat").acceptFindingRisk(finding.id, "Approved", '"1"', { idempotencyKey: "idem-risk-accept-0001" })).rejects.toMatchObject({ kind: "invalid_response" });
  });

  it("rejects break-option evidence outside the supplied path context", async () => {
    const client = createAPIClient({ getExpectedScope: () => scope, fetch: async () => response({ items: [{ path_id: path.id, target_id: path.entry_id, evidence_id: "pid_90000001-0000-4000-8000-000000000001", kind: "remove_node", rank: 1 }] }) });
    await expect(createProductionRiskAPI(client).getAttackPathBreakOptions(path)).rejects.toBeInstanceOf(APITransportError);
  });

  it("omits the browser-only CSRF transport header for a valid PAT mutation", async () => {
    let request: Request | undefined;
    const client = createAPIClient({ getExpectedScope: () => scope, fetch: async (current) => {
      request = current;
      return response({ ...finding, status: "accepted", acceptance_reason: "Approved", version: 2 }, { ETag: '"2"', "X-Audit-ID": "pid_30000001-0000-4000-8000-000000000001" });
    } });
    const result = await createProductionRiskAPI(client, "pat").acceptFindingRisk(finding.id, "Approved", '"1"', { idempotencyKey: "idem-risk-accept-0001" });
    expect(result.receiptID).toBeUndefined();
    expect(request!.headers.has("X-CSRF-Token")).toBe(false);
  });

  it("rejects malformed success and repeated cursors and preserves caller abort", async () => {
    const malformed = createProductionRiskAPI(createAPIClient({ getExpectedScope: () => scope, fetch: async () => response({ items: [{ ...finding, extra: true }], page_info: { next_cursor: null, has_more: false } }) }), "browser");
    await expect(malformed.listFindings()).rejects.toBeInstanceOf(APITransportError);

    const repeated = createProductionRiskAPI(createAPIClient({ getExpectedScope: () => scope, fetch: async () => response({ items: [], page_info: { next_cursor: "YQ", has_more: true } }) }), "browser");
    await expect(repeated.listFindings()).rejects.toThrow("repeated cursor");

    const controller = new AbortController();
    const fetch = vi.fn((request: Request) => new Promise<Response>((_resolve, reject) => request.signal.addEventListener("abort", () => reject(request.signal.reason), { once: true })));
    const pending = createProductionRiskAPI(createAPIClient({ getExpectedScope: () => scope, fetch }), "browser").listAttackPaths(controller.signal);
    controller.abort(new DOMException("obsolete", "AbortError"));
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
  });

  it("authoritatively refetches an exact-scope finding receipt and rejects version drift", async () => {
    const requests: Request[] = [];
    const versions = ['"2"', '"3"'];
    const client = createAPIClient({ fetch: async (request) => {
      requests.push(request);
      return response({ ...finding, status: "under_review", version: 2 }, { ETag: versions.shift()! });
    } });
    const receipt = {
      id: "pid_30000001-0000-4000-8000-000000000001", operation: "updateFinding",
      idempotency_key: "idem-risk-recovery-0001", intent: { resource_id: finding.id, expected_version: 1, body: { status: "under_review" } },
      result: { ...finding, status: "under_review", version: 2 }, resource_kind: "finding", resource_id: finding.id, resource_version: 2,
      audit_id: "pid_30000002-0000-4000-8000-000000000002", correlation_id: "pid_30000003-0000-4000-8000-000000000003",
      created_at: "2026-08-19T00:00:00Z", expires_at: "2026-08-26T00:00:00Z",
    } as WorkflowMutationReceipt;
    const reconcile = createWorkflowReceiptReconciler(client, scope);
    await reconcile(receipt, new AbortController().signal);
    expect(requests[0]!.method).toBe("GET");
    expect(requests[0]!.headers.get("X-Zasp-Expected-Scope")).toBe(scope);
    await expect(reconcile(receipt, new AbortController().signal)).rejects.toThrow("version does not match");
  });
});
