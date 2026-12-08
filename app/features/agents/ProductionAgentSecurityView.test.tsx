import { useEffect } from "react";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import type { APIClient } from "../../../apps/web/api/client";
import { APIProvider, useAPI } from "../../api/APIProvider";
import { repositoryInventoryPath } from "../../domain/activity-links";
import { createProductionAgentSecurityAPI, inventoryDetailIDFromSearch, ProductionAgentSecurityView, type ProductionAgentSecurityAPI } from "./ProductionAgentSecurityView";

const captureConsoleInteraction = vi.hoisted(() => vi.fn());
vi.mock("../../analytics/browser", async importOriginal => ({
  ...await importOriginal<typeof import("../../analytics/browser")>(), captureConsoleInteraction,
}));

const ids = {
  first: "pid_10000001-0000-4000-8000-000000000001",
  second: "pid_10000002-0000-4000-8000-000000000002",
  evidence: "pid_20000001-0000-4000-8000-000000000001",
  relationship: "pid_20000002-0000-4000-8000-000000000002",
  session: "pid_20000003-0000-4000-8000-000000000003",
} as const;

function summary(id: string, name: string) {
  return { id, name, kind: "agent" as const, owner: "", team: "", tags: [], evidence_id: ids.evidence, confidence_basis_points: 9500, first_seen: "2026-08-19T00:00:00Z", last_seen: "2026-08-19T01:00:00Z", observed_at: "2026-08-19T01:00:00Z", fresh_until: "2026-08-19T01:15:00Z", freshness_state: "fresh" as const, provider: "kubernetes" as const, source_kind: "kubernetes_agent", discovery: { method: "declared" as const, platform: "kubernetes_agent", signals: [] }, management_state: "managed" as const, last_activity_at: null, activity_state: "unknown" as const, version: 1 };
}

function agentDetail(record: ReturnType<typeof summary>) {
  return {
    summary: record,
    sources: [{ integration_id: ids.first, provider: "kubernetes", source: "kubernetes", source_identifier: `sha256:${"b".repeat(64)}`, snapshot_id: ids.first, generation: 1, evidence_id: ids.evidence, confidence_basis_points: 9500, observed_at: record.observed_at, fresh_until: record.fresh_until, projection_version: 1, winning: true }],
    evidence: [{ id: ids.evidence, checksum: `sha256:${"a".repeat(64)}`, media_type: "application/json", schema_version: "raw_v1", parser_version: "parser_v1", tool_version: "tool_v1", collected_at: record.observed_at, size_bytes: 128 }],
  };
}

function githubTool(id: string, name: string, sourceKind: "github_repository" | "github_mcp_tool") {
  const value = { ...summary(id, name), kind: "tool" as const, provider: "github" as const, source_kind: sourceKind,
    discovery: { method: "provider_api" as const, platform: sourceKind, signals: [] }, management_state: "not_applicable" as const, activity_state: "not_applicable" as const };
  return {
    summary: value,
    sources: [{ integration_id: ids.second, provider: "github", source: "github", source_identifier: `sha256:${"b".repeat(64)}`, snapshot_id: ids.second, generation: 1, evidence_id: ids.evidence, confidence_basis_points: 9500, observed_at: value.observed_at, fresh_until: value.fresh_until, projection_version: 1, winning: true }],
    evidence: [{ id: ids.evidence, checksum: `sha256:${"a".repeat(64)}`, media_type: "application/json", schema_version: "raw_v1", parser_version: "parser_v1", tool_version: "tool_v1", collected_at: value.observed_at, size_bytes: 128 }],
  };
}

describe("production agent cursor page", () => {
  it("reads one page at a time and can advance across an empty authorized page", async () => {
    const user = userEvent.setup();
    const list = vi.fn(async (_path: string, options?: { params?: { query?: { cursor?: string } } }) => {
      const cursor = options?.params?.query?.cursor;
      const data = cursor === "Y3Vyc29y"
        ? { items: [], page_info: { next_cursor: "Y3Vyc29yMg", has_more: true } }
        : cursor === "Y3Vyc29yMg"
          ? { items: [summary(ids.second, "Second")], page_info: { next_cursor: null, has_more: false } }
          : { items: [summary(ids.first, "First")], page_info: { next_cursor: "Y3Vyc29y", has_more: true } };
      return { data, response: new Response(null, { status: 200 }) };
    });
    render(<APIProvider client={{ GET: list } as unknown as APIClient}><ProductionAgentSecurityView path="/discovery/assets" onNavigate={vi.fn()} /></APIProvider>);
    expect(await screen.findByRole("button", { name: "Open First" })).toBeVisible();
    const inventoryCalls = () => list.mock.calls.filter(([path]) => path === "/api/v1/agents");
    expect(inventoryCalls()).toHaveLength(1);
    await user.click(within(screen.getByRole("navigation", { name: "Agents pages" })).getByRole("button", { name: "Next" }));
    expect(await screen.findByText("No agents to display on this page.")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Open First" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("button", { name: "Open Second" })).toBeVisible();
    expect(inventoryCalls()).toHaveLength(3);
    await user.click(screen.getByRole("button", { name: "Previous" }));
    expect(await screen.findByText("No agents to display on this page.")).toBeVisible();
  });

  it("returns to the first page when a cursor is rejected and keeps the open detail", async () => {
    const user = userEvent.setup();
    const later = summary(ids.second, "Later agent");
    const expired = { error: { code: "not_found", message: "Resource not found", correlation_id: ids.evidence, retryable: false }, response: new Response(null, { status: 404 }) };
    const list = vi.fn(async (path: string, options?: { params?: { query?: { cursor?: string } } }) => {
      const cursor = options?.params?.query?.cursor;
      const response = new Response(null, { status: 200 });
      if (path === "/api/v1/agents/{id}") return { data: agentDetail(later), response };
      if (path !== "/api/v1/agents") return { data: { items: [], page_info: { next_cursor: null, has_more: false } }, response };
      if (cursor && rejectCursor) return expired;
      const items = cursor ? [later] : [summary(ids.first, rejectCursor ? "Refreshed first page" : "First page")];
      return { data: { items, page_info: { next_cursor: cursor ? null : "Y3Vyc29y", has_more: !cursor } }, response };
    });
    let rejectCursor = false;
    const client = { GET: list } as unknown as APIClient;
    const navigate = vi.fn();
    function RefreshWhenRejected({ refresh }: { refresh: boolean }) {
      const { invalidate } = useAPI();
      useEffect(() => { if (refresh) invalidate(["core:/discovery/assets"]); }, [refresh, invalidate]);
      return null;
    }
    const view = (refresh: boolean) => <APIProvider client={client}><RefreshWhenRejected refresh={refresh} /><ProductionAgentSecurityView path="/discovery/assets" onNavigate={navigate} /></APIProvider>;
    const ui = render(view(false));

    try {
      await user.click(await screen.findByRole("button", { name: "Next" }));
      await user.click(await screen.findByRole("button", { name: "Open Later agent" }));
      expect(await screen.findByRole("dialog", { name: "Later agent" })).toBeVisible();
      rejectCursor = true;
      ui.rerender(view(true));
      await waitFor(() => expect(list.mock.calls.filter(([path, options]) => path === "/api/v1/agents" && options?.params?.query?.cursor)).toHaveLength(2));
      expect(screen.getByRole("dialog", { name: "Later agent" })).toBeVisible();
      await user.click(screen.getByRole("button", { name: "Close" }));
      const restart = await screen.findByRole("button", { name: "Return to first page" });
      expect(screen.queryByRole("button", { name: "Open Later agent" })).toBeNull();
      await user.click(restart);
      expect(await screen.findByRole("button", { name: "Open Refreshed first page" })).toBeVisible();
      expect(list.mock.calls.filter(([path, options]) => path === "/api/v1/agents" && options?.params?.query?.cursor)).toHaveLength(2);
    } finally {
      window.history.replaceState({}, "", "/");
    }
  });

  it("loads whole-scope search and filter counts only on request", async () => {
    const user = userEvent.setup();
    const firstPage = Array.from({ length: 9 }, (_, index) => summary(
      `pid_10000001-0000-4000-8000-${String(index + 1).padStart(12, "0")}`, `Team agent ${index + 1}`,
    ));
    const later = summary(ids.second, "Later agent");
    const target = { ...later, discovery: { ...later.discovery, method: "provider_api" as const }, management_state: "unmanaged" as const };
    const list = vi.fn(async (path: string, options?: { params?: { query?: { cursor?: string } } }) => {
      const cursor = options?.params?.query?.cursor;
      const data = path !== "/api/v1/agents" || cursor
        ? { items: path === "/api/v1/agents" ? [target] : [], page_info: { next_cursor: null, has_more: false } }
        : { items: firstPage, page_info: { next_cursor: "Y3Vyc29y", has_more: true } };
      return { data, response: new Response(null, { status: 200 }) };
    });
    render(<APIProvider client={{ GET: list } as unknown as APIClient}><ProductionAgentSecurityView path="/discovery/assets" onNavigate={vi.fn()} /></APIProvider>);
    expect(await screen.findByRole("button", { name: "Open Team agent 1" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Open Later agent" })).toBeNull();
    expect(list.mock.calls.filter(([path]) => path === "/api/v1/agents")).toHaveLength(1);
    await user.click(screen.getByRole("button", { name: "Search and filter all agents" }));
    const search = await screen.findByRole("searchbox", { name: "Filter Agents" });
    await user.type(search, "Later agent");
    expect(await screen.findByRole("button", { name: "Open Later agent" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Open Team agent 1" })).toBeNull();
    expect(screen.getByRole("button", { name: "Unmanaged (1)" })).toBeVisible();
  });

  it("opens an exact inventory detail while the list is pending", async () => {
    window.history.replaceState({}, "", `/discovery/assets?inventory=${ids.second}`);
    try {
      const record = summary(ids.second, "Linked agent");
      const list = vi.fn(async (path: string) => {
        const response = new Response(null, { status: 200 });
        if (path === "/api/v1/agents") return new Promise(() => {});
        if (path === "/api/v1/agents/{id}") return { data: agentDetail(record), response };
        return { data: { items: [], page_info: { next_cursor: null, has_more: false } }, response };
      });
      render(<APIProvider client={{ GET: list } as unknown as APIClient}><ProductionAgentSecurityView path="/discovery/assets" onNavigate={vi.fn()} /></APIProvider>);
      expect(await screen.findByRole("dialog", { name: "Linked agent" })).toBeVisible();
      expect(list).toHaveBeenCalledWith("/api/v1/agents/{id}", expect.objectContaining({ params: { path: { id: ids.second } } }));
    } finally {
      window.history.replaceState({}, "", "/");
    }
  });

  it("discards a delayed page when the authorized scope changes", async () => {
    const user = userEvent.setup();
    const page = (id: string, name: string) => ({ data: { items: [summary(id, name)], page_info: { next_cursor: null, has_more: false } }, response: new Response(null, { status: 200 }) });
    let release!: (value: ReturnType<typeof page>) => void;
    const held = new Promise<ReturnType<typeof page>>((resolve) => { release = resolve; });
    const inventory = vi.fn().mockReturnValueOnce(held).mockResolvedValueOnce(page(ids.second, "New scope"));
    const list = vi.fn(async (path: string) => path === "/api/v1/agents" ? inventory() : { data: { items: [], page_info: { next_cursor: null, has_more: false } }, response: new Response(null, { status: 200 }) });
    function SwitchScope() {
      const { setQueryScope } = useAPI();
      return <button onClick={() => setQueryScope("second-scope")}>Switch scope</button>;
    }
    render(<APIProvider client={{ GET: list } as unknown as APIClient}><SwitchScope /><ProductionAgentSecurityView path="/discovery/assets" onNavigate={vi.fn()} /></APIProvider>);
    await waitFor(() => expect(inventory).toHaveBeenCalledTimes(1));
    await user.click(screen.getByRole("button", { name: "Switch scope" }));
    expect(await screen.findByRole("button", { name: "Open New scope" })).toBeVisible();
    await act(() => release(page(ids.first, "Old scope")));
    expect(screen.queryByRole("button", { name: "Open Old scope" })).toBeNull();
  });
});

describe("production typed inventory API", () => {
  it("T-G01-a displays one authorized repository identity on the repository route and the legacy Tools link", { timeout: 20_000 }, async () => {
    const repo = githubTool(ids.first, "acme/support-api", "github_repository");
    const mcp = githubTool(ids.second, "Support MCP tool", "github_mcp_tool");
    const get = vi.fn(async (path: string) => ({
      data: path === "/api/v1/tools" ? { items: [repo.summary, mcp.summary], page_info: { has_more: false, next_cursor: null } } : repo,
      response: new Response(null, { status: 200 }),
    }));
    const api = createProductionAgentSecurityAPI({ GET: get } as unknown as APIClient);
    const navigate = vi.fn();
    const view = (path: string) => <APIProvider><ProductionAgentSecurityView path={path} api={api} onNavigate={navigate} /></APIProvider>;
    const user = userEvent.setup();
    const inventoryWait = { timeout: 8_000 };

    try {
      window.history.replaceState({}, "", `/inventory/tools?inventory=${ids.first}`);
      const { rerender } = render(view("/inventory/tools"));
      let drawer = await screen.findByRole("dialog", { name: repo.summary.name }, inventoryWait);
      await user.click(within(drawer).getByRole("tab", { name: "Evidence" }));
      await user.click(within(drawer).getByText("Record identifiers"));
      expect(within(drawer).getByText(ids.first)).toBeVisible();
      await user.click(screen.getByRole("button", { name: "Close" }));
      expect(await screen.findByRole("button", { name: "Open Support MCP tool" }, inventoryWait)).toBeVisible();
      expect(screen.queryByRole("button", { name: `Open ${repo.summary.name}` })).not.toBeInTheDocument();

      window.history.replaceState({}, "", repositoryInventoryPath);
      rerender(view(repositoryInventoryPath));
      const repositoryRow = await screen.findByRole("button", { name: `Open ${repo.summary.name}` }, inventoryWait);
      expect(screen.getByRole("heading", { name: "Repositories" })).toBeVisible();
      expect(screen.queryByRole("button", { name: "Open Support MCP tool" })).not.toBeInTheDocument();
      await user.click(repositoryRow);
      drawer = await screen.findByRole("dialog", { name: repo.summary.name }, inventoryWait);
      await user.click(within(drawer).getByRole("tab", { name: "Evidence" }));
      await user.click(within(drawer).getByText("Record identifiers"));
      expect(within(drawer).getByText(ids.first)).toBeVisible();
      expect(window.location.pathname + window.location.search).toBe(`${repositoryInventoryPath}?inventory=${ids.first}`);
      expect(get.mock.calls.filter(([path]) => path === "/api/v1/tools/{id}")).toHaveLength(2);
    } finally {
      window.history.replaceState({}, "", "/");
    }
  });

  it("T-G01-b renders a provider replay without duplicate rows and excludes a denied direct detail", async () => {
    const original = githubTool(ids.first, "acme/old-name", "github_repository").summary;
    const renamed = { ...original, name: "acme/new-name", version: 2 };
    const getTool = vi.fn(async () => { throw new Error("Repository access revoked"); });
    const base = createProductionAgentSecurityAPI();
    const navigate = vi.fn();
    const view = (values: readonly typeof original[]) => <APIProvider><ProductionAgentSecurityView path={repositoryInventoryPath}
      api={{ ...base, listTools: async () => values, getTool }} onNavigate={navigate} /></APIProvider>;

    try {
      window.history.replaceState({}, "", repositoryInventoryPath);
      const { rerender } = render(view([original]));
      expect(await screen.findAllByRole("button", { name: `Open ${original.name}` })).toHaveLength(1);
      rerender(view([renamed]));
      expect(await screen.findAllByRole("button", { name: `Open ${renamed.name}` })).toHaveLength(1);
      expect(screen.queryByRole("button", { name: `Open ${original.name}` })).not.toBeInTheDocument();

      window.history.replaceState({}, "", `${repositoryInventoryPath}?inventory=${ids.first}`);
      rerender(view([]));
      expect(await screen.findByText("Inventory detail unavailable")).toBeVisible();
      expect(getTool).toHaveBeenCalledWith(ids.first, expect.any(AbortSignal));
      expect(screen.queryByText(renamed.name)).not.toBeInTheDocument();
    } finally {
      window.history.replaceState({}, "", "/");
    }
  });

  it.each([
    ["/discovery/assets", "Discover your first agent"],
    ["/identities", "Discover identities"],
    ["/inventory/runtimes", "Discover runtimes"],
    ["/inventory/tools", "Discover your first tool"],
  ])("shows the relevant setup only after %s returns an empty inventory", async (path, heading) => {
    const empty = vi.fn(async () => []);
    const api = { ...createProductionAgentSecurityAPI(), listWorkforce: undefined, listAgents: empty, listIdentities: empty, listRuntimes: empty, listTools: empty };
    render(<APIProvider><ProductionAgentSecurityView path={path} api={api} onNavigate={vi.fn()} /></APIProvider>);
    expect(screen.queryByRole("heading", { name: heading })).toBeNull();
    expect(await screen.findByRole("heading", { name: heading })).toBeVisible();
    expect(empty).toHaveBeenCalledOnce();
  });

  it("withdraws onboarding when an empty inventory becomes stale", async () => {
    const api = { ...createProductionAgentSecurityAPI(), listAgents: async () => [], listWorkforce: undefined };
    const view = (source: ProductionAgentSecurityAPI) => <APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={source} onNavigate={vi.fn()} /></APIProvider>;
    const { rerender } = render(view(api));
    expect(await screen.findByRole("heading", { name: "Discover your first agent" })).toBeVisible();
    rerender(view({ ...api, listAgents: async () => { throw new Error("disconnected"); } }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn’t refresh. Showing previous results.");
    expect(screen.queryByRole("heading", { name: "Discover your first agent" })).toBeNull();
  });

  it("renders the tenant-scoped Security Agent attention queue and routes every operational card", async () => {
    const user = userEvent.setup();
    const onNavigate = vi.fn();
    const home = { agent_count: 4, high_risk_paths: 2, verified_changes: 3, blocked_changes: 1, pending_approvals: 5, oldest_approval_age_seconds: 900, needs_human_runs: 2, failed_runs: 1, inconclusive_runs: 3, recent_contained: 4, recent_remediated: 2, healthy: false, attention_required: true } as const;
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => { throw new Error("unused"); }, getTool: async () => { throw new Error("unused"); }, getIdentity: async () => { throw new Error("unused"); }, getRuntime: async () => { throw new Error("unused"); },
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [],
      updateAgent: async () => { throw new Error("unused"); }, getHomeSummary: async () => home,
    };

    render(<APIProvider><ProductionAgentSecurityView path="/" api={api} onNavigate={onNavigate} /></APIProvider>);

    expect(await screen.findByText("Needs attention")).toBeVisible();
    for (const value of ["Critical exposures", "Pending approvals", "Needs human", "Failed or inconclusive", "Sensor coverage", "Recent containment"]) expect(screen.getByRole("button", { name: new RegExp(value) })).toBeVisible();
    expect(screen.getByText("5 · oldest 900s")).toBeVisible();
    expect(screen.getByText("6", { selector: "strong" })).toBeVisible();
    expect(screen.getByRole("alert")).toHaveTextContent("Coverage is degraded");

    await user.click(screen.getByRole("button", { name: /Pending approvals/ }));
    await user.click(screen.getByRole("button", { name: /Needs human/ }));
    await user.click(screen.getByRole("button", { name: /Sensor coverage/ }));
    expect(onNavigate.mock.calls.map(([path]) => path)).toEqual(["/protect/approvals", "/protect/security-agents", "/integrations/sensors"]);
  });

  it("loads all cursor pages with exact limit, continuation, and abort authority", async () => {
    const signal = new AbortController().signal;
    const get = vi.fn(async (_path: string, options: { params?: { query?: { cursor?: string; limit?: number } }; signal?: AbortSignal }) => ({
      data: options.params?.query?.cursor
        ? { items: [summary(ids.second, "Second")], page_info: { next_cursor: null, has_more: false } }
        : { items: [summary(ids.first, "First")], page_info: { next_cursor: "Y3Vyc29y", has_more: true } },
      response: new Response(null, { status: 200 }),
    }));
    const api = createProductionAgentSecurityAPI({ GET: get } as unknown as APIClient);

    await expect(api.listAgents(signal)).resolves.toEqual([summary(ids.first, "First"), summary(ids.second, "Second")]);
    expect(get).toHaveBeenCalledTimes(2);
    expect(get.mock.calls.map((call) => call[1])).toEqual([
      { params: { query: { cursor: undefined, limit: 100 } }, signal },
      { params: { query: { cursor: "Y3Vyc29y", limit: 100 } }, signal },
    ]);
  });

  it("loads stable detail IDs through the strict typed detail decoder", async () => {
    const value = summary(ids.first, "First");
    const detail = {
      summary: value,
      sources: [{ integration_id: "pid_30000001-0000-4000-8000-000000000001", provider: "kubernetes", source: "kubernetes", source_identifier: `sha256:${"b".repeat(64)}`, snapshot_id: "pid_40000001-0000-4000-8000-000000000001", generation: 1, evidence_id: ids.evidence, confidence_basis_points: 9500, observed_at: value.observed_at, fresh_until: value.fresh_until, projection_version: 1, winning: true }],
      evidence: [{ id: ids.evidence, checksum: `sha256:${"a".repeat(64)}`, media_type: "application/json", schema_version: "raw_v1", parser_version: "parser_v1", tool_version: "tool_v1", collected_at: value.observed_at, size_bytes: 128 }],
    };
    const get = vi.fn(async () => ({ data: detail, response: new Response(null, { status: 200 }) }));
    const api = createProductionAgentSecurityAPI({ GET: get } as unknown as APIClient);

    await expect(api.getAgent(ids.first)).resolves.toEqual(detail);
    expect(get).toHaveBeenCalledWith("/api/v1/agents/{id}", { params: { path: { id: ids.first } }, signal: undefined });
  });

  it("sends exact ownership preconditions and verifies mutation evidence", async () => {
    const mutation = { agent: { ...summary(ids.first, "First"), owner: "security", team: "platform", tags: ["critical", "production"], version: 2 }, audit_id: "pid_50000001-0000-4000-8000-000000000001" };
    const patch = vi.fn(async () => ({ data: mutation, response: new Response(null, { status: 200, headers: { ETag: '"2"', "X-Audit-ID": mutation.audit_id } }) }));
    const api = createProductionAgentSecurityAPI({ PATCH: patch } as unknown as APIClient);

    await expect(api.updateAgent(ids.first, 1, { owner: "security", team: "platform", tags: ["critical", "production"] }, "agent_11111111-1111-4111-8111-111111111111")).resolves.toEqual(mutation);
    expect(patch).toHaveBeenCalledWith("/api/v1/agents/{id}", {
      params: { path: { id: ids.first }, header: { "Idempotency-Key": "agent_11111111-1111-4111-8111-111111111111", "If-Match": '"1"', "X-CSRF-Token": "" } },
      body: { owner: "security", team: "platform", tags: ["critical", "production"] }, signal: undefined,
    });
  });

  it("reloads an exact stable detail URL and rejects ambiguous detail queries", async () => {
    captureConsoleInteraction.mockClear();
    const value = summary(ids.first, "First");
    const detail = { summary: value, sources: [], evidence: [] } as never;
    const getAgent = vi.fn(async () => detail);
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [value], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent, getTool: async () => detail, getIdentity: async () => detail, getRuntime: async () => detail,
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [],
      updateAgent: async () => ({ agent: value, audit_id: ids.evidence }),
      getHomeSummary: async () => ({ agent_count: 1, high_risk_paths: 0, verified_changes: 0, blocked_changes: 0, pending_approvals: 0, oldest_approval_age_seconds: 0, needs_human_runs: 0, failed_runs: 0, inconclusive_runs: 0, recent_contained: 0, recent_remediated: 0, healthy: true, attention_required: false }),
    };
    window.history.replaceState({}, "", `/discovery/assets?inventory=${ids.first}`);
    const navigate = vi.fn();
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} onNavigate={navigate} /></APIProvider>);
    expect(await screen.findByRole("dialog", { name: "First" })).toBeVisible();
    expect(captureConsoleInteraction.mock.calls).toEqual([["inventory_detail_opened", "agent"]]);
    expect(getAgent).toHaveBeenCalledWith(ids.first, expect.any(AbortSignal));
    expect(inventoryDetailIDFromSearch(`?inventory=${ids.first}&extra=1`)).toBe("");
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(navigate).toHaveBeenCalledWith("/discovery/assets");
  });

  it("renders production capability, relationship, session, and runtime-policy evidence", async () => {
    const user = userEvent.setup();
    const value = summary(ids.first, "First");
    const detail = { summary: value, sources: [], evidence: [] } as never;
    const getAgentCapabilities = vi.fn(async () => [{ agent_id: ids.first, target_id: ids.second, target_kind: "identity" as const, category: "identity_assume" as const, outcome: "assume" as const, state: "blocked" as const, reachable: true, evidence_ids: [ids.evidence] }]);
    const getAgentRelationships = vi.fn(async () => [{ id: ids.relationship, from_id: ids.first, to_id: ids.second, type: "uses_identity", evidence_id: ids.evidence }]);
    const listAgentSessions = vi.fn(async () => [{ id: ids.session, agent_id: ids.first, started_at: "2026-08-19T01:00:00Z" }]);
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [value], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => detail, getTool: async () => detail, getIdentity: async () => detail, getRuntime: async () => detail,
      getAgentCapabilities, getAgentRelationships, listAgentSessions,
      updateAgent: async () => ({ agent: value, audit_id: ids.evidence }),
      getHomeSummary: async () => ({ agent_count: 1, high_risk_paths: 0, verified_changes: 0, blocked_changes: 0, pending_approvals: 0, oldest_approval_age_seconds: 0, needs_human_runs: 0, failed_runs: 0, inconclusive_runs: 0, recent_contained: 0, recent_remediated: 0, healthy: true, attention_required: false }),
    };
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} onNavigate={() => undefined} /></APIProvider>);
    await user.click(await screen.findByRole("button", { name: "Open First" }));
    await user.click(await screen.findByRole("tab", { name: "Access" }));
    expect(screen.getByRole("heading", { name: "Runtime policy coverage" })).toBeVisible();
    await user.click(screen.getByText("Capability records (1)"));
    expect(screen.getByText(/identity_assume.*blocked.*assume/)).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Relationships" }));
    await user.click(screen.getByText("Recorded relationships (1)"));
    expect(screen.getByText(/uses_identity/)).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Activity" }));
    expect(screen.getByRole("heading", { name: "Sessions" })).toBeVisible();
    expect(screen.getByText(ids.session)).toBeVisible();
    expect(getAgentCapabilities).toHaveBeenCalledWith(ids.first, expect.any(AbortSignal));
    expect(getAgentRelationships).toHaveBeenCalledWith(ids.first, expect.any(AbortSignal));
    expect(listAgentSessions).toHaveBeenCalledWith(ids.first, expect.any(AbortSignal));
  });

  it("updates scoped ownership with canonical tags from the production drawer", async () => {
    const user = userEvent.setup();
    const value = summary(ids.first, "First");
    const detail = { summary: value, sources: [], evidence: [] } as never;
    const updateAgent = vi.fn(async (_id: string, _version: number, input: { owner: string; team: string; tags: readonly string[] }) => ({ agent: { ...value, ...input, version: 2 }, audit_id: ids.evidence }));
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [value], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => detail, getTool: async () => detail, getIdentity: async () => detail, getRuntime: async () => detail,
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [], updateAgent,
      getHomeSummary: async () => ({ agent_count: 1, high_risk_paths: 0, verified_changes: 0, blocked_changes: 0, pending_approvals: 0, oldest_approval_age_seconds: 0, needs_human_runs: 0, failed_runs: 0, inconclusive_runs: 0, recent_contained: 0, recent_remediated: 0, healthy: true, attention_required: false }),
    };
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} canWrite onNavigate={() => undefined} /></APIProvider>);
    await user.click(await screen.findByRole("button", { name: "Open First" }));
    await user.click(await screen.findByRole("tab", { name: "Ownership" }));
    await user.type(screen.getByLabelText("Owner"), "security");
    await user.type(screen.getByLabelText("Team"), "platform");
    await user.type(screen.getByRole("textbox", { name: /^Tags/ }), "production, critical");
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    expect(screen.queryByRole("button", { name: "Save ownership" })).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Ownership" }));
    expect(screen.getByLabelText("Owner")).toHaveValue("security");
    await user.click(screen.getByRole("button", { name: "Save ownership" }));
    await waitFor(() => expect(updateAgent).toHaveBeenCalledWith(ids.first, 1, { owner: "security", team: "platform", tags: ["critical", "production"] }, expect.stringMatching(/^agent_/)));
    expect(await screen.findByText("Ownership saved.")).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    const overview = screen.getByRole("region", { name: "Record summary" });
    expect(within(overview).getByText("security")).toBeVisible();
    expect(within(overview).getByText("platform")).toBeVisible();
  });

  it("labels agents found by Microsoft and Salesforce", async () => {
    const found = (id: string, name: string, provider: "microsoft" | "salesforce", sourceKind: string, platform: string) => ({ ...summary(id, name), provider, source_kind: sourceKind, discovery: { method: "provider_api" as const, platform, signals: [] }, management_state: "unmanaged" as const, last_activity_at: null, activity_state: "unknown" as const });
    const entra = found(ids.first, "Invoice agent", "microsoft", "microsoft_agent_identity", "entra_agent_identity");
    const copilot = found(ids.second, "HR copilot", "microsoft", "microsoft_copilot_agent", "copilot_studio");
    const agentforce = found(ids.relationship, "Service agent", "salesforce", "salesforce_agent", "agentforce");
    const assistant = { ...found(ids.session, "Connected assistant", "microsoft", "microsoft_ai_application", "saas_assistant"), discovery: { method: "inferred" as const, platform: "saas_assistant", signals: ["app:chatgpt"] } };
    const detail = { summary: entra, sources: [], evidence: [] } as never;
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [entra, copilot, agentforce, assistant], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => detail, getTool: async () => detail, getIdentity: async () => detail, getRuntime: async () => detail,
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [],
      updateAgent: async () => ({ agent: entra, audit_id: ids.evidence }),
      getHomeSummary: async () => { throw new Error("unused"); },
    };
    window.history.replaceState({}, "", "/discovery/assets");
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} onNavigate={() => undefined} /></APIProvider>);
    expect(await screen.findByRole("row", { name: /Invoice agent.*Microsoft · Entra agent identity.*Provider record.*Unmanaged/ })).toBeVisible();
    expect(screen.getByRole("row", { name: /HR copilot.*Microsoft · Copilot Studio agent.*Provider record.*Unmanaged/ })).toBeVisible();
    expect(screen.getByRole("row", { name: /Service agent.*Salesforce · Agentforce agent.*Provider record.*Unmanaged/ })).toBeVisible();
    expect(screen.getByRole("row", { name: /Connected assistant.*Microsoft · SaaS assistant.*Inferred from signals.*Unmanaged/ })).toBeVisible();
  });

  it("shows where each agent was found and filters to the unmanaged ones", async () => {
    const user = userEvent.setup();
    const declared = summary(ids.first, "Declared");
    const shadow = { ...summary(ids.second, "Shadow"), provider: "okta" as const, source_kind: "okta_ai_application", discovery: { method: "inferred" as const, platform: "saas_assistant", signals: ["app:chatgpt"] }, management_state: "unmanaged" as const, last_activity_at: null, activity_state: "unknown" as const };
    const detail = { summary: shadow, sources: [], evidence: [] } as never;
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [declared, shadow], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => detail, getTool: async () => detail, getIdentity: async () => detail, getRuntime: async () => detail,
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [],
      updateAgent: async () => ({ agent: shadow, audit_id: ids.evidence }),
      getHomeSummary: async () => { throw new Error("unused"); },
    };
    window.history.replaceState({}, "", "/discovery/assets");
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} onNavigate={() => undefined} /></APIProvider>);
    expect(await screen.findByRole("row", { name: /Declared.*Kubernetes · workload.*Declared by owner.*Managed/ })).toBeVisible();
    expect(screen.getByRole("row", { name: /Shadow.*Okta · SaaS assistant.*Inferred from signals.*Unmanaged/ })).toBeVisible();
    expect(screen.getByRole("button", { name: "All agents (2)" })).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByRole("button", { name: "Unmanaged (1)" }));
    expect(screen.queryByRole("button", { name: "Open Declared" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Open Shadow" }));
    expect(await screen.findByText("How it was found")).toBeVisible();
    expect(screen.getByText(/Unmanaged: no owner has claimed this agent/)).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Evidence" }));
    await user.click(screen.getByText("Discovery signals (1)"));
    expect(screen.getByRole("list", { name: "Discovery signals" })).toHaveTextContent("app:chatgpt");
  });

  it("names Google Cloud agents by what they are there and explains an IAM signal", async () => {
    const user = userEvent.setup();
    const gcp = (id: string, name: string, sourceKind: string, method: "provider_api" | "inferred", platform: string, signals: readonly string[]) =>
      ({ ...summary(id, name), provider: "gcp" as const, source_kind: sourceKind, discovery: { method, platform, signals: [...signals] }, management_state: "unmanaged" as const, last_activity_at: null, activity_state: "unknown" as const });
    const engine = gcp(ids.first, "Refund agent", "gcp_agent_engine", "provider_api", "vertex_ai_agent_engine", []);
    const service = gcp(ids.second, "support-bot", "gcp_inferred_agent", "inferred", "cloud_run_service", ["env:anthropic", "iam:vertex_ai_user", "invoke:vertex_ai_model"]);
    const enterprise = gcp(ids.session, "Expense helper", "gcp_gemini_enterprise_agent", "provider_api", "gemini_enterprise", []);
    const detail = { summary: service, sources: [], evidence: [] } as never;
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [engine, service, enterprise], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => detail, getTool: async () => detail, getIdentity: async () => detail, getRuntime: async () => detail,
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [],
      updateAgent: async () => ({ agent: service, audit_id: ids.evidence }),
      getHomeSummary: async () => { throw new Error("unused"); },
    };
    window.history.replaceState({}, "", "/discovery/assets");
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} onNavigate={() => undefined} /></APIProvider>);
    expect(await screen.findByRole("row", { name: /Refund agent.*Google Cloud · Vertex AI Agent Engine.*Provider record.*Unmanaged/ })).toBeVisible();
    expect(screen.getByRole("row", { name: /support-bot.*Google Cloud · Cloud Run service.*Inferred from signals.*Unmanaged/ })).toBeVisible();
    expect(screen.getByRole("row", { name: /Expense helper.*Google Cloud · Gemini Enterprise agent.*Provider record.*Unmanaged/ })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Open support-bot" }));
    await user.click(await screen.findByRole("tab", { name: "Evidence" }));
    await user.click(screen.getByText("Discovery signals (3)"));
    const items = (await screen.findByRole("list", { name: "Discovery signals" })).querySelectorAll("li");
    expect(items[0]).toHaveTextContent(/^env:anthropic$/);
    expect(items[1]).toHaveTextContent("iam:vertex_ai_user · The workload identity’s roles or policies allow model calls.");
    expect(items[2]).toHaveTextContent("invoke:vertex_ai_model · The provider’s audit log recorded a model invocation by this identity.");
  });

  it("says a runtime egress signal was seen by the node sensor", async () => {
    const user = userEvent.setup();
    const runtime = { ...summary(ids.second, "shop/support-bot"), source_kind: "kubernetes_inferred_agent", discovery: { method: "inferred" as const, platform: "kubernetes_workload", signals: ["egress:anthropic", "env:openai", "invoke:bedrock_model", "model:openai", "surface:model_serving"] }, management_state: "unmanaged" as const, last_activity_at: null, activity_state: "unknown" as const };
    const detail = { summary: runtime, sources: [], evidence: [] } as never;
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [runtime], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => detail, getTool: async () => detail, getIdentity: async () => detail, getRuntime: async () => detail,
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [],
      updateAgent: async () => ({ agent: runtime, audit_id: ids.evidence }),
      getHomeSummary: async () => { throw new Error("unused"); },
    };
    window.history.replaceState({}, "", "/discovery/assets");
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} onNavigate={() => undefined} /></APIProvider>);
    await user.click(await screen.findByRole("button", { name: "Open shop/support-bot" }));
    await user.click(await screen.findByRole("tab", { name: "Evidence" }));
    await user.click(screen.getByText("Discovery signals (5)"));
    const signals = await screen.findByRole("list", { name: "Discovery signals" });
    const items = signals.querySelectorAll("li");
    expect(items[0]).toHaveTextContent("egress:anthropic · Workload DNS and network connection observed at runtime.");
    expect(items[1]).toHaveTextContent(/^env:openai$/);
    expect(items[2]).toHaveTextContent("invoke:bedrock_model · The provider’s audit log recorded a model invocation by this identity.");
    // The two signal classes a SaaS platform's own API states.
    expect(items[3]).toHaveTextContent("model:openai · The provider’s API names the model service this object serves or calls.");
    expect(items[4]).toHaveTextContent("surface:model_serving · The provider’s API lists this object under one of its AI features.");
  });

  it("dismisses a found agent with the checkbox and never shows the reserved tag in the Tags field", async () => {
    const user = userEvent.setup();
    const shadow = { ...summary(ids.second, "Shadow"), owner: "security", team: "platform", tags: ["critical"], provider: "okta" as const, source_kind: "okta_ai_application", discovery: { method: "inferred" as const, platform: "saas_assistant", signals: ["app:chatgpt"] }, management_state: "managed" as const, last_activity_at: null, activity_state: "unknown" as const };
    const updateAgent = vi.fn(async (_id: string, version: number, input: { owner: string; team: string; tags: readonly string[] }) => ({ agent: { ...shadow, ...input, management_state: input.tags.includes("not-an-agent") ? "dismissed" as const : "managed" as const, version: version + 1 }, audit_id: ids.evidence }));
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [shadow], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => ({ summary: shadow, sources: [], evidence: [] }) as never, getTool: async () => { throw new Error("unused"); }, getIdentity: async () => { throw new Error("unused"); }, getRuntime: async () => { throw new Error("unused"); },
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [], updateAgent,
      getHomeSummary: async () => { throw new Error("unused"); },
    };
    window.history.replaceState({}, "", "/discovery/assets");
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} canWrite onNavigate={() => undefined} /></APIProvider>);
    await user.click(await screen.findByRole("button", { name: "Open Shadow" }));
    await user.click(await screen.findByRole("tab", { name: "Ownership" }));
    const checkbox = screen.getByRole("checkbox", { name: "Not an agent" });
    expect(checkbox).not.toBeChecked();
    expect(screen.getByText(/An owner and team are required\./)).toBeVisible();
    expect(screen.getByRole("textbox", { name: /^Tags/ })).toHaveValue("critical");
    expect(screen.queryByRole("button", { name: /^Dismissed/ })).toBeNull();

    await user.click(checkbox);
    await user.click(screen.getByRole("button", { name: "Save ownership" }));
    await waitFor(() => expect(updateAgent).toHaveBeenLastCalledWith(ids.second, 1, { owner: "security", team: "platform", tags: ["critical", "not-an-agent"] }, expect.stringMatching(/^agent_/)));
    expect(within(screen.getByRole("dialog", { name: "Shadow" })).getByText("Dismissed")).toBeVisible();
    expect(screen.getByRole("checkbox", { name: "Not an agent" })).toBeChecked();
    expect(screen.getByRole("textbox", { name: /^Tags/ })).toHaveValue("critical");

    // Unchecking sends the same update without the tag.
    await user.click(screen.getByRole("checkbox", { name: "Not an agent" }));
    await user.click(screen.getByRole("button", { name: "Save ownership" }));
    await waitFor(() => expect(updateAgent).toHaveBeenLastCalledWith(ids.second, 2, { owner: "security", team: "platform", tags: ["critical"] }, expect.stringMatching(/^agent_/)));
    expect(within(screen.getByRole("dialog", { name: "Shadow" })).getByText("Managed")).toBeVisible();
  });

  it("keeps the reserved tag out of the Tags field of an agent that arrives dismissed, and out of what a person types", async () => {
    const user = userEvent.setup();
    const dismissed = { ...summary(ids.second, "Shadow"), owner: "security", team: "platform", tags: ["critical", "not-an-agent"], provider: "aws" as const, source_kind: "aws_inferred_agent", discovery: { method: "inferred" as const, platform: "lambda_function", signals: ["env:openai"] }, management_state: "dismissed" as const, last_activity_at: null, activity_state: "unknown" as const };
    const updateAgent = vi.fn(async (_id: string, version: number, input: { owner: string; team: string; tags: readonly string[] }) => ({ agent: { ...dismissed, ...input, version: version + 1 }, audit_id: ids.evidence }));
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [dismissed], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => ({ summary: dismissed, sources: [], evidence: [] }) as never, getTool: async () => { throw new Error("unused"); }, getIdentity: async () => { throw new Error("unused"); }, getRuntime: async () => { throw new Error("unused"); },
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [], updateAgent,
      getHomeSummary: async () => { throw new Error("unused"); },
    };
    window.history.replaceState({}, "", "/discovery/assets");
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} canWrite onNavigate={() => undefined} /></APIProvider>);
    // The only agent is dismissed: the agent list is empty and says why.
    expect(await screen.findByRole("button", { name: "All agents (0)" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByText("Every discovered agent was dismissed.")).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Discover your first agent" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Dismissed (1)" }));
    await user.click(screen.getByRole("button", { name: "Open Shadow" }));
    await user.click(await screen.findByRole("tab", { name: "Ownership" }));
    expect(screen.getByRole("checkbox", { name: "Not an agent" })).toBeChecked();
    const tags = screen.getByRole("textbox", { name: /^Tags/ });
    expect(tags).toHaveValue("critical");
    // Typing the reserved tag does not smuggle it past the checkbox.
    await user.type(tags, ", not-an-agent, production");
    await user.click(screen.getByRole("checkbox", { name: "Not an agent" }));
    await user.click(screen.getByRole("button", { name: "Save ownership" }));
    await waitFor(() => expect(updateAgent).toHaveBeenCalledWith(ids.second, 1, { owner: "security", team: "platform", tags: ["critical", "production"] }, expect.stringMatching(/^agent_/)));
  });

  it("offers no dismissal for a declared agent, for a reader, or for other inventory", async () => {
    const user = userEvent.setup();
    const declared = { ...summary(ids.first, "Declared"), owner: "security", team: "platform", tags: ["not-an-agent"] };
    const shadow = { ...summary(ids.second, "Shadow"), provider: "okta" as const, source_kind: "okta_ai_application", discovery: { method: "inferred" as const, platform: "saas_assistant", signals: ["app:chatgpt"] }, management_state: "unmanaged" as const, last_activity_at: null, activity_state: "unknown" as const };
    const updateAgent = vi.fn(async (_id: string, version: number, input: { owner: string; team: string; tags: readonly string[] }) => ({ agent: { ...declared, ...input, version: version + 1 }, audit_id: ids.evidence }));
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [declared, shadow], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async (id) => ({ summary: id === ids.first ? declared : shadow, sources: [], evidence: [] }) as never, getTool: async () => { throw new Error("unused"); }, getIdentity: async () => { throw new Error("unused"); }, getRuntime: async () => { throw new Error("unused"); },
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [], updateAgent,
      getHomeSummary: async () => { throw new Error("unused"); },
    };
    window.history.replaceState({}, "", "/discovery/assets");
    const writer = render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} canWrite onNavigate={() => undefined} /></APIProvider>);
    // The tag on a declared agent is an ordinary tag: it stays managed and listed.
    expect(await screen.findByRole("row", { name: /Declared.*Declared by owner.*Managed/ })).toBeVisible();
    expect(screen.getByRole("button", { name: "All agents (2)" })).toBeVisible();
    expect(screen.queryByRole("button", { name: /^Dismissed/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Open Declared" }));
    await user.click(await screen.findByRole("tab", { name: "Ownership" }));
    expect(screen.getByLabelText("Owner")).toHaveValue("security");
    expect(screen.queryByRole("checkbox", { name: "Not an agent" })).toBeNull();
    writer.unmount();

    window.history.replaceState({}, "", "/discovery/assets");
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} onNavigate={() => undefined} /></APIProvider>);
    await user.click(await screen.findByRole("button", { name: "Open Shadow" }));
    expect(await screen.findByText("How it was found")).toBeVisible();
    expect(screen.queryByRole("checkbox", { name: "Not an agent" })).toBeNull();
  });

  it("lists dismissed agents under their own filter and leaves them out of the agent list", async () => {
    const user = userEvent.setup();
    const declared = summary(ids.first, "Declared");
    const shadow = { ...summary(ids.second, "Shadow"), provider: "okta" as const, source_kind: "okta_ai_application", discovery: { method: "inferred" as const, platform: "saas_assistant", signals: ["app:chatgpt"] }, management_state: "unmanaged" as const, last_activity_at: null, activity_state: "unknown" as const };
    const falsePositive = { ...summary(ids.relationship, "Report job"), owner: "security", team: "platform", tags: ["not-an-agent"], provider: "aws" as const, source_kind: "aws_inferred_agent", discovery: { method: "inferred" as const, platform: "lambda_function", signals: ["env:openai"] }, management_state: "dismissed" as const, last_activity_at: null, activity_state: "unknown" as const };
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [declared, shadow, falsePositive], listTools: async () => [], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => ({ summary: falsePositive, sources: [], evidence: [] }) as never, getTool: async () => { throw new Error("unused"); }, getIdentity: async () => { throw new Error("unused"); }, getRuntime: async () => { throw new Error("unused"); },
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [],
      updateAgent: async () => ({ agent: falsePositive, audit_id: ids.evidence }),
      getHomeSummary: async () => { throw new Error("unused"); },
    };
    window.history.replaceState({}, "", "/discovery/assets");
    render(<APIProvider><ProductionAgentSecurityView path="/discovery/assets" api={api} onNavigate={() => undefined} /></APIProvider>);
    expect(await screen.findByRole("button", { name: "All agents (2)" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getAllByRole("button", { name: /^(All agents|Unmanaged|Dismissed) \(\d+\)$/ }).map((button) => button.textContent)).toEqual(["All agents (2)", "Unmanaged (1)", "Dismissed (1)"]);
    expect(screen.getByRole("button", { name: "Open Declared" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Open Shadow" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Open Report job" })).toBeNull();

    await user.click(screen.getByRole("button", { name: "Unmanaged (1)" }));
    expect(screen.queryByRole("button", { name: "Open Report job" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Open Declared" })).toBeNull();

    await user.click(screen.getByRole("button", { name: "Dismissed (1)" }));
    expect(screen.getByRole("button", { name: "Dismissed (1)" })).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByRole("row", { name: /Report job.*AWS · Lambda function.*Inferred from signals.*Dismissed.*security/ })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Open Declared" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Open Shadow" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Open Report job" }));
    expect(await screen.findByText(/Dismissed: marked as not an agent/)).toBeVisible();
  });

  it("opens a linked tool in the Tools tab and shows its provider without agent-only columns", async () => {
    const tool = { ...summary(ids.first, "Gateway"), kind: "tool" as const, provider: "aws" as const, source_kind: "aws_agentcore_gateway", discovery: { method: "provider_api" as const, platform: "aws_agentcore_gateway", signals: [] }, management_state: "not_applicable" as const, last_activity_at: null, activity_state: "not_applicable" as const };
    const api: ProductionAgentSecurityAPI = {
      listAgents: async () => [], listTools: async () => [tool], listIdentities: async () => [], listRuntimes: async () => [],
      getAgent: async () => { throw new Error("unused"); }, getTool: async () => ({ summary: tool, sources: [], evidence: [] }), getIdentity: async () => { throw new Error("unused"); }, getRuntime: async () => { throw new Error("unused"); },
      getAgentCapabilities: async () => [], getAgentRelationships: async () => [], listAgentSessions: async () => [],
      updateAgent: async () => { throw new Error("unused"); }, getHomeSummary: async () => { throw new Error("unused"); },
    };
    const mcpAPI = { listMCPServers: async () => [], listMCPRegistry: async () => [], putMCPRegistryEntry: vi.fn(), getAgentAccess: vi.fn() };
    window.history.replaceState({}, "", `/inventory/tools?inventory=${tool.id}`);
    render(<APIProvider><ProductionAgentSecurityView path="/inventory/tools" api={api} mcpAPI={mcpAPI} onNavigate={() => undefined} /></APIProvider>);
    expect(await screen.findByRole("dialog", { name: "Gateway" })).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(screen.getByRole("tab", { name: /Tools/, selected: true })).toBeVisible();
    window.history.replaceState({}, "", "/");
    expect(await screen.findByRole("row", { name: /Gateway AWS Unowned/ })).toBeVisible();
    expect(screen.queryByRole("columnheader", { name: "Found by" })).toBeNull();
    expect(screen.queryByRole("group", { name: "Agent filter" })).toBeNull();
  });
});
