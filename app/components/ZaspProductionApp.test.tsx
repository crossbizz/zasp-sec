import { act, configure, getConfig, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { ZaspProductionApp } from "./ZaspProductionApp";

// Keep the real provider/client/session flow; expose only its existing cache
// invalidation operation so the production route must consume its generation.
vi.mock("../api/APIProvider", async importOriginal => {
  const actual = await importOriginal<typeof import("../api/APIProvider")>();
  function InvalidationControl() {
    const api = actual.useAPI();
    return <button onClick={() => api.clearQueryCache()}>Invalidate test query cache</button>;
  }
  return { ...actual, APIProvider: (props: React.ComponentProps<typeof actual.APIProvider>) => <actual.APIProvider {...props}><InvalidationControl />{props.children}</actual.APIProvider> };
});

const originalWait = getConfig().asyncUtilTimeout;
// Production navigation loads session authorization, then the selected record.
beforeAll(() => configure({ asyncUtilTimeout: 3_000 }));
afterAll(() => configure({ asyncUtilTimeout: originalWait }));

const organization = "pid_10000001-0000-4000-8000-000000000001";
const workspace = "pid_10000002-0000-4000-8000-000000000002";
const environment = "pid_10000003-0000-4000-8000-000000000003";
const principal = "pid_10000004-0000-4000-8000-000000000004";
const otherPrincipal = "pid_10000005-0000-4000-8000-000000000005";
function json(body: unknown, status = 200) { return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }); }
function bootstrap(actor: string) {
  return { principal: { id: actor, organization_id: organization, organization_reference: "organization-live", member_reference: "member-live", role: "security_admin", active: true }, organization_id: organization, workspace_id: workspace, environment_id: environment, permissions: ["view", "view_audit"], capabilities: ["audit.read"], csrf_token: "cccccccccccccccccccccccccccccccc", fresh_auth_expires_at: "2000-01-01T00:00:00Z", correlation_id: principal };
}
function inventoryDetailFixture(id: string, kind: string, name: string) {
  const summary = { id, name, kind, owner: "support", team: "platform", tags: [], evidence_id: principal, confidence_basis_points: 9500, first_seen: "2026-09-17T00:00:00Z", last_seen: "2026-09-17T00:01:00Z", observed_at: "2026-09-17T00:01:00Z", fresh_until: "2026-09-17T00:15:00Z", freshness_state: "fresh", version: 1, provider: "kubernetes", source_kind: kind === "agent" ? "kubernetes_agent" : "kubernetes_resource", discovery: { method: kind === "agent" ? "declared" : "provider_api", platform: kind === "agent" ? "kubernetes_agent" : "kubernetes_resource", signals: [] }, management_state: kind === "agent" ? "managed" : "not_applicable", last_activity_at: null, activity_state: kind === "agent" ? "unknown" : "not_applicable" };
  return { summary,
    sources: [{ integration_id: otherPrincipal, provider: "kubernetes", source: "kubernetes", source_identifier: `sha256:${"b".repeat(64)}`, snapshot_id: otherPrincipal, generation: 1, evidence_id: principal, confidence_basis_points: 9500, observed_at: summary.observed_at, fresh_until: summary.fresh_until, projection_version: 1, winning: true }],
    evidence: [{ id: principal, checksum: `sha256:${"a".repeat(64)}`, media_type: "application/json", schema_version: "raw_v1", parser_version: "parser_v1", tool_version: "tool_v1", collected_at: summary.observed_at, size_bytes: 128 }],
  };
}
function page(action: string) {
  return json({ items: [{ id: principal, workspace_id: workspace, environment_id: environment, actor_id: principal, action, target_id: principal, outcome: "succeeded", metadata: {}, occurred_at: "2026-09-12T00:00:00Z" }], page_info: { has_more: true, next_cursor: "next-cursor" } });
}

describe("production scoped activity navigation", () => {
  it.each([false, true])("T-F07 opens the same scoped exception and evidence from Approvals (reviewer %s)", async (reviewer) => {
    window.history.replaceState({}, "", "/protect/approvals");
    const findingID = "pid_10000006-0000-4000-8000-000000000006";
    const occurrenceID = "pid_10000007-0000-4000-8000-000000000007";
    const evidenceID = "pid_10000008-0000-4000-8000-000000000008";
    const requestID = "pid_10000009-0000-4000-8000-000000000009";
    const seen = "2026-12-02T00:00:00Z";
    const occurrence = { id: occurrenceID, surface: "repository", location: "src/first.ts", severity: "high", disposition: "active",
      first_seen: seen, last_seen: seen, evidence_ids: [evidenceID],
      exception_request: { id: requestID, state: "pending", requester_id: otherPrincipal, reason: "Migrate the approved scope", expires_at: "2026-12-13T00:00:00Z" } };
    const finding = { id: findingID, source: "code_cloud", title: "Scoped dependency finding", severity: "high", status: "open", version: 2,
      created_at: seen, updated_at: seen, evidence_ids: [evidenceID], risk_factors: [], finding_type: "dependencies", priority: "high",
      first_seen: seen, sla_due: "2026-12-13T00:00:00Z", refinement: { bucket: "awaiting_context", reason: "Review source", rule_version: "code-cloud-v1",
        confidence: "unknown", coverage: "source" }, occurrences: [occurrence] };
    const detailRequests: string[] = [];
    const empty = { items: [], page_info: { has_more: false, next_cursor: null } };
    vi.stubGlobal("fetch", async (request: Request) => {
      const url = new URL(request.url);
      if (url.pathname === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal),
        permissions: reviewer ? ["view", "manage_workflows"] : ["view"], capabilities: ["findings.read"] });
      if (url.pathname === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (url.pathname === "/api/v1/agents") return json(empty);
      expect(request.headers.get("X-Zasp-Expected-Scope")).toBe(`${organization}/${workspace}/${environment}`);
      if (url.pathname === "/api/v1/findings") {
        expect(url.searchParams.get("risk_exceptions")).toBe("true");
        expect(url.searchParams.get("limit")).toBe("25");
        if (url.searchParams.get("cursor") === "cGFq") return json(empty);
        return json({ items: [finding], page_info: { has_more: true, next_cursor: "cGFq" } });
      }
      if (url.pathname === `/api/v1/findings/${findingID}`) {
        detailRequests.push(url.pathname);
        return new Response(JSON.stringify(finding), { headers: { "Content-Type": "application/json", ETag: '"2"' } });
      }
      throw new Error(`Unexpected request ${url.pathname}`);
    });
    const view = render(<ZaspProductionApp />);
    expect(await screen.findByRole("heading", { name: "Risk exception approvals" })).toBeVisible();
    const row = await screen.findByRole("row", { name: /Scoped dependency finding.*Pending independent review/ });
    await userEvent.click(within(row).getByText("Evidence and occurrence"));
    expect(within(row).getByText(evidenceID)).toBeVisible();
    expect(detailRequests).toEqual([]);
    await userEvent.click(screen.getByRole("button", { name: "Next requests" }));
    expect(await screen.findByText("No visible risk exception requests.")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Previous requests" }));
    const link = await screen.findByRole("link", { name: reviewer ? "Review in Findings" : "Open finding occurrence" });
    expect(new URL(link.getAttribute("href") ?? "", window.location.origin).searchParams.get("occurrence_id")).toBe(occurrenceID);
    await userEvent.click(link);
    const drawer = await screen.findByRole("dialog", { name: finding.title });
    expect(within(drawer).getByRole("tab", { name: "Evidence" })).toHaveAttribute("aria-selected", "true");
    expect(within(drawer).getByText(/Migrate the approved scope/)).toBeVisible();
    expect(Boolean(within(drawer).queryByRole("button", { name: "Approve exception" }))).toBe(reviewer);
    expect(detailRequests).toEqual([`/api/v1/findings/${findingID}`]);
    view.unmount();
    vi.unstubAllGlobals();
  });


  it("T-F05 opens an Overview count in the matching authorized Findings queue", async () => {
    window.history.replaceState({}, "", "/");
    const findingPathQueries: URLSearchParams[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const url = new URL(request.url);
      if (url.pathname === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["inventory.read", "findings.read"] });
      if (url.pathname === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (url.pathname === "/api/v1/home/summary") return json({
        agent_count: 1, high_risk_paths: 0, verified_changes: 0, blocked_changes: 0, pending_approvals: 0,
        oldest_approval_age_seconds: 0, needs_human_runs: 0, failed_runs: 0, inconclusive_runs: 0,
        recent_contained: 0, recent_remediated: 0, healthy: true, attention_required: false,
      });
      if (url.pathname === "/api/v1/agents") return json({ items: [], page_info: { has_more: false, next_cursor: null } });
      if (url.pathname === "/api/v1/findings") {
        findingPathQueries.push(url.searchParams);
        expect(request.headers.get("X-Zasp-Expected-Scope")).toBe(`${organization}/${workspace}/${environment}`);
        return json({ items: [{
          id: otherPrincipal, source: "code_cloud", title: "Authorized dependency", severity: "high", priority: "high", status: "open",
          owner: "Support Platform", finding_type: "dependencies", evidence_ids: [principal], risk_factors: [], version: 1,
          created_at: "2026-09-16T00:00:00Z", updated_at: "2026-09-16T00:00:00Z", first_seen: "2026-09-16T00:00:00Z",
          refinement: { bucket: "prioritized", reason: "Production evidence is current.", confidence: "high", coverage: "production", rule_version: "code-cloud-v1" },
        }], page_info: { has_more: false, next_cursor: null }, summary: {
          total_groups: 1, prioritized_groups: 1, awaiting_context_groups: 0, fully_suppressed_groups: 0, verified_groups: 0,
          open_groups: 1, auto_ignored_groups: 0, new_groups: 1, recently_verified_groups: 0, filtered_groups: 1, filtered_occurrences: 0,
          timezone: "UTC", window_start: "2026-09-10T00:00:00Z", window_end: "2026-09-17T00:00:00Z",
        } });
      }
      throw new Error(`Unexpected request ${url.pathname}`);
    });
    render(<ZaspProductionApp />);
    await userEvent.click(await screen.findByRole("button", { name: /^Open groups/ }));
    expect(await screen.findByRole("button", { name: "Open Authorized dependency" })).toBeVisible();
    expect(window.location.search).toContain("queue=open");
    expect(findingPathQueries.map(query => [query.get("view"), query.get("queue")])).toEqual([["refined", null], ["all", "open"]]);
  }, 15_000);

  it("opens the calibration CLI link at the export form, including when metrics are unavailable", async () => {
    window.history.replaceState({}, "", "/protect/guardrails?tab=calibration#calibration-exports");
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["policies.read", "compliance.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      return json({ code: "unavailable", message: "Temporarily unavailable", retryable: true, correlation_id: principal }, 503);
    });
    render(<ZaspProductionApp />);
    expect(await screen.findByRole("heading", { name: "Export calibration labels" })).toBeVisible();
    expect(screen.getByRole("tab", { name: "Calibration" })).toHaveAttribute("aria-selected", "true");
    expect(document.activeElement).toHaveAttribute("id", "calibration-exports");
    expect(screen.getByRole("button", { name: "Verify identity to export" })).toBeVisible();
  });
  it.each([
    ["organization_admin", true],
    ["security_admin", false],
    ["compliance_viewer", false],
  ] as const)("shows framework import for the active organization administrator (%s)", async (role, allowed) => {
    window.history.replaceState({}, "", "/compliance/evidence");
    const session = bootstrap(principal);
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json({
        ...session, principal: { ...session.principal, role },
        capabilities: ["compliance.read", "identity.manage"],
        permissions: ["view", "view_audit", "view_compliance", "manage_identity"],
      });
      if (path === "/api/v1/compliance/editions") return json({items: []});
      if (path.startsWith("/api/v1/compliance/")) return json({ items: [], page_info: { has_more: false, next_cursor: null } });
      return json({ code: "unavailable", message: "Temporarily unavailable", retryable: true, correlation_id: principal }, 503);
    });
    render(<ZaspProductionApp />);
    await screen.findByRole("heading", { name: "Compliance evidence" });
    if (allowed) expect(screen.getByRole("button", { name: "Import framework" })).toBeVisible();
    else expect(screen.queryByRole("button", { name: "Import framework" })).toBeNull();
  });
  it.each([
    { canExport: true, canExportPeriod: true },
    { canExport: true, canExportPeriod: false },
    { canExport: false, canExportPeriod: true },
    { canExport: false, canExportPeriod: false },
  ])("shows each installed compliance export capability ($canExport, $canExportPeriod)", async ({ canExport, canExportPeriod }) => {
    window.history.replaceState({}, "", "/compliance/evidence");
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json({
        ...bootstrap(principal), permissions: ["view", "view_audit", "view_compliance"],
        capabilities: ["compliance.read", ...(canExport ? ["compliance.exports"] : []), ...(canExportPeriod ? ["compliance.code-cloud-period"] : [])],
      });
      const control = { id: "soc2-policy", framework: "soc2_security", name: "Policy definition",
        evidence_ids: [], fresh_until: "2026-11-28T00:00:00Z", freshness: "missing" };
      const items = path === "/api/v1/compliance/controls" ? [control] : [];
      return json({ items, page_info: { has_more: false, next_cursor: null } });
    });
    render(<ZaspProductionApp />);
    await screen.findByRole("heading", { name: canExport ? "Evidence exports" : "Evidence exports unavailable" });
    expect(Boolean(screen.queryByRole("button", { name: "Create evidence export" }))).toBe(canExport);
    expect(Boolean(screen.queryByRole("heading", { name: "Code-to-cloud period evidence" }))).toBe(canExportPeriod);
  });
  it("keeps the scoped compliance detail when skipping navigation and reloading", async () => {
    window.history.replaceState({}, "", `/compliance/evidence?source_kind=administration&source_id=audit:42&source_version=1&organization_id=${organization}&workspace_id=${workspace}&environment_id=${environment}`);
    const reads: string[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname; reads.push(path);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), permissions: ["view", "view_audit", "view_compliance"], capabilities: ["compliance.read", "audit.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (decodeURIComponent(path) === "/api/v1/compliance/evidence/administration/audit:42") return json({ record: { id: "audit:42", asset_id: "audit:42", source: "audit", at: "2026-09-17T00:00:00Z", target: { source_kind: "administration", source_id: "audit:42", source_version: 1 }, metadata: { action: "membership.updated", status: "succeeded" } }, freshness: "fresh", organization_id: organization, workspace_id: workspace, environment_id: environment });
      throw new Error("Unexpected compliance route request");
    });
    const view = render(<ZaspProductionApp />);
    expect(await screen.findByRole("heading", { name: "Evidence source" })).toBeVisible();
    expect(screen.getByText(/membership.updated/)).toBeVisible();
    const detailURL = window.location.href;
    const main = screen.getByRole("main");
    main.scrollTop = 320;
    screen.getByRole("link", { name: "Skip to content" }).focus();
    await userEvent.keyboard("{Enter}");
    expect(main).toHaveFocus();
    expect(main.scrollTop).toBe(0);
    expect(window.location.href).toBe(detailURL);
    expect(reads.some(path => path.includes("security-agent") || path === "/api/v1/session/scope")).toBe(false);
    view.unmount(); render(<ZaspProductionApp />);
    expect(await screen.findByRole("heading", { name: "Evidence source" })).toBeVisible();
  });
  it.each([
    { manage: true, readSettings: false, mode: "extended", worker: null, expected: "Drop a skill ZIP here" },
    { manage: false, mode: "extended", worker: null, expected: "Private uploads require a data-controls administrator" },
    { manage: true, mode: "metadata_only", worker: "encrypted_24h", expected: "This Environment uses metadata-only collection" },
    { manage: true, mode: "extended", worker: "unconfigured", expected: "This Environment has no private scan worker" },
    { manage: true, mode: "extended", worker: "memory_only", expected: "Drop a skill ZIP here" },
    { manage: true, mode: "extended", worker: "encrypted_24h", expected: "Drop a skill ZIP here" },
    { manage: true, mode: "extended", worker: null, expected: "Drop a skill ZIP here" },
  ])("opens the skill scanner with unavailable inventory (administrator $manage, $mode, worker $worker)", async ({ manage, readSettings = true, mode, worker, expected }) => {
    window.history.replaceState({}, "", "/inventory/tools");
    const reads: string[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      reads.push(path);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), permissions: ["view", ...(readSettings ? ["view_compliance"] : []), ...(manage ? ["manage_data_controls"] : [])], capabilities: ["inventory.read", ...(manage ? ["data-controls.manage"] : [])] });
      if (path === "/api/v1/settings/data-controls") {
        const response = json({ environment_id: environment, environment_class: "development", collection_mode: mode, retention_days: 30, deletion_enabled: true, version: 1 });
        if (worker) response.headers.set("X-Zasp-Private-Scan", worker);
        return response;
      }
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      return json({ code: "unavailable", message: "Unavailable", correlation_id: principal, retryable: false }, 502);
    });
    render(<ZaspProductionApp />);
    const tab = await screen.findByRole("tab", { name: "Skill scanner" });
    expect(reads).not.toContain("/api/v1/settings/data-controls");
    await userEvent.click(tab);
    expect(await screen.findByText(new RegExp(expected))).toBeVisible();
    expect(screen.getByText("Scan this device")).toBeVisible();
    expect(reads.includes("/api/v1/settings/data-controls")).toBe(manage && readSettings);
    expect(screen.queryByRole("checkbox", { name: /Retain an encrypted/ }) !== null)
      .toBe(manage && mode === "extended" && worker === "encrypted_24h");
    expect(reads).not.toContain("/api/v1/addon-scan-uploads");
  });
  it.each([
    ["organization_admin", true], ["developer_owner", true], ["organization_admin", false], ["read_only_viewer", false],
  ] as const)("offers offline device scans and gates sharing for %s (permission %s)", async (role, share) => {
    window.history.replaceState({}, "", "/");
    const requests: Request[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      requests.push(request);
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") {
        const session = bootstrap(principal);
        return json({ ...session, principal: { ...session.principal, role }, capabilities: ["inventory.read", ...(share ? ["addon-scans.share"] : [])], permissions: ["view", ...(share ? ["run_tests"] : [])] });
      }
      if (path === "/api/v1/home/summary") return json({
        agent_count: 1, high_risk_paths: 0, verified_changes: 0, blocked_changes: 0, pending_approvals: 0,
        oldest_approval_age_seconds: 0, needs_human_runs: 0, failed_runs: 0, inconclusive_runs: 0,
        recent_contained: 0, recent_remediated: 0, healthy: true, attention_required: false,
      });
      return json({ items: [] });
    });
    const user = userEvent.setup();
    render(<ZaspProductionApp />);
    await user.click(await screen.findByText("Scan this device"));
    expect(screen.getByRole("button", { name: "Copy scan command" })).toBeVisible();
    expect(screen.getByText("Share findings (optional)").closest("details")).not.toHaveAttribute("open");
    await user.click(screen.getByText("Share findings (optional)"));
    expect(screen.getByRole("link", { name: "Find a scan receipt" })).toHaveAttribute("href", "/inventory/tools?tab=addons#addon-scan-receipt");
    expect(screen.getByLabelText("Preview what would be shared")).toHaveTextContent(`zaspctl addons submit scan.json --mode findings-only --environment ${environment} --dry-run`);
    if (share) {
      expect(screen.getByLabelText("Sign in from your terminal")).toHaveTextContent(`zaspctl auth login --environment ${environment}`);
      expect(screen.getByLabelText("Share the previewed findings")).toHaveTextContent(`zaspctl addons submit scan.json --mode findings-only --environment ${environment}`);
    } else {
      expect(screen.queryByRole("button", { name: "Copy sign-in command" })).toBeNull();
      expect(screen.queryByRole("button", { name: "Copy submission command" })).toBeNull();
    }
    expect(requests.every(request => request.method === "GET")).toBe(true);
  }, 15_000);

  it.each([
    ["", "MCP servers", true],
    ["?tab=addons#addon-scan-receipt", "Add-ons", true],
    ["?tab=gateway", "Gateway servers", true],
    ["?tab=gateway", "MCP servers", false],
  ] as const)("opens the Tools tab from %s as %s with gateway access %s", async (selection, tab, canReadGateway) => {
    window.history.replaceState({}, "", `/inventory/tools${selection}`);
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["inventory.read", ...(canReadGateway ? ["gateway.read"] : [])] });
      if (path === "/api/v1/addon-versions") return json({ items: [], next_cursor: null });
      return json({ items: [], page_info: { has_more: false, next_cursor: null } });
    });
    render(<ZaspProductionApp />);
    expect(await screen.findByRole("tab", { name: tab })).toHaveAttribute("aria-selected", "true");
    if (tab === "Add-ons") expect(screen.getByRole("region", { name: "Find a scan receipt" })).toHaveAttribute("id", "addon-scan-receipt");
  });

  it.each([false, true])("gates Tools management on the environment grant (%s)", async (canManageEnvironment) => {
    window.history.replaceState({}, "", "/inventory/tools?tab=gateway");
    const seen = "2026-12-01T12:00:00Z";
    const server = {
      id: otherPrincipal, name: "Support MCP", provider: "github", source_kind: "github_mcp_server", source: "repository_config", transport: "http",
      endpoint_host: "mcp.example.test", command: null, package: null, package_pinned: null, plain_http: false, auth: "none", identity: "host:mcp.example.test",
      approval: "unapproved", tools: [], tool_count: 0, agents: [], agent_count: 0, first_seen_at: seen, last_seen_at: seen,
    };
    const version = { id: otherPrincipal, manifest_digest: `sha256:${"a".repeat(64)}`, origin: "local", provenance: "reported", ruleset: "zasp-static.v2", findings: [], review_state: "pending", revision: 1 };
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), fresh_auth_expires_at: new Date(Date.now() + 60_000).toISOString(), capabilities: ["inventory.read", "inventory.write", "gateway.read"], permissions: canManageEnvironment ? ["view", "manage_workflows"] : ["view"] });
      if (path === "/api/v1/gateway/mcp-servers") return json({ items: [], gateway_enabled: true });
      if (path === "/api/v1/mcp-servers") return json({ items: [server], page_info: { has_more: false, next_cursor: null } });
      if (path === "/api/v1/mcp-registry" || path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path === "/api/v1/addon-versions") return json({ items: [version], next_cursor: null });
      if (path === `/api/v1/addon-versions/${version.id}`) return json(version);
      return json({ items: [], page_info: { has_more: false, next_cursor: null } });
    });
    const user = userEvent.setup();
    render(<ZaspProductionApp />);
    expect(await screen.findByRole("heading", { name: "Connect your first gateway server" })).toBeVisible();
    expect(Boolean(screen.queryByRole("button", { name: "Register a server" }))).toBe(canManageEnvironment);
    await user.click(screen.getByRole("tab", { name: "MCP servers" }));
    expect(await screen.findByRole("rowheader", { name: /^Support MCP/ })).toBeVisible();
    expect(Boolean(screen.queryByRole("button", { name: "Approve Support MCP" }))).toBe(canManageEnvironment);
    await user.click(screen.getByRole("tab", { name: "Add-ons" }));
    await user.click(await screen.findByRole("button", { name: `${version.manifest_digest.slice(0, 24)}…` }));
    expect(await screen.findByText("No findings from this scan.")).toBeVisible();
    expect(Boolean(screen.queryByRole("button", { name: "Approve version" }))).toBe(canManageEnvironment);
  }, 15_000);

  it("reads Endpoint usage only from the authenticated Tools & MCP tab and retains the active Environment", async () => {
    window.history.replaceState({}, "", "/inventory/tools");
    const requests: Request[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["inventory.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path === "/api/v1/endpoint-mcp/usage") {
        requests.push(request);
        const response = json({ items: [], next_after: null, coverage: { expected: 0, online: 0, stale: 0, active: 0, client_pending: 0,
          unsupported: 0, degraded: 0, queued_events: 0, dropped_receipts: 0 } });
        response.headers.set("Cache-Control", "no-store");
        return response;
      }
      return json({ code: "unavailable", message: "Unavailable", correlation_id: principal, retryable: false }, 502);
    });
    render(<ZaspProductionApp />);
    const tab = await screen.findByRole("tab", { name: "Endpoint usage" });
    expect(requests).toHaveLength(0);
    await userEvent.click(tab);
    expect(await screen.findByText("No managed endpoint MCP calls in the last 30 days.")).toBeVisible();
    expect(requests).toHaveLength(1);
    expect(requests[0].headers.get("X-Zasp-Expected-Scope")).toBe(`${organization}/${workspace}/${environment}`);
  });

  const inventoryRoutes = [
    ["/discovery/assets", "agents", "agent", "Support agent"],
    ["/inventory/tools", "tools", "tool", "Support tool"],
    ["/identities", "identities", "identity", "Support identity"],
    ["/inventory/runtimes", "runtimes", "runtime", "Support runtime"],
  ] as const;
  describe.each(["click", "initial location"])("inventory record selection through %s", mode => {
    it.each(inventoryRoutes)("keeps %s selection under its real product reader", async (route, endpoint, kind, name) => {
      const id = "pid_21000001-0000-4000-8000-000000000001";
      const location = `${route}?inventory=${id}`;
      window.history.replaceState({}, "", mode === "click" ? route : location);
      const detail = inventoryDetailFixture(id, kind, name);
      const { summary } = detail;
      const requests: Request[] = [];
      vi.stubGlobal("fetch", async (request: Request) => {
        const path = new URL(request.url).pathname; requests.push(request);
        if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["inventory.read"] });
        if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
        if (path === `/api/v1/${endpoint}`) return json({ items: [summary], page_info: { next_cursor: null, has_more: false } });
        if (path === `/api/v1/${endpoint}/${id}`) return json(detail);
        if (kind === "agent" && ["capabilities", "relationships", "sessions"].some(suffix => path === `/api/v1/agents/${id}/${suffix}`)) return json({ items: [], page_info: { next_cursor: null, has_more: false } });
        throw new Error(`Unexpected inventory route request ${path}`);
      });
      const view = render(<ZaspProductionApp />);
      const checkRecord = async () => {
        const drawer = await screen.findByRole("dialog", { name }, { timeout: 3000 });
        expect(within(drawer).getByRole("heading", { name: "Record summary" })).toBeVisible();
        await userEvent.click(within(drawer).getByRole("tab", { name: "Evidence" }));
        await userEvent.click(within(drawer).getByText("Record identifiers"));
        expect(within(drawer).getByText(id)).toBeVisible();
      };
      if (mode === "click") {
        // Tools & MCP shows its tool list on its own tab.
        if (name === "Support tool") await userEvent.click(await screen.findByRole("tab", { name: /^Tools/ }));
        await userEvent.click(await screen.findByRole("button", { name: `Open ${name}` }));
        expect(await screen.findByRole("heading", { name: "Record summary" })).toBeVisible();
        expect(window.location.pathname + window.location.search).toBe(location);
        // History traversal must pass the product-generated selector through the
        // actual shell parser too, without substituting a fixture route.
        await act(async () => window.dispatchEvent(new PopStateEvent("popstate")));
      }
      await checkRecord();
      expect(screen.queryByText(/This activity link is invalid/)).not.toBeInTheDocument();
      expect(requests.some(request => new URL(request.url).pathname === `/api/v1/${endpoint}/${id}`)).toBe(true);
      expect(requests.every(request => request.method === "GET")).toBe(true);
      view.unmount();
      render(<ZaspProductionApp />);
      await checkRecord();
    });
  });

  it.each([
    `inventory=${principal}&entity_id=${otherPrincipal}`,
    `inventory=${principal}&organization_id=${organization}&workspace_id=${workspace}&environment_id=${environment}`,
    `inventory=${principal}&entity%5fid=${otherPrincipal}`,
    `inventory=${principal}&inventory=${otherPrincipal}`,
  ])("rejects mixed or duplicate inventory selectors before product reads: %s", async query => {
    window.history.replaceState({}, "", `/discovery/assets?${query}`);
    const reads: string[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname; reads.push(path);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["inventory.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      throw new Error(`Unexpected inventory reader ${path}`);
    });
    render(<ZaspProductionApp />);
    expect(await screen.findByRole("alert")).toHaveTextContent("This activity link is invalid");
    expect(reads.some(path => path.startsWith("/api/v1/agents") || path === "/api/v1/session/scope")).toBe(false);
  });

  it.each([["selected", true], ["selected", false], ["normal", true], ["normal", false]] as const)("passes Red Team read permission through the %s Security Agent route (%s)", async (mode, permitted) => {
    const query = `organization_id=${organization}&workspace_id=${workspace}&environment_id=${environment}`;
    window.history.replaceState({}, "", `/protect/security-agents${mode === "selected" ? `?entity_id=${principal}&${query}` : ""}`);
    const agentRun = { id: principal, agent_id: principal, state: "running", evidence_ids: [principal], definition_version: 1, version: 1 };
    const detail = { run: agentRun, evidence_ids: [principal], plan: { plan_hash: `sha256:${"a".repeat(64)}`, catalog_version: "security-agent-actions-v1", expires_at: "2030-01-01T00:00:00Z", steps: [{ id: principal, index: 0, action: "run_test", authorization: "autonomous", state: "executing", version: 1 }] }, authorization: "authorized", approvals: [], execution: [{ step_id: principal, action: "run_test", state: "executing", version: 1, outcome_id: principal, result_digest: `sha256:${"a".repeat(64)}` }], verification: "not_started", action_details: [{ step_id: principal, action: "run_test", arguments: { target_id: principal, expected_version: 1 }, result: { state: "pending", outcome_id: principal, result_digest: `sha256:${"a".repeat(64)}` }, ttl_seconds: null, control_expires_at: null, rollback: { support: "not_supported", state: "unavailable", verification: { source: "none", state: "unavailable" } }, verification: { source: "effect_record", state: "pending" }, existing_test: { definition_id: principal, definition_version: 1, test_run_id: otherPrincipal, state: "pending", cancellation_outcome: null, verification: null } }] };
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["security-agents.read", ...(permitted ? ["red-team.read"] : [])] });
      if (path === `/api/v1/security-agent-runs/${principal}`) return new Response(JSON.stringify(detail), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      if (path === "/api/v1/security-agent-runs") return new Response(JSON.stringify({ items: [agentRun] }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      if (path === "/api/v1/security-agents") return json({ items: [], page_info: { next_cursor: null, has_more: false } });
      if (path === "/api/v1/security-agent-approvals") return new Response(JSON.stringify({ items: [] }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      if (["/api/v1/security-agent-templates", "/api/v1/security-actions", "/api/v1/workflow-mutation-receipts"].includes(path)) return json({ items: [] });
      throw new Error(`Unexpected permission fixture request ${path}`);
    });
    render(<ZaspProductionApp />);
    if (mode === "normal") { await userEvent.click(await screen.findByRole("tab", { name: /^Runs/ })); await userEvent.click(await screen.findByRole("button", { name: `Open run ${principal}` })); }
    await userEvent.click(await screen.findByRole("tab", { name: "Execution" }));
    await screen.findByRole("region", { name: "Recorded test evidence" });
    if (permitted) expect(screen.getByRole("link", { name: "Open linked test run" })).toHaveAttribute("href", `/red-team/results?entity_id=${otherPrincipal}&${query}`);
    else expect(screen.queryByRole("link", { name: "Open linked test run" })).not.toBeInTheDocument();
  });

  it.each(["open", "reload"])("%s selects the exact Red Team history run through the scoped client", async mode => {
    const location = `/red-team/results?entity_id=${otherPrincipal}&organization_id=${organization}&workspace_id=${workspace}&environment_id=${environment}`;
    window.history.replaceState({}, "", mode === "open" ? "/red-team/results" : location);
    const requests: Request[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname; requests.push(request);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["red-team.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (["/api/v1/tests", "/api/v1/test-runs"].includes(path)) return json({ items: [] });
      if (["/api/v1/agents", "/api/v1/tools"].includes(path)) return json({ items: [], page_info: { next_cursor: null, has_more: false } });
      if (path === `/api/v1/test-runs/${otherPrincipal}`) return new Response(JSON.stringify({ id: otherPrincipal, version: 1, definition_id: principal, definition_version: 1, status: "queued", attempt: 0, cancel_requested: false, queued_at: "2026-09-17T00:00:00Z", attempts: [] }), { headers: { "Content-Type": "application/json", ETag: '"1"' } });
      throw new Error(`Unexpected history request ${path}`);
    });
    render(<ZaspProductionApp />);
    if (mode === "open") {
      await screen.findByText("No Red Team tests in this scope.");
      window.history.replaceState({}, "", location);
      await act(async () => window.dispatchEvent(new PopStateEvent("popstate")));
    }
    expect(await screen.findByRole("dialog", { name: "Red team run" })).toHaveTextContent(otherPrincipal);
    const detail = requests.find(request => new URL(request.url).pathname === `/api/v1/test-runs/${otherPrincipal}`);
    expect(detail?.headers.get("X-Zasp-Expected-Scope")).toBe(`${organization}/${workspace}/${environment}`);
    expect(requests.every(request => request.method === "GET")).toBe(true);
  });

  it.each(["foreign", "invalid"])("rejects %s Red Team history links before detail reads", async kind => {
    window.history.replaceState({}, "", `/red-team/results?entity_id=${kind === "invalid" ? "invalid" : otherPrincipal}&organization_id=${kind === "foreign" ? otherPrincipal : organization}&workspace_id=${workspace}&environment_id=${environment}`);
    const reads: string[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname; reads.push(path);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["red-team.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      throw new Error(`Unexpected history request ${path}`);
    });
    render(<ZaspProductionApp />);
    expect(await screen.findByRole("alert")).toHaveTextContent(kind === "foreign" ? "different organization" : "link is invalid");
    expect(reads.some(path => path.startsWith("/api/v1/test-runs") || path === "/api/v1/session/scope")).toBe(false);
  });

  afterEach(() => { vi.unstubAllGlobals(); window.history.replaceState({}, "", "/"); });
  const findingID = "pid_20000001-0000-4000-8000-000000000001";
  const pathID = "pid_30000001-0000-4000-8000-000000000001";
  const scopeQuery = "organization_id=pid_10000001-0000-4000-8000-000000000001&workspace_id=pid_10000002-0000-4000-8000-000000000002&environment_id=pid_10000003-0000-4000-8000-000000000003";
  const finding = { id: findingID, source: "posture", rule: "unapproved_tool", title: "Linked live finding", severity: "high", status: "open", agent_id: principal, path_id: pathID, evidence_ids: [principal], risk_factors: [], version: 1, created_at: "2026-09-16T00:00:00Z", updated_at: "2026-09-16T00:00:01Z" };
  const attackPath = { id: pathID, entry_id: principal, sink_id: otherPrincipal, node_ids: [principal, otherPrincipal], state: "verified", evidence_ids: [principal], blocked_edge: -1, version: 1, created_at: "2026-09-16T00:00:00Z", updated_at: "2026-09-16T00:00:01Z" };

  it.each(["finding", "attack_path"] as const)("opens a related run from %s using bootstrapped capability and exact scope", async kind => {
    const entityID = kind === "finding" ? findingID : pathID;
    const route = kind === "finding" ? "/violations" : "/exposure/attack-paths";
    window.history.replaceState({}, "", `${route}?entity_id=${entityID}&${scopeQuery}`);
    const reads: Request[] = [];
    const run = { id: otherPrincipal, agent_id: principal, state: "queued", evidence_ids: [findingID], definition_version: 1, version: 1 };
    vi.stubGlobal("fetch", async (request: Request) => {
      const pathname = new URL(request.url).pathname; reads.push(request);
      if (pathname === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["findings.read", "attack-paths.read", "security-agents.read"] });
      if (pathname === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (pathname === `/api/v1/findings/${findingID}`) return new Response(JSON.stringify(finding), { headers: { "Content-Type": "application/json", ETag: '"1"' } });
      if (pathname === `/api/v1/attack-paths/${pathID}`) return json(attackPath);
      if (pathname === `/api/v1/attack-paths/${pathID}/break-options`) return json({ items: [] });
      if (pathname === `/api/v1/security-agent-activity/${kind}/${entityID}/runs`) return new Response(JSON.stringify({ items: [run], coverage: "partial" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      if (pathname.startsWith(`/api/v1/security-agent-runs/${otherPrincipal}/activity/`)) {
        const targetKind = pathname.split("/").at(-1);
        return new Response(JSON.stringify({ items: targetKind === kind ? [{ kind, id: entityID }] : [], coverage: "partial" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      }
      if (pathname === `/api/v1/security-agent-runs/${otherPrincipal}`) return new Response(JSON.stringify({ run, evidence_ids: run.evidence_ids, plan: null, authorization: "not_planned", approvals: [], execution: [], verification: "not_started" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      throw new Error(`Unexpected request ${pathname}`);
    });
    const view = render(<ZaspProductionApp />);
    await userEvent.click(await screen.findByRole("tab", { name: "Activity" }));
    await userEvent.click(await screen.findByRole("button", { name: `Open run ${otherPrincipal}` }));
    expect(await screen.findByRole("dialog", { name: `Run ${otherPrincipal}` })).toBeVisible();
    expect(window.location.pathname + window.location.search).toBe(`/protect/security-agents?entity_id=${otherPrincipal}&${scopeQuery}`);
    const relationReads = reads.filter(request => new URL(request.url).pathname.includes("/security-agent-activity/"));
    expect(relationReads).toHaveLength(1);
    expect(relationReads[0].headers.get("X-Zasp-Expected-Scope")).toBe(`${organization}/${workspace}/${environment}`);
    expect(reads.some(request => ["/api/v1/findings", "/api/v1/attack-paths", "/api/v1/security-agent-runs"].includes(new URL(request.url).pathname))).toBe(false);
    await userEvent.click(await screen.findByRole("tab", { name: "Related records" }));
    await userEvent.click(await screen.findByRole("button", { name: `Open ${kind === "finding" ? "finding" : "attack path"} ${entityID}` }));
    expect(await screen.findByRole("dialog", { name: kind === "finding" ? finding.title : "Attack path detail" })).toBeVisible();
    expect(window.location.pathname + window.location.search).toBe(`${route}?entity_id=${entityID}&${scopeQuery}`);
    view.unmount();
  });

  it("opens an exact audit record and its persisted run without enumerating either list", async () => {
    const location = `/administration/audit-log?entity_id=${findingID}&${scopeQuery}`;
    window.history.replaceState({}, "", location);
    const reads: string[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname; reads.push(path);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["audit.read", "security-agents.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path === `/api/v1/security-agent-audit-events/${findingID}`) return new Response(JSON.stringify({ id: findingID, run_id: pathID, organization_id: organization, workspace_id: workspace, environment_id: environment, actor_reference: "worker-linked-audit", event_kind: "run_queued", correlation_id: principal, occurred_at: "2026-09-16T00:00:00.000001Z" }), { headers: { "content-type": "application/json", "cache-control": "no-store" } });
      if (path === `/api/v1/security-agent-runs/${pathID}/activity/audit`) return new Response(JSON.stringify({ items: [{ kind: "audit", id: findingID }], coverage: "complete" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      if (path === `/api/v1/security-agent-activity/audit/${findingID}/runs`) return new Response(JSON.stringify({ items: [{ id: pathID, agent_id: principal, state: "queued", evidence_ids: [findingID], definition_version: 1, version: 1 }], coverage: "complete" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      if (path === `/api/v1/security-agent-runs/${pathID}`) return new Response(JSON.stringify({ run: { id: pathID, agent_id: principal, state: "queued", evidence_ids: [findingID], definition_version: 1, version: 1 }, evidence_ids: [findingID], plan: null, authorization: "not_planned", approvals: [], execution: [], verification: "not_started" }), { headers: { "content-type": "application/json", "cache-control": "no-store" } });
      throw new Error(`Unexpected list read ${path}`);
    });
    const view = render(<ZaspProductionApp />);
    expect(await screen.findByText("worker-linked-audit")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Open Security Agent run" }));
    expect(await screen.findByRole("dialog", { name: `Run ${pathID}` })).toBeVisible();
    expect(window.location.pathname + window.location.search).toBe(`/protect/security-agents?entity_id=${pathID}&${scopeQuery}`);
    await userEvent.click(await screen.findByRole("tab", { name: "Related records" }));
    await userEvent.click(await screen.findByRole("button", { name: `Open audit record ${findingID}` }));
    expect(await screen.findByText("worker-linked-audit")).toBeVisible();
    expect(window.location.pathname + window.location.search).toBe(location);
    await act(async () => { window.history.replaceState({}, "", location); window.dispatchEvent(new PopStateEvent("popstate")); });
    expect(await screen.findByText("worker-linked-audit")).toBeVisible();
    expect(reads).not.toContain("/api/v1/audit-events");
    expect(reads).not.toContain("/api/v1/security-agent-runs");
    view.unmount();
  });

  it("opens a linked run and follows its persisted session trigger through registered client routes", async () => {
    window.history.replaceState({}, "", `/protect/security-agents?entity_id=${findingID}&${scopeQuery}`);
    const reads: string[] = [];
    const at = "2026-09-16T00:00:00Z";
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname; reads.push(path);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["security-agents.read", "sessions.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path === `/api/v1/security-agent-runs/${findingID}`) return new Response(JSON.stringify({ run: { id: findingID, agent_id: principal, state: "queued", evidence_ids: [pathID], definition_version: 1, version: 1 }, evidence_ids: [pathID], plan: null, authorization: "not_planned", approvals: [], execution: [], verification: "not_started", run_context: { trigger: { kind: "runtime_decision", id: pathID, version: 1 }, rationale: null } }), { headers: { "content-type": "application/json", "cache-control": "no-store" } });
      if (path === `/api/v1/sessions/${pathID}`) return json({ id: pathID, kind: "runtime", workspace_id: workspace, environment_id: environment, agent_id: principal, principal_id: null, first_event_at: at, last_event_at: at, projected_at: at, event_count: 1, confidence_counts: { exact: 1, strong: 0, probable: 0, unattributed: 0 } });
      if (path === `/api/v1/sessions/${pathID}/events`) return json({ items: [{ id: principal, session_id: pathID, agent_id: principal, class: "runtime", action: "exec", label: "Run-linked runtime evidence", evidence_id: principal, source: "tetragon", confidence: "exact", at, projected_at: at }], page_info: { next_cursor: null, has_more: false } });
      if (path === `/api/v1/security-agent-activity/session/${pathID}/runs`) return new Response(JSON.stringify({ items: [{ id: findingID, agent_id: principal, state: "queued", evidence_ids: [pathID], definition_version: 1, version: 1 }], coverage: "partial" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      if (path === `/api/v1/security-agent-runs/${findingID}/activity/session`) return new Response(JSON.stringify({ items: [{ kind: "session", id: pathID }], coverage: "partial" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
      throw new Error(`Unexpected list read ${path}`);
    });
    const view = render(<ZaspProductionApp />);
    expect(await screen.findByRole("dialog", { name: `Run ${findingID}` })).toBeVisible();
    await waitFor(() => expect(screen.getByRole("button", { name: "Open trigger record" })).toBeEnabled());
    await userEvent.click(screen.getByRole("button", { name: "Open trigger record" }));
    expect(await screen.findByText("Run-linked runtime evidence")).toBeVisible();
    expect(window.location.pathname + window.location.search).toBe(`/investigate/sessions?entity_id=${pathID}&${scopeQuery}`);
    await userEvent.click(await screen.findByRole("button", { name: `Open run ${findingID}` }));
    expect(await screen.findByRole("dialog", { name: `Run ${findingID}` })).toBeVisible();
    expect(window.location.pathname + window.location.search).toBe(`/protect/security-agents?entity_id=${findingID}&${scopeQuery}`);
    await userEvent.click(await screen.findByRole("tab", { name: "Related records" }));
    await userEvent.click(await screen.findByRole("button", { name: `Open session ${pathID}` }));
    expect(await screen.findByText("Run-linked runtime evidence")).toBeVisible();
    expect(window.location.pathname + window.location.search).toBe(`/investigate/sessions?entity_id=${pathID}&${scopeQuery}`);
    expect(reads).not.toContain("/api/v1/security-agent-runs");
    expect(reads).not.toContain("/api/v1/sessions");
    view.unmount();
  });

  it("opens defensive findings from an empty Attack Lab with read-only access", async () => {
    window.history.replaceState({}, "", "/test/attack-lab");
    const methods: string[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      methods.push(request.method);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["red-team.read", "findings.read"] });
      if (["/api/v1/workflow-mutation-receipts", "/api/v1/test-runs", "/api/v1/attack-lab/runs"].includes(path)) return json({ items: [] });
      if (path === "/api/v1/agents") return json({ items: [], page_info: { has_more: false, next_cursor: null } });
      if (path === "/api/v1/findings") return json({
        items: [], page_info: { has_more: false, next_cursor: null },
        summary: {
          total_groups: 0, prioritized_groups: 0, awaiting_context_groups: 0, fully_suppressed_groups: 0, verified_groups: 0,
          open_groups: 0, auto_ignored_groups: 0, new_groups: 0, recently_verified_groups: 0, filtered_groups: 0, filtered_occurrences: 0,
          timezone: "UTC", window_start: "2026-09-10T00:00:00Z", window_end: "2026-09-17T00:00:00Z",
        },
      });
      throw new Error(`Unexpected request ${path}`);
    });
    render(<ZaspProductionApp />);
    const guide = await screen.findByRole("region", { name: "Review evidence for Attack Lab" });
    await userEvent.click(within(guide).getByRole("button", { name: "Review findings" }));
    expect(await screen.findByRole("heading", { name: "Start collecting finding evidence" })).toBeVisible();
    expect(window.location.pathname).toBe("/violations");
    expect(new Set(methods)).toEqual(new Set(["GET"]));
  });

  it("T-F05/T-F15 opens a scoped container linkage task and restores the finding queue on return", async () => {
    window.history.replaceState({}, "", "/violations");
    const user = userEvent.setup();
    const grouped = {
      ...finding, agent_id: undefined, path_id: undefined, first_seen: finding.created_at, owner: "Support Platform",
      finding_type: "containers", priority: "high", location: "support-api/Dockerfile:1",
      refinement: { bucket: "prioritized", reason: "Matching production evidence", rule_version: "code-cloud-v1", confidence: "high", coverage: "production" },
      occurrences: [{ id: otherPrincipal, surface: "repository", location: "support-api/Dockerfile:1", revision: "b".repeat(40),
        first_seen: finding.created_at, last_seen: finding.updated_at, severity: "high", disposition: "active", evidence_ids: [principal] }],
    };
    const requests: Request[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      requests.push(request);
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["findings.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path === "/api/v1/agents") return json({ items: [], page_info: { has_more: false, next_cursor: null } });
      if (path === "/api/v1/findings") return json({
        items: [grouped], page_info: { has_more: false, next_cursor: null },
        summary: {
          total_groups: 1, prioritized_groups: 1, awaiting_context_groups: 0, fully_suppressed_groups: 0, verified_groups: 0,
          open_groups: 1, auto_ignored_groups: 0, new_groups: 1, recently_verified_groups: 0, filtered_groups: 1, filtered_occurrences: 1,
          timezone: "UTC", window_start: "2026-09-10T00:00:00Z", window_end: "2026-09-17T00:00:00Z",
        },
      });
      if (path === `/api/v1/findings/${findingID}`) return new Response(JSON.stringify(grouped), {
        headers: { "Content-Type": "application/json", ETag: '"1"' },
      });
      if (path === `/api/v1/findings/${findingID}/fix`) return json({ items: [], attempts: [], writable_proposal_ids: [] });
      throw new Error(`Unexpected finding queue request ${path}`);
    });
    render(<ZaspProductionApp />);
    await screen.findByText("1 group · 1 occurrence");
    await user.click(screen.getByRole("button", { name: "Recently discovered" }));
    await user.click(screen.getByRole("button", { name: "Occurrences" }));
    const row = "Open Linked live finding at support-api/Dockerfile:1";
    const main = screen.getByRole("main");
    main.scrollTop = 240;
    await user.click(await screen.findByRole("button", { name: row }));
    const detail = await screen.findByRole("dialog", { name: finding.title });
    expect(within(detail).getByRole("tab", { name: "Evidence" })).toHaveAttribute("aria-selected", "true");
    expect(within(detail).getByRole("tabpanel")).toHaveTextContent("support-api/Dockerfile:1");
    await user.click(within(detail).getByRole("tab", { name: "Overview" }));
    expect(within(detail).getByRole("tabpanel")).toHaveTextContent("Matching production evidence");
    expect(window.location.search).toBe(`?entity_id=${findingID}&${scopeQuery}`);
    await user.click(screen.getByRole("button", { name: "Open in Fix" }));
    expect(await screen.findByRole("heading", { level: 1, name: "Fix" })).toBeVisible();
    expect(window.location.pathname).toBe("/risk/fix");
    expect(await screen.findByRole("heading", { name: "Link Dockerfile source and build evidence" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Review handoff" }));
    const handoff = screen.getByRole("region", { name: "Handoff preview" });
    expect(handoff).toHaveTextContent("support-api/Dockerfile:1");
    expect(handoff).toHaveTextContent("Link the current base digest to build evidence and the affected workloads");
    expect(screen.queryByRole("button", { name: "Request draft pull request" })).toBeNull();
    await act(async () => window.history.back());
    const restoredDetail = await screen.findByRole("dialog", { name: finding.title });
    await user.click(within(restoredDetail).getByRole("tab", { name: "Overview" }));
    expect(within(restoredDetail).getByRole("tabpanel")).toHaveTextContent("Support Platform");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.getByRole("button", { name: row })).toHaveFocus());
    expect(main.scrollTop).toBe(240);
    expect(screen.getByRole("button", { name: "Remove Recently discovered filter" })).toBeVisible();
    expect(screen.getByRole("button", { name: "Occurrences" })).toHaveAttribute("aria-pressed", "true");
    expect(requests.some(request => new URL(request.url).pathname === `/api/v1/findings/${findingID}/fix`)).toBe(true);
    expect(requests.filter(request => new URL(request.url).pathname.startsWith("/api/v1/findings"))
      .every(request => request.headers.get("X-Zasp-Expected-Scope") === `${organization}/${workspace}/${environment}`)).toBe(true);
    expect(requests.every(request => request.method === "GET")).toBe(true);
  }, 15_000);

  it("loads exact records through the real client and preserves scope when following a finding's path", async () => {
    window.history.replaceState({}, "", `/violations?entity_id=${findingID}&${scopeQuery}`);
    const requested: string[] = [];
    const graphRoots: string[] = [];
    const hidden = "pid_32000001-0000-4000-8000-000000000001";
    vi.stubGlobal("fetch", async (request: Request) => {
      const url = new URL(request.url); requested.push(url.pathname);
      if (url.pathname === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["findings.read", "attack-paths.read", "inventory.read"] });
      if (url.pathname === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (url.pathname === `/api/v1/findings/${findingID}`) return new Response(JSON.stringify(finding), { headers: { "Content-Type": "application/json", ETag: '"1"' } });
      if (url.pathname === `/api/v1/attack-paths/${pathID}`) return json({ ...attackPath, node_ids: [principal, hidden, otherPrincipal] });
      if (url.pathname === `/api/v1/attack-paths/${pathID}/break-options`) return json({ items: [] });
      if (url.pathname === `/api/v1/agents/${principal}`) return json(inventoryDetailFixture(principal, "agent", "Reader"));
      if (url.pathname === `/api/v1/identities/${otherPrincipal}`) return json(inventoryDetailFixture(otherPrincipal, "identity", "Reader identity"));
      if (url.pathname === "/api/v1/relationship-graph") {
        graphRoots.push(url.searchParams.get("root_id") ?? "");
        return json({ items: [], total_count: 0, coverage: [], page_info: { has_more: false, next_cursor: null } });
      }
      if (url.pathname === "/api/v1/attack-paths") return json({ items: [], page_info: { has_more: false, next_cursor: null } });
      throw new Error(`Unexpected request ${url.pathname}`);
    });
    const view = render(<ZaspProductionApp />);
    const findingDetail = await screen.findByRole("dialog", { name: finding.title });
    const affectedAgent = within(findingDetail).getByRole("region", { name: "Affected agent" });
    expect(await within(affectedAgent).findByText("Reader")).toBeVisible();
    await waitFor(() => expect(screen.getByRole("button", { name: "Open attack path" })).toBeEnabled());
    await userEvent.click(screen.getByRole("button", { name: "Open attack path" }));
    expect(await screen.findByRole("dialog", { name: "Attack path detail" })).toBeVisible();
    const pathSteps = await screen.findByRole("list", { name: "Path steps" });
    expect(within(pathSteps).getByRole("button", { name: "Object outside your access" })).toBeDisabled();
    const identityNode = within(pathSteps).getByRole("button", { name: "Identity · Reader identity" });
    await userEvent.click(identityNode);
    expect(identityNode).toHaveAttribute("aria-pressed", "true");
    expect(new Set(graphRoots)).toEqual(new Set([principal, otherPrincipal]));
    expect(screen.queryByText(hidden, { selector: "code" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByText("Object ID", { selector: "summary" }));
    expect(screen.getByText(otherPrincipal, { selector: "code" })).toBeVisible();
    expect(window.location.pathname + window.location.search).toBe(`/exposure/attack-paths?entity_id=${pathID}&${scopeQuery}`);
    expect(requested).not.toContain("/api/v1/findings");
    expect(requested).not.toContain("/api/v1/attack-paths");
    await userEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(await screen.findByRole("heading", { name: "Map relationships for attack paths" })).toBeVisible();
    expect(window.location.search).toBe("");
    window.history.replaceState({}, "", `/violations?entity_id=${findingID}&${scopeQuery}`);
    await act(async () => window.dispatchEvent(new PopStateEvent("popstate")));
    expect(await screen.findByRole("dialog", { name: finding.title })).toBeVisible();
    view.unmount();
  });

  it.each(["organization_id", "workspace_id", "environment_id"])("refuses foreign %s before mounting any record reader", async key => {
    const query = new URLSearchParams(`entity_id=${findingID}&${scopeQuery}`);
    query.set(key, otherPrincipal);
    window.history.replaceState({}, "", `/violations?${query}`);
    const reads: string[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname; reads.push(path);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["findings.read"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      throw new Error(`Unexpected record reader ${path}`);
    });
    const view = render(<ZaspProductionApp />);
    expect(await screen.findByRole("alert")).toHaveTextContent("different organization, workspace or environment");
    expect(reads.some(path => path.startsWith("/api/v1/findings") || path === "/api/v1/session/scope")).toBe(false);
    view.unmount();
  });
});

describe("production audit identity wiring", () => {
  beforeEach(() => window.history.replaceState({}, "", "/administration/audit-log"));
  afterEach(() => vi.unstubAllGlobals());

  it("rejects another principal's retained export link on a new visit", async () => {
    const query = new URLSearchParams({ export_request: principal.slice(4), principal_id: otherPrincipal,
      organization_id: organization, workspace_id: workspace, environment_id: environment });
    window.history.replaceState({}, "", `/administration/audit-log?${query}`);
    const requested: string[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      requested.push(path);
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), capabilities: ["audit.read", "audit.exports"] });
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      throw Error(`Unexpected request ${path}`);
    });
    render(<ZaspProductionApp />);
    expect(await screen.findByRole("alert")).toHaveTextContent("This activity link belongs");
    expect(window.location.search).toBe(`?${query}`);
    expect(requested.some(path => path.startsWith("/api/v1/audit-"))).toBe(false);
  });

  it.each(["fresh", "stale", "revoked", "other-principal"])("rebootstraps generic export forbidden and uses the resulting %s authority", async outcome => {
    sessionStorage.clear(); let bootstraps = 0; const posts: Request[] = [];
    let release!: (response: Response) => void; const rebootstrap = new Promise<Response>(resolve => { release = resolve; });
    const enabled = (actor = principal, fresh = true, permitted = true) => ({ ...bootstrap(actor), capabilities: permitted ? ["audit.read", "audit.exports"] : ["audit.read"], fresh_auth_expires_at: fresh ? new Date(Date.now() + 60000).toISOString() : "2000-01-01T00:00:00Z" });
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return ++bootstraps === 1 ? json(enabled()) : rebootstrap;
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path === "/api/v1/audit-events") return page("audit.current");
      if (path === "/api/v1/audit-exports") { posts.push(request); return json({ code: "forbidden", message: "Authorization rejected", correlation_id: principal, retryable: false }, 403); }
      throw new Error(`Unexpected request ${path}`);
    });
    const view = render(<ZaspProductionApp />);
    await userEvent.click(await screen.findByRole("button", { name: "Create export" }));
    await waitFor(() => expect(bootstraps).toBe(2));
    expect(screen.queryByRole("button", { name: "Reauthenticate" })).not.toBeInTheDocument();
    await act(async () => release(json(enabled(outcome === "other-principal" ? otherPrincipal : principal, outcome !== "stale", outcome !== "revoked"))));
    if (outcome === "revoked") { expect(await screen.findByText("Audit exports unavailable")).toBeVisible(); expect(screen.getByText("Export is unavailable for this session or installation.")).toBeVisible(); expect(screen.queryByText(/no export mutation is mounted/i)).not.toBeInTheDocument(); expect(screen.queryByRole("button", { name: /create export/i })).not.toBeInTheDocument(); }
    else {
      const retry = await screen.findByRole("button", { name: outcome === "other-principal" ? "Create export" : "Retry create export" });
      if (outcome === "stale") { expect(retry).toBeDisabled(); expect(screen.getByRole("button", { name: "Reauthenticate" })).toBeEnabled(); }
      else expect(retry).toBeEnabled();
      if (outcome === "other-principal") expect(window.location.search).toBe("");
    }
    expect(posts).toHaveLength(1); expect(await posts[0].json()).toEqual({});
    expect(posts[0].headers.get("X-CSRF-Token")).toBe("c".repeat(32)); view.unmount();
  });

  it("joins an aborted physical read across actual scope remounts and drops obsolete waiting scopes", async () => {
    const stagingWorkspace = "pid_10000022-0000-4000-8000-000000000022";
    const stagingEnvironment = "pid_10000023-0000-4000-8000-000000000023";
    let currentWorkspace = workspace; let currentEnvironment = environment;
    let resolveOld!: (response: Response) => void;
    const old = new Promise<Response>(resolve => { resolveOld = resolve; });
    const auditRequests: Request[] = []; const scopeMutations: unknown[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json({ ...bootstrap(principal), workspace_id: currentWorkspace, environment_id: currentEnvironment, capabilities: ["audit.read", "scope.switch"] });
      if (path === "/api/v1/session/scopes") return json({ items: [
        { organization_id: organization, workspace_id: workspace, environment_id: environment, label: "Production" },
        { organization_id: organization, workspace_id: stagingWorkspace, environment_id: stagingEnvironment, label: "Staging" },
      ] });
      if (path === "/api/v1/session/scope") {
        expect(request.method).toBe("PUT");
        const body: unknown = await request.json(); scopeMutations.push(body);
        if (scopeMutations.length === 1) { expect(body).toEqual({ workspace_id: stagingWorkspace, environment_id: stagingEnvironment }); currentWorkspace = stagingWorkspace; currentEnvironment = stagingEnvironment; }
        else { expect(body).toEqual({ workspace_id: workspace, environment_id: environment }); currentWorkspace = workspace; currentEnvironment = environment; }
        return new Response(null, { status: 204 });
      }
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path === "/api/v1/audit-events") {
        auditRequests.push(request);
        return auditRequests.length === 1 ? page("audit.original") : auditRequests.length === 2 ? old : page("audit.current");
      }
      throw new Error(`Unexpected request ${path}`);
    });
    const view = render(<ZaspProductionApp />);
    try {
      expect(await screen.findByText("Audit original")).toBeVisible();
      await userEvent.click(screen.getByRole("button", { name: "Next" }));
      await waitFor(() => expect(auditRequests).toHaveLength(2));
      await userEvent.selectOptions(screen.getByRole("combobox", { name: "Authorized scope" }), `${stagingWorkspace}/${stagingEnvironment}`);
      await waitFor(() => expect(screen.getByRole("combobox", { name: "Authorized scope" })).toHaveValue(`${stagingWorkspace}/${stagingEnvironment}`));
      await screen.findByLabelText("Action (exact)");
      expect(auditRequests[1].signal.aborted).toBe(true);
      expect(screen.queryByText("Audit original")).not.toBeInTheDocument();
      expect(screen.queryByText("audit.original")).not.toBeInTheDocument();
      expect(auditRequests).toHaveLength(2);
      await userEvent.selectOptions(screen.getByRole("combobox", { name: "Authorized scope" }), `${workspace}/${environment}`);
      await waitFor(() => expect(screen.getByRole("combobox", { name: "Authorized scope" })).toHaveValue(`${workspace}/${environment}`));
      await screen.findByLabelText("Action (exact)");
      expect(auditRequests).toHaveLength(2);
      expect(scopeMutations).toHaveLength(2);
      await act(async () => resolveOld(page("audit.obsolete")));
      expect(await screen.findByText("Audit current")).toBeVisible();
      expect(auditRequests).toHaveLength(3);
      expect(auditRequests[2].headers.get("X-Zasp-Expected-Scope")).toBe(`${organization}/${workspace}/${environment}`);
      expect(Object.fromEntries(new URL(auditRequests[2].url).searchParams)).toEqual({ limit: "50" });
      expect(screen.queryByText("Audit obsolete")).not.toBeInTheDocument();
      expect(screen.queryByText("audit.obsolete")).not.toBeInTheDocument();
    } finally { view.unmount(); await act(async () => resolveOld(page("audit.obsolete"))); }
  });

  it("clears the visible audit page when the shared client receives session expiry", async () => {
    let reads = 0;
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json(bootstrap(principal));
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path === "/api/v1/audit-events") return ++reads === 1 ? page("audit.private") : json({ code: "authentication_required", message: "Sign in required", correlation_id: principal, retryable: false }, 401);
      throw new Error(`Unexpected request ${path}`);
    });
    render(<ZaspProductionApp />);
    expect(await screen.findByText("Audit private")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Next" }));
    expect(await screen.findByRole("heading", { name: "Sign in to Zasp" })).toBeVisible();
    expect(screen.queryByText("Audit private")).not.toBeInTheDocument();
    expect(screen.queryByText("audit.private")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Next" })).not.toBeInTheDocument();
  });

  it("aborts and restarts from newest when the shared query generation changes", async () => {
    let resolveOld!: (response: Response) => void;
    const old = new Promise<Response>(resolve => { resolveOld = resolve; });
    const requests: Request[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json(bootstrap(principal));
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path !== "/api/v1/audit-events") throw new Error(`Unexpected request ${path}`);
      requests.push(request);
      return requests.length === 1 ? page("audit.original") : requests.length === 2 ? old : page("audit.current");
    });
    render(<ZaspProductionApp />);
    try {
      expect(await screen.findByText("Audit original")).toBeVisible();
      await userEvent.click(screen.getByRole("button", { name: "Next" }));
      await waitFor(() => expect(requests).toHaveLength(2));
      await userEvent.click(screen.getByRole("button", { name: "Invalidate test query cache" }));
      expect(requests[1].signal.aborted).toBe(true);
      expect(screen.queryByText("Audit original")).not.toBeInTheDocument();
      expect(screen.queryByText("audit.original")).not.toBeInTheDocument();
      await act(async () => resolveOld(page("audit.late")));
      expect(await screen.findByText("Audit current")).toBeVisible();
      expect(new URL(requests[2].url).searchParams.has("cursor")).toBe(false);
      expect(screen.queryByText("Audit late")).not.toBeInTheDocument();
      expect(screen.queryByText("audit.late")).not.toBeInTheDocument();
    } finally { await act(async () => resolveOld(page("audit.late"))); }
  });

  it.each([principal, otherPrincipal])("discards old pages and pending cursors after scope invalidation and rebootstrap as %s", async nextPrincipal => {
    let bootstraps = 0; let resolveOld!: (response: Response) => void;
    const old = new Promise<Response>(resolve => { resolveOld = resolve; });
    let releaseScopeResponse!: () => void;
    const scopeResponse = new Promise<void>(resolve => { releaseScopeResponse = resolve; });
    const search = vi.fn(async () => {
      await scopeResponse;
      return json({ code: "scope_stale", message: "Session scope changed; rebootstrap required", correlation_id: principal, retryable: true }, 409);
    });
    const auditRequests: Request[] = [];
    vi.stubGlobal("fetch", async (request: Request) => {
      const path = new URL(request.url).pathname;
      if (path === "/api/v1/session/bootstrap") return json(bootstrap(++bootstraps === 1 ? principal : nextPrincipal));
      if (path === "/api/v1/workflow-mutation-receipts") return json({ items: [] });
      if (path === "/api/v1/audit-events") {
        auditRequests.push(request);
        return auditRequests.length === 1 ? page("audit.original") : auditRequests.length === 2 ? old : page("audit.revalidated");
      }
      if (path === "/api/v1/search") return search();
      throw new Error(`Unexpected request ${path}`);
    });
    render(<ZaspProductionApp />);
    try {
      expect(await screen.findByText("Audit original")).toBeVisible();
      expect(auditRequests[0].headers.get("X-Zasp-Expected-Scope")).toBe(`${organization}/${workspace}/${environment}`);
      expect(auditRequests[0].headers.has("X-CSRF-Token")).toBe(false);
      await userEvent.click(screen.getByRole("button", { name: "Next" }));
      await waitFor(() => expect(auditRequests).toHaveLength(2));
      await userEvent.type(screen.getByRole("searchbox", { name: "Search product entities" }), "invalidate");
      await userEvent.click(screen.getByRole("button", { name: "Search" }));
      await waitFor(() => expect(search).toHaveBeenCalledOnce());
      expect(auditRequests[1].signal.aborted).toBe(false);
      await act(async () => { releaseScopeResponse(); });
      await waitFor(() => expect(auditRequests[1].signal.aborted).toBe(true));
      await act(async () => resolveOld(page("audit.late")));
      expect(await screen.findByText("Audit revalidated")).toBeVisible();
      expect(new URL(auditRequests[2].url).searchParams.has("cursor")).toBe(false);
      expect(screen.queryByText("Audit original")).not.toBeInTheDocument();
      expect(screen.queryByText("audit.original")).not.toBeInTheDocument();
      await act(async () => resolveOld(page("audit.late")));
      expect(screen.queryByText("Audit late")).not.toBeInTheDocument();
      expect(screen.queryByText("audit.late")).not.toBeInTheDocument();
      expect(screen.getByText("Audit exports unavailable")).toBeVisible();
      expect(screen.queryByRole("button", { name: /export|reauthenticate/i })).not.toBeInTheDocument();
    } finally { await act(async () => { releaseScopeResponse(); resolveOld(page("audit.late")); }); }
  });
});
