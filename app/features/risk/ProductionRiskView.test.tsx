import { useEffect, type ReactNode } from "react";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { APIProvider, useAPI } from "../../api/APIProvider";
import { createAPIClient } from "../../../apps/web/api/client";
import type { ProductionRiskAPI } from "./api";
import { ProductionRiskView } from "./ProductionRiskView";

const finding = { id: "pid_20000001-0000-4000-8000-000000000001", source: "posture", rule: "unapproved_tool", title: "Public tool access", severity: "high", status: "open", agent_id: "pid_20000004-0000-4000-8000-000000000004", path_id: "pid_30000001-0000-4000-8000-000000000001", evidence_ids: ["pid_20000002-0000-4000-8000-000000000002"], risk_factors: [{ name: "Public input", evidence_id: "pid_20000002-0000-4000-8000-000000000002" }], version: 1, created_at: "2026-08-19T00:00:00Z", updated_at: "2026-08-19T00:00:01Z" } as const;
const path = { id: "pid_30000001-0000-4000-8000-000000000001", entry_id: "pid_30000002-0000-4000-8000-000000000002", sink_id: "pid_30000003-0000-4000-8000-000000000003", node_ids: ["pid_30000002-0000-4000-8000-000000000002", "pid_30000003-0000-4000-8000-000000000003"], state: "verified", evidence_ids: [finding.evidence_ids[0]], blocked_edge: -1, version: 1, created_at: "2026-08-19T00:00:00Z", updated_at: "2026-08-19T00:00:01Z" } as const;
const activityScope = { organizationID: "pid_10000001-0000-4000-8000-000000000001", workspaceID: "pid_10000002-0000-4000-8000-000000000002", environmentID: "pid_10000003-0000-4000-8000-000000000003" };

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (error: unknown) => void;
  const promise = new Promise<T>((next, fail) => { resolve = next; reject = fail; });
  return { promise, resolve, reject };
}

function QueryScope({ children }: { children: ReactNode }) {
  const { setQueryScope } = useAPI();
  useEffect(() => setQueryScope("risk-test-scope"), [setQueryScope]);
  return children;
}

function renderRisk(pathname: "/violations" | "/exposure/attack-paths", api: ProductionRiskAPI, canWrite = false, onNavigate = vi.fn(), selectedID?: string) {
  return render(<APIProvider><QueryScope><ProductionRiskView path={pathname} api={api} canWrite={canWrite} onNavigate={onNavigate} selectedID={selectedID} activityScope={activityScope} /></QueryScope></APIProvider>);
}

function fixtureAPI(overrides: Partial<ProductionRiskAPI> = {}): ProductionRiskAPI {
  return {
    async listFindings() { return [finding]; }, async getFinding() { return { value: finding, version: '"1"' }; },
    async updateFinding() { return { value: { ...finding, status: "under_review", version: 2 }, version: '"2"', auditID: "pid_40000001-0000-4000-8000-000000000001", receiptID: "pid_40000002-0000-4000-8000-000000000002" }; },
    async acceptFindingRisk() { return { value: { ...finding, status: "accepted", acceptance_reason: "Approved exception", version: 2 }, version: '"2"', auditID: "pid_40000001-0000-4000-8000-000000000001", receiptID: "pid_40000002-0000-4000-8000-000000000002" }; },
		async createFindingTicket() { return { ticket_id: "SEC-1234" }; },
    async listAttackPaths() { return [path]; }, async getAttackPath() { return path; }, async getAttackPathBreakOptions() { return [{ path_id: path.id, target_id: path.entry_id, evidence_id: finding.evidence_ids[0], kind: "remove_node", rank: 1 }]; },
    ...overrides,
  };
}

describe("production risk views", () => {
  it.each([
    ["/violations", "Start collecting finding evidence", "Filter findings"],
    ["/exposure/attack-paths", "Map relationships for attack paths", "Filter attack paths"],
  ] as const)("shows guidance only for a fresh empty list at %s", async (route, heading, filter) => {
    const empty = deferred<[]>();
    const surface = (api: ProductionRiskAPI) => <APIProvider><QueryScope><ProductionRiskView path={route} canWrite={false} api={api} /></QueryScope></APIProvider>;
    const emptyRead = () => empty.promise;
    const view = render(surface(fixtureAPI({ listFindings: emptyRead, listAttackPaths: emptyRead })));
    expect(screen.queryByRole("heading", { name: heading })).toBeNull();
    await act(async () => empty.resolve([]));
    expect(await screen.findByRole("heading", { name: heading })).toBeVisible();

    const unavailable = async () => { throw new Error("Unavailable"); };
    view.rerender(surface(fixtureAPI({ listFindings: unavailable, listAttackPaths: unavailable })));
    expect(await screen.findByRole("alert")).toHaveTextContent(/stale/i);
    expect(screen.queryByRole("heading", { name: heading })).toBeNull();

    const rows = Array.from({ length: 9 }, (_, index) => String(index + 1));
    view.rerender(surface(fixtureAPI({
      listFindings: async () => rows.map(suffix => ({ ...finding, id: finding.id.slice(0, -1) + suffix })),
      listAttackPaths: async () => rows.map(suffix => ({ ...path, id: path.id.slice(0, -1) + suffix })),
    })));
    await userEvent.type(await screen.findByRole("searchbox", { name: filter }), "unmatched");
    expect(screen.getByText(/Nothing matches/)).toBeVisible();
    expect(screen.queryByRole("heading", { name: heading })).toBeNull();
  });

  it("filters attack paths by their actual state and canonical identifiers", async () => {
    const sink = "pid_30000003-0000-4000-8000-000000000009";
    const blocked = {
      ...path,
      id: "pid_30000001-0000-4000-8000-000000000002",
      state: "blocked" as const,
      blocked_edge: 0,
      sink_id: sink,
      node_ids: [path.entry_id, sink],
    };
    const verified = [path, ...Array.from({ length: 7 }, (_, index) => ({ ...path, id: path.id.slice(0, -1) + (index + 3) }))];
    renderRisk("/exposure/attack-paths", fixtureAPI({ listAttackPaths: async () => [blocked, ...verified] }));
    const filter = await screen.findByRole("searchbox", { name: "Filter attack paths" });
    const row = (id: string) => screen.queryByRole("button", { name: `Open attack path ${id}` });

    expect(row(blocked.id)).toHaveTextContent(`To ${sink} From ${path.entry_id}`);
    expect(row(path.id)).toHaveTextContent(`To ${path.sink_id} From ${path.entry_id}`);
    expect(row(blocked.id)).toHaveAccessibleDescription(`To ${sink} From ${path.entry_id}`);
    expect(row(blocked.id)).toHaveAttribute("title", `${path.entry_id} → ${sink}`);

    fireEvent.change(filter, { target: { value: "blocked" } });
    expect(row(blocked.id)).toBeVisible();
    expect(row(path.id)).toBeNull();
    expect(screen.getByRole("status")).toHaveTextContent("1 of 9 match");

    fireEvent.change(filter, { target: { value: "verified" } });
    expect(row(blocked.id)).toBeNull();
    expect(row(path.id)).toBeVisible();

    for (const value of [blocked.id, sink]) {
      fireEvent.change(filter, { target: { value } });
      expect(row(blocked.id)).toBeVisible();
      expect(row(path.id)).toBeNull();
    }
  });

  it.each([
    { kind: "finding", direct: true }, { kind: "attack_path", direct: true },
    { kind: "finding", direct: false }, { kind: "attack_path", direct: false },
  ] as const)("loads $kind reverse authority (direct=$direct) and removes it after permission loss", async ({ kind, direct }) => {
    const requests: Request[] = []; const navigate = vi.fn();
    const entity = kind === "finding" ? finding : path;
    const pathname = kind === "finding" ? "/violations" : "/exposure/attack-paths";
    const runID = "pid_78000009-0000-4000-8000-000000000009";
    const client = createAPIClient({ fetch: async request => {
      requests.push(request);
      return new Response(JSON.stringify({ items: [{ id: runID, agent_id: finding.agent_id, state: "queued", evidence_ids: [finding.evidence_ids[0]], definition_version: 1, version: 1 }], coverage: "partial" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
    } });
    const api = fixtureAPI();
    const view = render(<APIProvider client={client}><ProductionRiskView path={pathname} api={api} canWrite={false} canReadRuns onNavigate={navigate} selectedID={direct ? entity.id : undefined} activityScope={activityScope} /></APIProvider>);
    if (!direct) await userEvent.click(await screen.findByRole("button", { name: kind === "finding" ? `Open ${finding.title}` : `Open attack path ${path.id}` }));
    await userEvent.click(await screen.findByRole("tab", { name: "Activity" }));
    await userEvent.click(await screen.findByRole("button", { name: `Open run ${runID}` }));
    expect(requests.map(request => new URL(request.url).pathname)).toEqual([`/api/v1/security-agent-activity/${kind}/${entity.id}/runs`]);
    expect(navigate).toHaveBeenCalledWith(`/protect/security-agents?entity_id=${runID}&organization_id=${activityScope.organizationID}&workspace_id=${activityScope.workspaceID}&environment_id=${activityScope.environmentID}`);
    expect(screen.getByText(/Coverage is incomplete/)).toBeVisible();
    view.rerender(<APIProvider client={client}><ProductionRiskView path={pathname} api={api} canWrite={false} canReadRuns={false} onNavigate={navigate} selectedID={direct ? entity.id : undefined} activityScope={activityScope} /></APIProvider>);
    expect(screen.queryByRole("button", { name: `Open run ${runID}` })).not.toBeInTheDocument();
    expect(requests).toHaveLength(1);
  });

  it("refuses mismatched list-open path detail before reading related runs", async () => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ items: [], coverage: "partial" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } }));
    const api = fixtureAPI({ getAttackPath: async () => ({ ...path, id: finding.id }) });
    render(<APIProvider client={createAPIClient({ fetch: fetcher })}><ProductionRiskView path="/exposure/attack-paths" api={api} canWrite={false} canReadRuns activityScope={activityScope} /></APIProvider>);
    await userEvent.click(await screen.findByRole("button", { name: `Open attack path ${path.id}` }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Attack path detail identity mismatch");
    expect(screen.queryByText("Related Security Agent runs")).not.toBeInTheDocument();
    expect(fetcher).not.toHaveBeenCalled();
  });

  it("locks related run navigation while a finding mutation is unresolved", async () => {
    const pending = deferred<Awaited<ReturnType<ProductionRiskAPI["updateFinding"]>>>();
    const runID = "pid_78000009-0000-4000-8000-000000000009";
    const client = createAPIClient({ fetch: async () => new Response(JSON.stringify({ items: [{ id: runID, agent_id: finding.agent_id, state: "queued", evidence_ids: [finding.evidence_ids[0]], definition_version: 1, version: 1 }], coverage: "partial" }), { headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } }) });
    render(<APIProvider client={client}><ProductionRiskView path="/violations" api={fixtureAPI({ updateFinding: () => pending.promise })} canWrite canReadRuns onNavigate={vi.fn()} selectedID={finding.id} activityScope={activityScope} /></APIProvider>);
    await userEvent.click(await screen.findByRole("tab", { name: "Activity" }));
    expect(await screen.findByRole("button", { name: `Open run ${runID}` })).toBeEnabled();
    await userEvent.click(screen.getByRole("button", { name: "Mark under review" }));
    expect(screen.getByRole("button", { name: `Open run ${runID}` })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Reload related activity" })).toBeDisabled();
    await act(async () => pending.resolve(await fixtureAPI().updateFinding(finding.id, "under_review", '"1"', { idempotencyKey: "test" })));
    expect(screen.getByRole("button", { name: `Open run ${runID}` })).toBeEnabled();
  });

  it("offers Reopen finding only when the finding is not open and sends status open", async () => {
    const accepted = { ...finding, status: "accepted" as const, version: 2 };
    const updateFinding = vi.fn(async () => ({ value: { ...finding, status: "open" as const, version: 3 }, version: '"3"', auditID: "pid_40000001-0000-4000-8000-000000000001", receiptID: "pid_40000002-0000-4000-8000-000000000002" }));
    renderRisk("/violations", fixtureAPI({ getFinding: async () => ({ value: accepted, version: '"2"' }), updateFinding }), true, vi.fn(), finding.id);
    await userEvent.click(await screen.findByRole("button", { name: "Reopen finding" }));
    await waitFor(() => expect(updateFinding).toHaveBeenCalledWith(finding.id, "open", '"2"', expect.anything()));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Reopen finding" })).not.toBeInTheDocument());
  });

  it("opens a linked finding directly without enumerating a list", async () => {
    const list = vi.fn(async () => { throw new Error("List must not be required for an exact link"); });
    const get = vi.fn(async (id: string) => {
      expect(id).toBe(finding.id);
      return { value: finding, version: '"1"' };
    });
    renderRisk("/violations", fixtureAPI({ listFindings: list, getFinding: get }), false, vi.fn(), finding.id);
    const dialog = await screen.findByRole("dialog", { name: finding.title });
    await userEvent.click(within(dialog).getByRole("tab", { name: "Evidence" }));
    expect(within(dialog).getByRole("tabpanel")).toHaveTextContent(finding.evidence_ids[0]);
    expect(get).toHaveBeenCalledWith(finding.id, expect.any(AbortSignal));
    expect(list).not.toHaveBeenCalled();
    expect(screen.queryByRole("heading", { name: "Start collecting finding evidence" })).not.toBeInTheDocument();
  });

  it("opens a linked attack path directly and binds break options to its fetched authority", async () => {
    const list = vi.fn(async () => { throw new Error("List must not be required for an exact link"); });
    const get = vi.fn(async (id: string) => { expect(id).toBe(path.id); return path; });
    const options = vi.fn(fixtureAPI().getAttackPathBreakOptions);
    renderRisk("/exposure/attack-paths", fixtureAPI({ listAttackPaths: list, getAttackPath: get, getAttackPathBreakOptions: options }), false, vi.fn(), path.id);
    const dialog = await screen.findByRole("dialog", { name: "Attack path detail" });
    await waitFor(() => expect(within(dialog).getAllByRole("button", { pressed: true })).toHaveLength(1));
    await userEvent.click(within(dialog).getByRole("tab", { name: "Break options" }));
    await waitFor(() => expect(within(dialog).getByRole("tabpanel")).toHaveTextContent("1. Remove node"));
    expect(options).toHaveBeenCalledWith(path, expect.any(AbortSignal));
    expect(list).not.toHaveBeenCalled();
    expect(screen.queryByRole("heading", { name: "Map relationships for attack paths" })).not.toBeInTheDocument();
  });

  it("renders API findings, details, evidence, and capability-gated retained mutations", async () => {
    const update = vi.fn(fixtureAPI().updateFinding);
    const accept = vi.fn(fixtureAPI().acceptFindingRisk);
		const createTicket = vi.fn(fixtureAPI().createFindingTicket);
    renderRisk("/violations", fixtureAPI({ updateFinding: update, acceptFindingRisk: accept, createFindingTicket: createTicket }), true);
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    const dialog = await screen.findByRole("dialog", { name: "Public tool access" });
    await userEvent.click(within(dialog).getByRole("tab", { name: "Evidence" }));
    expect(within(dialog).getByRole("tabpanel")).toHaveTextContent(finding.evidence_ids[0]);
		await userEvent.click(screen.getByRole("button", { name: "Create ticket" }));
		await waitFor(() => expect(createTicket).toHaveBeenCalledWith(finding.id, '"1"', expect.objectContaining({ idempotencyKey: expect.any(String) })));
		expect(await screen.findByText("Ticket SEC-1234 created.")).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Mark under review" }));
    await waitFor(() => expect(update).toHaveBeenCalledWith(finding.id, "under_review", '"1"', expect.objectContaining({ idempotencyKey: expect.any(String) })));
    expect(screen.queryByRole("textbox", { name: "Risk acceptance reason" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Accept risk…" }));
    const reason = screen.getByRole("textbox", { name: "Risk acceptance reason" });
    expect(reason).toHaveAttribute("maxlength", "512");
    await userEvent.type(reason, "Approved exception");
    await userEvent.click(screen.getByRole("button", { name: "Accept risk" }));
    await waitFor(() => expect(accept).toHaveBeenCalledWith(finding.id, "Approved exception", expect.any(String), expect.objectContaining({ idempotencyKey: expect.any(String) })));
  });

  it("titles an agent check, explains it, and lists its framework references", async () => {
    const check = { ...finding, source: "prowler", rule: "agent_guardrail_missing", title: "Discovered AWS control agent_guardrail_missing", frameworks: [{ framework: "owasp_llm_top10_2025", control: "LLM01", title: "Prompt Injection" }, { framework: "eu_ai_act", control: "Article 15", title: "Accuracy, robustness and cybersecurity" }] } as unknown as typeof finding;
    renderRisk("/violations", fixtureAPI({ async listFindings() { return [check]; }, async getFinding() { return { value: check, version: '"1"' }; } }));
    await userEvent.click(await screen.findByRole("button", { name: "Open Agent has no guardrail attached" }));
    const dialog = await screen.findByRole("dialog", { name: "Agent has no guardrail attached" });
    expect(dialog).toHaveTextContent("runs without a guardrail");
    await userEvent.click(within(dialog).getByRole("tab", { name: "Evidence" }));
    await userEvent.click(within(dialog).getByText("Framework references", { selector: "summary" }));
    expect(within(dialog).getByRole("list", { name: "Framework references" })).toHaveTextContent("OWASP LLM Top 10 LLM01: Prompt InjectionEU AI Act Article 15: Accuracy, robustness and cybersecurity");
  });

  it("offers the matching Security Agent action on a finding only to a principal who may run Security Agents", async () => {
    const check = { ...finding, source: "prowler", rule: "agent_guardrail_missing", title: "Discovered AWS control agent_guardrail_missing" } as unknown as typeof finding;
    const riskAPI = fixtureAPI({ async listFindings() { return [check]; }, async getFinding() { return { value: check, version: '"1"' }; } });
    const agent = { id: "pid_20000001-0000-4000-8000-000000000001", name: "Guardrail remediation", version: 4, environmentID: "pid_10000003-0000-4000-8000-000000000003" };
    const startRemediation = vi.fn(async () => ({ runID: "pid_50000001-0000-4000-8000-000000000001", state: "waiting_approval" }));
    const remediationAPI = { listRemediationAgents: vi.fn(async () => [agent]), startRemediation };
    const view = render(<APIProvider><QueryScope><ProductionRiskView path="/violations" api={riskAPI} remediationAPI={remediationAPI} canRemediate canWrite={false} onNavigate={vi.fn()} activityScope={activityScope} /></QueryScope></APIProvider>);
    await userEvent.click(await screen.findByRole("button", { name: "Open Agent has no guardrail attached" }));
    const dialog = await screen.findByRole("dialog", { name: "Agent has no guardrail attached" });
    expect(remediationAPI.listRemediationAgents).not.toHaveBeenCalled();
    await userEvent.click(within(dialog).getByRole("tab", { name: "Fix & verify" }));
    const section = await within(dialog).findByRole("region", { name: "Fix with a Security Agent" });
    await userEvent.type(within(section).getByLabelText("Guardrail identifier or ARN"), "gr1abc");
    await userEvent.type(within(section).getByLabelText("Guardrail version"), "3");
    await userEvent.click(within(section).getByRole("button", { name: /Request approval: attach bedrock guardrail/ }));
    await waitFor(() => expect(startRemediation).toHaveBeenCalledWith(agent, check.id, { action: "attach_bedrock_guardrail", parameters: { guardrail_identifier: "gr1abc", guardrail_version: "3" } }, { idempotencyKey: expect.any(String) }));
    expect(await within(section).findByRole("status")).toHaveTextContent("waiting for approval");
    view.unmount();

    // Without the right to run Security Agents the section is not offered and nothing is asked of the API.
    const silent = { listRemediationAgents: vi.fn(async () => [agent]), startRemediation: vi.fn() };
    render(<APIProvider><QueryScope><ProductionRiskView path="/violations" api={riskAPI} remediationAPI={silent} canWrite={false} onNavigate={vi.fn()} activityScope={activityScope} /></QueryScope></APIProvider>);
    await userEvent.click(await screen.findByRole("button", { name: "Open Agent has no guardrail attached" }));
    const plain = await screen.findByRole("dialog", { name: "Agent has no guardrail attached" });
    await userEvent.click(within(plain).getByRole("tab", { name: "Fix & verify" }));
    expect(within(plain).queryByRole("region", { name: "Fix with a Security Agent" })).toBeNull();
    expect(silent.listRemediationAgents).not.toHaveBeenCalled();
  });

  it("explains why, path, fix, and verification from authoritative finding fields", async () => {
    const navigate = vi.fn();
    renderRisk("/violations", fixtureAPI(), false, navigate);
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    const dialog = await screen.findByRole("dialog", { name: "Public tool access" });
    expect(within(dialog).getByRole("heading", { name: "Why" })).toBeVisible();
    await userEvent.click(within(dialog).getByRole("tab", { name: "Evidence" }));
    const evidence = within(dialog).getByRole("tabpanel");
    expect(evidence).toHaveTextContent("Public input");
    expect(evidence).toHaveTextContent(finding.evidence_ids[0]);
    expect(evidence).toHaveTextContent(finding.path_id);
    await userEvent.click(within(dialog).getByRole("tab", { name: "Fix & verify" }));
    for (const heading of ["Fix", "Verify"]) expect(within(dialog).getByRole("heading", { name: heading })).toBeVisible();
    expect(within(dialog).getByRole("tabpanel")).toHaveTextContent("approved integration allowlist");
    await userEvent.click(within(dialog).getByRole("tab", { name: "Overview" }));
    await userEvent.click(screen.getByRole("button", { name: "Open attack path" }));
    expect(navigate).toHaveBeenCalledWith("/exposure/attack-paths?entity_id=pid_30000001-0000-4000-8000-000000000001&organization_id=pid_10000001-0000-4000-8000-000000000001&workspace_id=pid_10000002-0000-4000-8000-000000000002&environment_id=pid_10000003-0000-4000-8000-000000000003");
  });

  it("hides write controls without findings.write", async () => {
    renderRisk("/violations", fixtureAPI());
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    expect(await screen.findByRole("dialog", { name: "Public tool access" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Accept risk…" })).not.toBeInTheDocument();
		expect(screen.queryByRole("button", { name: "Create ticket" })).not.toBeInTheDocument();
  });

  it("reads the reviewer's current ticket after reload without a second delivery", async () => {
    const createTicket = vi.fn(fixtureAPI().createFindingTicket);
    const getFinding = vi.fn(fixtureAPI().getFinding);
    const api = fixtureAPI({ createFindingTicket: createTicket, getFinding });
    const first = renderRisk("/violations", api, true);
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    await userEvent.click(screen.getByRole("button", { name: "Create ticket" }));
    expect(await screen.findByText("Ticket SEC-1234 created.")).toBeVisible();
    first.unmount();
    getFinding.mockResolvedValue({ value: { ...finding, current_ticket_id: "SEC-1234" }, version: '"1"' });
    const second = renderRisk("/violations", api, true);
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    expect(await screen.findByText("Ticket SEC-1234 created.")).toBeVisible();
    expect(createTicket).toHaveBeenCalledTimes(1);
    second.unmount();
    getFinding.mockResolvedValue({ value: { ...finding, version: 2 }, version: '"2"' });
    renderRisk("/violations", api, true);
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    expect(await screen.findByRole("button", { name: "Create ticket" })).toBeEnabled();
    expect(screen.queryByText("Ticket SEC-1234 created.")).not.toBeInTheDocument();
  });

  it("reuses an outstanding ticket request created before the upgrade", async () => {
    const key = "finding-ticket-existing-attempt";
    const createFindingTicket = vi.fn(fixtureAPI().createFindingTicket);
    renderRisk("/violations", fixtureAPI({ getFinding: async () => ({ value: { ...finding, pending_ticket_key: key }, version: '"1"' }), createFindingTicket }), true);
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    await userEvent.click(await screen.findByRole("button", { name: "Retry ticket creation" }));
    expect(createFindingTicket).toHaveBeenCalledWith(finding.id, '"1"', { idempotencyKey: key });
  });

  it("renders API attack-path order, evidence, and ranked path-local break options", async () => {
    renderRisk("/exposure/attack-paths", fixtureAPI());
    await userEvent.click(await screen.findByRole("button", { name: `Open attack path ${path.id}` }));
    const dialog = await screen.findByRole("dialog", { name: "Attack path detail" });
    await waitFor(() => expect(dialog).toHaveTextContent(path.entry_id));
    await userEvent.click(within(dialog).getByRole("tab", { name: "Break options" }));
    expect(within(dialog).getByRole("tabpanel")).toHaveTextContent("1. Remove node");
    expect(dialog).not.toHaveTextContent(/ticket|rerun|simulate/i);
  });

  it("opens a read-only finding on its linked path and only reveals another identity on expansion", async () => {
    const destination = { kind: "asset" as const, name: "Pilot resource", provider: "gcp" as const, source_kind: "gcp_resource" };
    const source = { ...destination, name: "Pilot agent", kind: "agent" as const };
    const direct = { id: finding.evidence_ids[0], from_id: path.entry_id, from: source, to_id: path.sink_id, to: destination,
      type: "granted_read", provider: "gcp", evidence_kind: "configured", state: "present" as const, operation: "get", record_id: "direct-grant",
      authority_scope: "project/pilot", checked_at: path.updated_at, observed_at: path.updated_at, coverage: "complete", history: [] };
    const branch = { ...direct, id: finding.id, to_id: finding.agent_id, to: { ...destination, kind: "identity" as const, name: "Alternate role" }, type: "runs_as", record_id: "alternate-role" };
    const readRelationships = vi.fn<NonNullable<ProductionRiskAPI["readRelationships"]>>(async query => {
      const items = query.rootID === path.entry_id ? [direct, branch] : [direct];
      return { items, coverage: [], total_count: items.length, page_info: { next_cursor: null, has_more: false } };
    });
    const getAttackPath = vi.fn(async () => ({ ...path, state: "observed" as const }));
    renderRisk("/violations", fixtureAPI({ getAttackPath, readRelationships, describePathNodes: async () => ({
      [path.entry_id]: { kind: "agent", name: "Pilot agent", sourceKind: "gcp_agent" },
      [path.sink_id]: { kind: "asset", name: "Pilot resource", sourceKind: "gcp_resource" },
    }) }));
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    await userEvent.click(await screen.findByRole("tab", { name: "Relationships" }));
    const graph = await screen.findByRole("region", { name: "Focused relationship graph" });
    expect(await within(graph).findByRole("button", { name: "Pilot agent" })).toBeVisible();
    expect(getAttackPath).toHaveBeenCalledWith(finding.path_id, expect.any(AbortSignal));
    expect(within(graph).queryByText("Observed")).not.toBeInTheDocument();
    expect(within(graph).queryByRole("button", { name: "Alternate role" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "What can this agent reach?" }));
    expect(await within(graph).findByRole("button", { name: "Alternate role" })).toBeVisible();
  });

  it("does not expand or page an unreadable object on a finding's path", async () => {
    const readRelationships = vi.fn<NonNullable<ProductionRiskAPI["readRelationships"]>>(async () => ({
      items: [], coverage: [], total_count: 0, page_info: { next_cursor: null, has_more: false },
    }));
    renderRisk("/violations", fixtureAPI({ readRelationships, describePathNodes: async () => ({
      [path.entry_id]: { kind: "agent", name: "Pilot agent", sourceKind: "gcp_agent" },
    }) }));
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    await userEvent.click(await screen.findByRole("tab", { name: "Relationships" }));
    const graph = await screen.findByRole("region", { name: "Focused relationship graph" });
    expect(within(graph).getByRole("button", { name: "Object outside your access" })).toBeDisabled();
    await screen.findByText(/No relationships loaded/);
    expect(readRelationships.mock.calls.map(([query]) => query.rootID)).toEqual([path.entry_id]);
  });

  it("names the objects of a path through an MCP server: agent, server, tool", async () => {
    const [agentID, serverID] = path.node_ids;
    const describePathNodes = vi.fn(async () => ({
      [agentID]: { name: "support", kind: "agent" as const, sourceKind: "aws_bedrock_agent" },
      [serverID]: { name: "tools", kind: "tool" as const, sourceKind: "aws_agentcore_gateway" },
    }));
    renderRisk("/exposure/attack-paths", fixtureAPI({ describePathNodes }));
    await userEvent.click(await screen.findByRole("button", { name: `Open attack path ${path.id}` }));
    const steps = within(await screen.findByRole("list", { name: "Path steps" })).getAllByRole("listitem").map((item) => item.textContent);
    expect(steps.slice(0, 2)).toEqual(["Agent · support", "MCP server · tools"]);
    // A node the caller may not read is not named.
    for (const step of steps.slice(2)) expect(step).toBe("Object outside your access");
    expect(describePathNodes).toHaveBeenCalledWith(path.node_ids, expect.any(AbortSignal));
    // The fix names its target.
    await userEvent.click(screen.getByRole("tab", { name: "Break options" }));
    expect(await screen.findByText(/Remove node at support/)).toBeVisible();
  });

  it.each([
    ["mcp_server_unapproved", "posture", "Agent uses an unapproved MCP server", "nobody has approved in the MCP registry"],
    ["mcp_server_blocked", "posture", "Agent uses a blocked MCP server", "the MCP registry blocks"],
    ["mcp_server_no_auth", "posture", "Agent uses a remote MCP server with no authentication", "names no authentication"],
    ["mcp_server_unpinned_package", "posture", "Agent starts an MCP server from an unpinned package", "no exact version"],
    ["mcp_execute_tool_production", "posture", "Production agent can run code through an MCP tool", "runs code or commands"],
    ["agent_content_moderation_low", "posture", "Agent content moderation is set to the lowest level", "filtered least"],
    ["skill_scripts_production", "posture", "Production agent ships a skill with executable scripts", "ships scripts"],
    ["skill_unowned", "posture", "Agent skill has no code owner", "No code owner is named"],
    ["agent_role_unused_ai_permissions", "prowler", "Agent's role holds model permissions it does not use", "did not make in the last seven days"],
    ["agent_data_service_wide_access", "prowler", "An agent's role can reach every resource of a data service", "every resource of the service"],
    ["agent_service_account_admin_role", "prowler", "Agent's service account holds an administrator role", "administrator-level role on its project"],
    ["agent_model_armor_missing", "prowler", "Agent runs without Model Armor", "Model Armor screens nothing"],
  ])("explains the %s finding", async (rule, source, title, why) => {
    // A posture finding stores its own title; a discovery check is titled here.
    const value = { ...finding, source, rule, title: source === "posture" ? title : `Discovered AWS control ${rule}` } as unknown as typeof finding;
    renderRisk("/violations", fixtureAPI({ async listFindings() { return [value]; }, async getFinding() { return { value, version: '"1"' }; } }));
    await userEvent.click(await screen.findByRole("button", { name: `Open ${title}` }));
    expect(await screen.findByRole("dialog", { name: title })).toHaveTextContent(why);
  });

  it("opens attack-path detail immediately and preserves independent partial loading and error truth", async () => {
    const detail = deferred<typeof path>();
    const options = deferred<readonly []>();
    const getAttackPath = vi.fn(() => detail.promise);
    const getAttackPathBreakOptions = vi.fn().mockReturnValueOnce(options.promise).mockResolvedValueOnce([]);
    renderRisk("/exposure/attack-paths", fixtureAPI({
      getAttackPath,
      getAttackPathBreakOptions,
    }));
    await userEvent.click(await screen.findByRole("button", { name: `Open attack path ${path.id}` }));

    const dialog = screen.getByRole("dialog", { name: "Attack path detail" });
    expect(within(dialog).getByRole("tabpanel")).toHaveTextContent("Loading path detail…");
    await userEvent.click(within(dialog).getByRole("tab", { name: "Break options" }));
    expect(within(dialog).getByRole("tabpanel")).toHaveTextContent("Loading break options…");
    await act(async () => detail.resolve(path));
    expect(within(dialog).getByRole("tabpanel")).toHaveTextContent("Loading break options…");
    await act(async () => options.reject(new Error("Break-option provider unavailable")));
    expect(await screen.findByText("Break-option provider unavailable")).toHaveAttribute("role", "alert");
    await userEvent.click(within(dialog).getByRole("button", { name: "Retry break options" }));
    expect(await within(dialog).findByText("No supported options to break this path.")).toBeVisible();
    expect(getAttackPath).toHaveBeenCalledTimes(1);
    expect(getAttackPathBreakOptions).toHaveBeenCalledTimes(2);
    await userEvent.click(within(dialog).getByRole("tab", { name: "Path" }));
    expect(within(dialog).getByRole("tabpanel")).toHaveTextContent(path.entry_id);
  });

  it("retries a failed finding detail from its list row", async () => {
    const getFinding = vi.fn(fixtureAPI().getFinding).mockRejectedValueOnce(new Error("Finding evidence unavailable"));
    renderRisk("/violations", fixtureAPI({ getFinding }));
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Finding evidence unavailable");
    await userEvent.click(screen.getByRole("button", { name: "Retry finding" }));
    expect(await screen.findByRole("dialog", { name: finding.title })).toBeVisible();
    expect(getFinding).toHaveBeenCalledTimes(2);
    expect(getFinding).toHaveBeenLastCalledWith(finding.id, expect.any(AbortSignal));
  });

  it("aborts finding detail on route unmount and ignores a late response", async () => {
    const detail = deferred<{ value: typeof finding; version: string }>();
    let signal: AbortSignal | undefined;
    const api = fixtureAPI({ getFinding: vi.fn((_id, currentSignal) => { signal = currentSignal; return detail.promise; }) });
    const view = renderRisk("/violations", api);
    await userEvent.click(await screen.findByRole("button", { name: "Open Public tool access" }));
    expect(signal?.aborted).toBe(false);

    view.rerender(<APIProvider><QueryScope><ProductionRiskView path="/exposure/attack-paths" api={api} canWrite={false} /></QueryScope></APIProvider>);
    expect(signal?.aborted).toBe(true);
    await act(async () => detail.resolve({ value: finding, version: '"1"' }));
    expect(screen.queryByRole("dialog", { name: "Public tool access" })).not.toBeInTheDocument();
  });

  it("aborts both attack-path detail requests on route unmount and ignores late settlements", async () => {
    const detail = deferred<typeof path>();
    const options = deferred<readonly []>();
    const signals: AbortSignal[] = [];
    const api = fixtureAPI({
      getAttackPath: vi.fn((_id, signal) => { if (signal) signals.push(signal); return detail.promise; }),
      getAttackPathBreakOptions: vi.fn((_id, signal) => { if (signal) signals.push(signal); return options.promise; }),
    });
    const view = renderRisk("/exposure/attack-paths", api);
    await userEvent.click(await screen.findByRole("button", { name: `Open attack path ${path.id}` }));
    expect(signals).toHaveLength(2);

    view.rerender(<APIProvider><QueryScope><ProductionRiskView path="/violations" api={api} canWrite={false} /></QueryScope></APIProvider>);
    expect(signals.every((signal) => signal.aborted)).toBe(true);
    await act(async () => { detail.resolve(path); options.resolve([]); });
    expect(screen.queryByRole("dialog", { name: "Attack path detail" })).not.toBeInTheDocument();
  });
});
