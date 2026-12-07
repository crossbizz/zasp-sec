"use client";

import type { OrganizationPlan } from "../../../apps/web/api/generated";

import { CaptureGettingStarted } from "../onboarding/CaptureGettingStarted";
import { GettingStarted } from "../onboarding/GettingStarted";
import { captureConsoleInteraction } from "../../analytics/browser";
import { useConsoleFeatureFlag } from "../../analytics/useConsoleFeatureFlag";
import { ProviderLogo } from "../../components/ProviderLogo";

import { workforceAPI } from "../../../apps/web/api/workforce-inventory";
import { WorkforceInventory } from "./WorkforceInventory";
import { reviewAPI } from "../../../apps/web/api/inventory-review";
import { InventoryReview } from "./InventoryReview";
import { AgentPosture } from "./AgentPosture";
import { InventoryRelationships } from "./InventoryRelationships";
import { postureAPI } from "../../../apps/web/api/agent-posture";
import { aiBillOfMaterials } from "./ai-bom";
import { useCallback, useEffect, useMemo, useRef, useState, type ComponentProps, type ReactNode } from "react";

import type { APIClient } from "../../../apps/web/api/client";
import { APIProductError, APITransportError, createAPIClient, requireAPIData } from "../../../apps/web/api/client";
import { NOT_AN_AGENT_TAG, decodeAgentEvidencePackResponse, decodeAgentMutation, decodeAgentSessionPage, decodeCapabilityPage, decodeHomeSummary, decodeInventoryDetail, decodeInventoryPage, decodeRelationshipPage } from "../../../apps/web/api/decoders";
import type { AgentEvidencePackResponse, ComplianceDownloadFormat, ComplianceExport, AgentMutation, AgentOwnershipInput, AgentSession, Capability, HomeSummary, InventoryDetail, InventoryPage, InventorySummary, Relationship } from "../../../apps/web/api/generated";
import { loadAllCursorPages } from "../../../apps/web/api/pagination";
import { createEndpointMCPAPI } from "../../../apps/web/api/endpoint-mcp";
import { createComplianceAPI } from "../sessions/compliance-api";
import { useOptionalSession } from "../../auth/SessionProvider";
import { activityLink, repositoryInventoryPath } from "../../domain/activity-links";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Button, Card, Drawer, Field, MetricGrid, PageHeader } from "../../components/ui";
import { TableFilter, TablePagination, usePagedRows } from "../../components/table-tools";
import { SectionTabs } from "../../components/section-tabs";
import type { MCPInventoryAPI } from "../tools/MCPServersView";
import { scopedAddonFromSearch } from "../../domain/addon-links";
import { AddonReviews, LocalScanHelp, addonFromSearch } from "../tools/AddonReviews";
import { SkillScannerPanel } from "../tools/SkillScannerPanel";
import { AgentAccessPanel, MCPServersPanel, createMCPInventoryAPI } from "../tools/MCPServersView";
import { EndpointMCPUsage } from "../tools/EndpointMCPUsage";
import { createGatewayAPI, type GatewayAPI } from "../gateway/gateway-api";
import { GatewayServersPanel } from "../gateway/GatewayViews";
import { Time, formatTime } from "../../components/time";
import { AttributionSection, locationLabel } from "./attribution";
import { OverviewFindings } from "../risk/OverviewFindings";
import { GitHubRepositoryCoverage } from "../workflows/GitHubRepositoryCoverage";

export type ProductionAgentSecurityAPI = {
  listAgents(signal?: AbortSignal): Promise<readonly InventorySummary[]>;
  listTools(signal?: AbortSignal, inventoryClass?: "repository"): Promise<readonly InventorySummary[]>;
  listIdentities(signal?: AbortSignal): Promise<readonly InventorySummary[]>;
  listRuntimes(signal?: AbortSignal): Promise<readonly InventorySummary[]>;
  getAgent(id: string, signal?: AbortSignal): Promise<InventoryDetail>;
  getTool(id: string, signal?: AbortSignal): Promise<InventoryDetail>;
  getIdentity(id: string, signal?: AbortSignal): Promise<InventoryDetail>;
  getRuntime(id: string, signal?: AbortSignal): Promise<InventoryDetail>;
  getAgentCapabilities(id: string, signal?: AbortSignal): Promise<readonly Capability[]>;
  getAgentRelationships(id: string, signal?: AbortSignal): Promise<readonly Relationship[]>;
  listAgentSessions(id: string, signal?: AbortSignal): Promise<readonly AgentSession[]>;
  updateAgent(id: string, expectedVersion: number, input: AgentOwnershipInput, idempotencyKey: string, signal?: AbortSignal): Promise<AgentMutation>;
  getHomeSummary(signal?: AbortSignal): Promise<HomeSummary>;
  // The evidence pack of one agent for an auditor. Absent where the service
  // does not offer it; the detail then has no download.
  listWorkforce?: ReturnType<typeof workforceAPI>;
  reviewEvidence?: ReturnType<typeof reviewAPI>;
  getPosture?: ReturnType<typeof postureAPI>;
  getAgentEvidencePack?(id: string, signal?: AbortSignal): Promise<AgentEvidencePackResponse>;
  // The retained evidence pack: a compliance export job that names the agent.
  // It is requested, kept until it expires and downloaded with a grant.
  requestRetainedEvidencePack?(id: string, idempotencyKey: string, signal?: AbortSignal): Promise<ComplianceExport>;
  getRetainedEvidencePack?(exportID: string, signal?: AbortSignal): Promise<ComplianceExport>;
  downloadRetainedEvidencePack?(exportID: string, format: ComplianceDownloadFormat, signal?: AbortSignal): Promise<Blob>;
};

export function createProductionAgentSecurityAPI(client: APIClient = createAPIClient()): ProductionAgentSecurityAPI {
  const exports = createComplianceAPI(client, { organizationID: "", workspaceID: "", environmentID: "" });
  const never = new AbortController().signal;
  return {
    listWorkforce: workforceAPI(client),
    reviewEvidence: reviewAPI(client),
    getPosture: postureAPI(client),
    async listAgents(signal) { return (await loadAllCursorPages((cursor) => readAgentPage(client, cursor, signal), { ...inventoryPageBounds, signal })).items; },
    async listTools(signal, inventoryClass) { return (await loadAllCursorPages(async (cursor) => requireAPIData(await client.GET("/api/v1/tools", { params: { query: { cursor, limit: 100, class: inventoryClass } }, signal }), decodeInventoryPage), inventoryPageBounds)).items; },
    async listIdentities(signal) { return (await loadAllCursorPages(async (cursor) => requireAPIData(await client.GET("/api/v1/identities", { params: { query: { cursor, limit: 100 } }, signal }), decodeInventoryPage), inventoryPageBounds)).items; },
    async listRuntimes(signal) { return (await loadAllCursorPages(async (cursor) => requireAPIData(await client.GET("/api/v1/runtimes", { params: { query: { cursor, limit: 100 } }, signal }), decodeInventoryPage), inventoryPageBounds)).items; },
    async getAgent(id, signal) { return requireAPIData(await client.GET("/api/v1/agents/{id}", { params: { path: { id } }, signal }), decodeInventoryDetail); },
    async getTool(id, signal) { return requireAPIData(await client.GET("/api/v1/tools/{id}", { params: { path: { id } }, signal }), decodeInventoryDetail); },
    async getIdentity(id, signal) { return requireAPIData(await client.GET("/api/v1/identities/{id}", { params: { path: { id } }, signal }), decodeInventoryDetail); },
    async getRuntime(id, signal) { return requireAPIData(await client.GET("/api/v1/runtimes/{id}", { params: { path: { id } }, signal }), decodeInventoryDetail); },
    async getAgentCapabilities(id, signal) { return (await loadAllCursorPages(async (cursor) => requireAPIData(await client.GET("/api/v1/agents/{id}/capabilities", { params: { path: { id }, query: { cursor, limit: 100 } }, signal }), decodeCapabilityPage), inventoryPageBounds)).items; },
    async requestRetainedEvidencePack(id, idempotencyKey, signal) { return exports.create({ agent_id: id }, idempotencyKey, signal ?? never); },
    async getRetainedEvidencePack(exportID, signal) { return exports.status(exportID, signal ?? never); },
    async downloadRetainedEvidencePack(exportID, format, signal) { return exports.download(exportID, format, signal ?? never, () => true); },
    async getAgentEvidencePack(id, signal) { return requireAPIData(await client.GET("/api/v1/agents/{id}/evidence-pack", { params: { path: { id }, query: { format: "json" } }, signal }), (value) => decodeAgentEvidencePackResponse(value, id)); },
    async getAgentRelationships(id, signal) { return (await loadAllCursorPages(async (cursor) => requireAPIData(await client.GET("/api/v1/agents/{id}/relationships", { params: { path: { id }, query: { cursor, limit: 100 } }, signal }), decodeRelationshipPage), inventoryPageBounds)).items; },
    async listAgentSessions(id, signal) { return (await loadAllCursorPages(async (cursor) => requireAPIData(await client.GET("/api/v1/agents/{id}/sessions", { params: { path: { id }, query: { cursor, limit: 100 } }, signal }), decodeAgentSessionPage), inventoryPageBounds)).items; },
    async updateAgent(id, expectedVersion, input, idempotencyKey, signal) {
      if (!Number.isSafeInteger(expectedVersion) || expectedVersion < 1 || expectedVersion >= 1_000_000 || !/^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/.test(idempotencyKey)) throw new APITransportError("invalid_configuration", "Invalid Agent mutation precondition");
      const result = await client.PATCH("/api/v1/agents/{id}", { params: { path: { id }, header: { "Idempotency-Key": idempotencyKey, "If-Match": `"${expectedVersion}"`, "X-CSRF-Token": "" } }, body: input, signal });
      const mutation = requireAPIData(result, decodeAgentMutation);
      if (result.response.headers.get("ETag") !== `"${mutation.agent.version}"` || result.response.headers.get("X-Audit-ID") !== mutation.audit_id) throw new APITransportError("invalid_response", "Agent mutation omitted exact evidence headers");
      return mutation;
    },
    async getHomeSummary(signal) { return requireAPIData(await client.GET("/api/v1/home/summary", { signal }), decodeHomeSummary); },
  };
}

const inventoryPageBounds = { maximumItems: 10_000, maximumPages: 100 } as const;
const agentInventoryKey = "core:/discovery/assets";

async function readAgentPage(client: APIClient, cursor?: string, signal?: AbortSignal): Promise<InventoryPage> {
  return requireAPIData(await client.GET("/api/v1/agents", { params: { query: { cursor, limit: 100 } }, signal }), decodeInventoryPage);
}

type InventoryCategory = "agent" | "tool" | "identity" | "runtime" | "repository";

type ConnectedData =
  | { kind: "home"; value: HomeSummary }
  | { kind: "inventory"; title: string; category: InventoryCategory; values: readonly InventorySummary[] };

function isGitHubRepository(item: InventorySummary): boolean {
  return item.kind === "tool" && item.provider === "github" && item.source_kind === "github_repository";
}

async function loadInventoryDetail(api: ProductionAgentSecurityAPI, category: InventoryCategory, id: string, signal?: AbortSignal): Promise<InventoryDetail> {
  if (category === "repository") {
    const detail = await api.getTool(id, signal);
    if (!isGitHubRepository(detail.summary)) throw new Error("Repository record unavailable");
    return detail;
  }
  return { agent: api.getAgent, tool: api.getTool, identity: api.getIdentity, runtime: api.getRuntime }[category](id, signal);
}

type AgentContext = {
  capabilities: readonly Capability[];
  relationships: readonly Relationship[];
  sessions: readonly AgentSession[];
};

export function ProductionAgentSecurityView({ path, onNavigate, api: suppliedAPI, mcpAPI: suppliedMCPAPI, gatewayAPI: suppliedGatewayAPI, canWrite = false, plan }: { path: string; onNavigate(path: string): void; api?: ProductionAgentSecurityAPI; mcpAPI?: MCPInventoryAPI; gatewayAPI?: GatewayAPI; canWrite?: boolean; plan?: OrganizationPlan }) {
  const { client, queryScopeKey, queryGeneration } = useAPI();
  const session = useOptionalSession();
  const planRequired = session?.hasCapability("organization.plan.read") === true;
  const evidenceEnabled = plan?.capabilities.generated_evidence_packs.enabled ?? !planRequired;
  const bomEnabled = plan?.capabilities.posture.enabled ?? !planRequired;
  const api = useMemo(() => suppliedAPI ?? createProductionAgentSecurityAPI(client), [client, suppliedAPI]);
  // The MCP servers, the registry and an agent's access are read beside the
  // inventory. A caller that supplies its own inventory API supplies this one
  // too, or the page shows the inventory alone.
  const mcpAPI = useMemo(() => suppliedMCPAPI ?? (suppliedAPI ? null : createMCPInventoryAPI(client)), [client, suppliedAPI, suppliedMCPAPI]);
  // The servers registered behind the hosted gateway, on the Tools & MCP page.
  const gatewayAPI = useMemo(() => suppliedGatewayAPI ?? (suppliedAPI || suppliedMCPAPI ? null : createGatewayAPI(client)), [client, suppliedAPI, suppliedMCPAPI, suppliedGatewayAPI]);
  const search = typeof window === "undefined" ? "" : window.location.search;
  const initialDetailID = inventoryDetailIDFromSearch(search);
  const supported = connectedPaths.has(path);
  const cursorAgents = path === "/discovery/assets" && suppliedAPI === undefined;
  const load = useCallback(async (signal?: AbortSignal): Promise<ConnectedData> => {
    switch (path) {
    case "/": return { kind: "home", value: await api.getHomeSummary(signal) };
    case "/discovery/assets": return { kind: "inventory", title: "Agents", category: "agent", values: await api.listAgents(signal) };
    case "/inventory/tools": return { kind: "inventory", title: "Tools & MCP", category: "tool", values: (await api.listTools(signal)).filter(item => !isGitHubRepository(item)) };
    case repositoryInventoryPath: return { kind: "inventory", title: "Repositories", category: "repository", values: (await api.listTools(signal, "repository")).filter(isGitHubRepository) };
    case "/identities": return { kind: "inventory", title: "Identities", category: "identity", values: await api.listIdentities(signal) };
    case "/inventory/runtimes": return { kind: "inventory", title: "Runtimes", category: "runtime", values: await api.listRuntimes(signal) };
    default: throw new Error("Production route unavailable");
    }
  }, [api, path]);
  const query = useAPIQuery(`core:${path}`, load, supported && !cursorAgents);
  if (cursorAgents) {
    if (queryScopeKey === null) return <State title="Agents" status="Revalidating inventory access…" />;
    return <CursorAgentInventory key={JSON.stringify([queryScopeKey, queryGeneration])} client={client} api={api} mcpAPI={mcpAPI}
      initialDetailID={initialDetailID} onNavigate={onNavigate} canWrite={canWrite} evidenceEnabled={evidenceEnabled} bomEnabled={bomEnabled} />;
  }
  if (!supported) return <State title="Unavailable" alert="Product route unavailable" />;
  let content: ReactNode;
  if (query.status === "loading" || query.status === "idle") content = <State title="Loading" status="Loading authorized data…" />;
  else if (query.status === "forbidden") content = <State title="Forbidden" alert="Authorization rejected" />;
  else if (query.status === "error") content = <State title="Unavailable" alert="Product API unavailable" retry={() => void query.retry()} />;
  else if (!query.data) content = <State title="Empty" status="No records in this scope." />;
  else content = <>{query.status === "stale" && <div role="alert" className="form-error">Showing stale data.</div>}<ConnectedDataView current={query.status === "success"} data={query.data} api={api} mcpAPI={mcpAPI} initialDetailID={initialDetailID} onNavigate={onNavigate} canWrite={canWrite} evidenceEnabled={evidenceEnabled} bomEnabled={bomEnabled} /></>;
  if (path === "/inventory/tools") {
    return <ToolSections key={search} search={search} inventory={content} count={query.data?.kind === "inventory" ? query.data.values.length : undefined}
      mcpAPI={mcpAPI} gatewayAPI={gatewayAPI} initialDetailID={initialDetailID} canWrite={canWrite} onNavigate={onNavigate} />;
  }
  return content;
}

const connectedPaths = new Set(["/", "/discovery/assets", "/inventory/tools", repositoryInventoryPath, "/identities", "/inventory/runtimes"]);

function ConnectedDataView({ current, data, api, mcpAPI, initialDetailID, onNavigate, canWrite, evidenceEnabled, bomEnabled }: { current: boolean; data: ConnectedData; evidenceEnabled: boolean; bomEnabled: boolean; api: ProductionAgentSecurityAPI; mcpAPI: MCPInventoryAPI | null; initialDetailID: string; onNavigate(path: string): void; canWrite: boolean }) {
  return data.kind === "home" ? <ConnectedHome current={current} value={data.value} onNavigate={onNavigate} /> : <ConnectedInventory key={data.category} current={current} title={data.title} category={data.category} values={data.values} api={api} mcpAPI={mcpAPI} initialDetailID={initialDetailID} canWrite={canWrite} onNavigate={onNavigate} evidenceEnabled={evidenceEnabled} bomEnabled={bomEnabled} />;
}

function ToolSections({ search, inventory, count, mcpAPI, gatewayAPI, initialDetailID, canWrite, onNavigate }: {
  search: string; inventory: ReactNode; count?: number; mcpAPI: MCPInventoryAPI | null; gatewayAPI: GatewayAPI | null; initialDetailID: string; canWrite: boolean; onNavigate(path: string): void;
}) {
  const { client, queryScopeKey, queryGeneration } = useAPI();
  const purposeSession = useOptionalSession();
  const endpointMCP = useMemo(() => createEndpointMCPAPI(client), [client]);
  const endpointAccess = purposeSession?.status === "authenticated" && purposeSession.permissions.includes("view") ? purposeSession : null;
  const environment = purposeSession?.status === "authenticated" ? purposeSession.environmentID : "";
  const target = scopedAddonFromSearch(search, environment);
  const scanTarget = target?.state === "version" ? undefined : target;
  const addonID = target?.state === "version" ? target.id : scanTarget ? "" : addonFromSearch(search);
  const [toolSection, setToolSection] = useState(addonID || scanTarget ? "addons" : initialDetailID ? "tools" : mcpAPI ? "mcp" : gatewayAPI ? "gateway" : "tools");
  return <div className="page"><PageHeader title="Tools &amp; MCP" description="Review tools, servers and add-ons in this Environment." />
    <SectionTabs active={toolSection} onChange={id => {
      if (id !== toolSection) captureConsoleInteraction("tools_section_viewed", id);
      setToolSection(id);
    }} sections={[
      mcpAPI && { id: "mcp", label: "MCP servers", content: <MCPServersPanel api={mcpAPI} canWrite={canWrite} onNavigate={onNavigate} /> },
      endpointAccess && { id: "endpoint-mcp", label: "Endpoint usage", content: toolSection === "endpoint-mcp" &&
        <EndpointMCPUsage key={`${endpointAccess.principal.id}/${queryScopeKey}/${queryGeneration}`} api={endpointMCP}
          canManage={endpointAccess.permissions.includes("manage_workflows")} fresh={endpointAccess.isFreshAuthenticated}
          canViewDevices={endpointAccess.hasCapability("sensors.read")} onReauthenticate={endpointAccess.reauthenticate} /> },
      gatewayAPI && { id: "gateway", label: "Gateway servers", content: <GatewayServersPanel api={gatewayAPI} canWrite={canWrite} /> },
      { id: "tools", label: "Tools", count, content: inventory },
      { id: "addons", label: "Add-ons", content: toolSection === "addons" && <AddonReviews initialID={addonID} initialScan={scanTarget} environment={environment} canReview={canWrite} /> },
      { id: "scanner", label: "Skill scanner", content: toolSection === "scanner" && <SkillScannerPanel /> },
    ]} />
  </div>;
}

function ConnectedHome({ current, value, onNavigate }: { current: boolean; value: HomeSummary; onNavigate(path: string): void }) {
  const session = useOptionalSession();
  const canReadPaths = !session || session.hasCapability("attack-paths.read");
  const canReadWorkflows = !session || session.hasCapability("security-agents.read");
  const canReadSensors = !session || session.hasCapability("sensors.read");
  const environmentHealthUnavailable = value.healthy === null;
  const operational = (canReadPaths && value.high_risk_paths > 0)
    || (canReadWorkflows && value.pending_approvals + value.needs_human_runs + value.failed_runs + value.inconclusive_runs > 0)
    || (canReadSensors && value.healthy === false);
  const noActivity = current && [value.agent_count, value.high_risk_paths, value.verified_changes, value.blocked_changes,
      value.pending_approvals, value.needs_human_runs, value.failed_runs, value.inconclusive_runs,
      value.recent_contained, value.recent_remediated].every(count => count === 0);
  return <div className="page"><PageHeader title="Security overview" description={environmentHealthUnavailable ? "Authorized resources only" : "Authoritative posture for the selected scope."} />
    {noActivity && <OverviewSetupGuide environmentVisible={!environmentHealthUnavailable}
      integrations={{ read: session?.hasCapability("integrations.read") === true, write: session?.hasCapability("integrations.write") === true }}
      sensors={{ read: session?.hasCapability("sensors.read") === true, write: session?.hasCapability("sensors.write") === true }}
      onNavigate={onNavigate} />}
    <MetricGrid metrics={[{ label: "Agents", value: value.agent_count, onClick: () => onNavigate("/discovery/assets") }, { label: "High-risk paths", value: value.high_risk_paths, tone: value.high_risk_paths > 0 ? "danger" : undefined, onClick: canReadPaths ? () => onNavigate("/exposure/attack-paths") : undefined }, { label: "Verified changes", value: value.verified_changes }, { label: "Blocked changes", value: value.blocked_changes }]} />
    {session?.status === "authenticated" && session.hasCapability("findings.read") && <OverviewFindings scope={session} onNavigate={onNavigate} />}
    <LocalScanHelp />
    {environmentHealthUnavailable && <p role="status">Environment health unavailable</p>}
    {value.healthy === false && <div role="alert" className="form-error">Coverage is degraded</div>}
    {operational && <Card title="Needs attention"><div className="review-summary">
      {canReadPaths && <button type="button" onClick={() => onNavigate("/exposure/attack-paths")}><span>Critical exposures</span><strong>{value.high_risk_paths}</strong></button>}
      {canReadWorkflows && <>
        <button type="button" onClick={() => onNavigate("/protect/approvals")}><span>Pending approvals</span><strong>{value.pending_approvals} · oldest {value.oldest_approval_age_seconds}s</strong></button>
        <button type="button" onClick={() => onNavigate("/protect/security-agents")}><span>Needs human</span><strong>{value.needs_human_runs}</strong></button>
        <button type="button" onClick={() => onNavigate("/protect/security-agents")}><span>Failed or inconclusive</span><strong>{value.failed_runs + value.inconclusive_runs}</strong></button>
      </>}
      {canReadSensors && !environmentHealthUnavailable && <button type="button" onClick={() => onNavigate("/integrations/sensors")}><span>Stale launch coverage</span><strong>{value.healthy ? "Healthy" : "Degraded"}</strong></button>}
      {canReadWorkflows && <button type="button" onClick={() => onNavigate("/protect/security-agents")}><span>Recent containment</span><strong>{value.recent_contained + value.recent_remediated}</strong></button>}
    </div></Card>}
  </div>;
}

function OverviewSetupGuide(props: ComponentProps<typeof GettingStarted>) {
  const enabled = useConsoleFeatureFlag("console-overview-setup-guide", true);
  return enabled ? <GettingStarted {...props} /> : null;
}

type AgentPageView = {
  actions: ReactNode;
  message: ReactNode;
  showRows: boolean;
  browsing: boolean;
  allowSetup: boolean;
  navigation: ReactNode;
};

type ConnectedInventoryProps = {
  current: boolean;
  title: string;
  category: InventoryCategory;
  evidenceEnabled: boolean;
  bomEnabled: boolean;
  values: readonly InventorySummary[];
  api: ProductionAgentSecurityAPI;
  mcpAPI: MCPInventoryAPI | null;
  initialDetailID: string;
  canWrite: boolean;
  onNavigate(path: string): void;
  pageView?: AgentPageView;
};

function CursorAgentInventory({ client, ...props }: Omit<ConnectedInventoryProps, "current" | "title" | "category" | "values" | "pageView"> & { client: APIClient }) {
  const [cursors, setCursors] = useState<readonly (string | undefined)[]>([undefined]);
  const [fullScope, setFullScope] = useState(false);
  const cursor = cursors.at(-1);
  const read = useCallback(async (signal?: AbortSignal) => ({ cursor, page: await readAgentPage(client, cursor, signal) }), [client, cursor]);
  const pageRequest = useAPIQuery(agentInventoryKey, read, !fullScope);
  const fullRequest = useAPIQuery(agentInventoryKey, props.api.listAgents, fullScope);
  const cursorRejected = !fullScope && cursor !== undefined && pageRequest.error instanceof APIProductError && pageRequest.error.status === 404;
  const page = !cursorRejected && pageRequest.data?.cursor === cursor ? pageRequest.data?.page : undefined;
  const activeRequest = fullScope ? fullRequest : pageRequest;
  const values = fullScope ? fullRequest.data : page?.items;
  const next = page?.page_info.next_cursor;
  const nextCursor = next && !cursors.includes(next) ? next : undefined;
  const firstPage = cursors.length === 1;
  const current = activeRequest.status === "success" || activeRequest.status === "empty";

  const navigation = !fullScope && !cursorRejected && (!firstPage || nextCursor) && <nav aria-label="Agents pages" className="table-pagination">
    <span aria-current="page">Page {cursors.length}</span>
    <span className="table-pagination__controls">
      <Button type="button" disabled={firstPage} onClick={() => setCursors((items) => items.length > 1 ? items.slice(0, -1) : items)}>Previous</Button>
      <Button type="button" disabled={!nextCursor} onClick={() => { if (nextCursor) setCursors((items) => items.includes(nextCursor) ? items : [...items, nextCursor]); }}>Next</Button>
    </span>
  </nav>;

  let message: ReactNode;
  if (cursorRejected) {
    message = <p role="alert">This inventory page has expired. <Button onClick={() => setCursors([undefined])}>Return to first page</Button></p>;
  } else if (activeRequest.status === "forbidden") {
    message = <p role="alert">Inventory is unavailable in this scope.</p>;
  } else if (activeRequest.status === "error" || activeRequest.status === "stale") {
    message = <p role="alert">{values ? "Showing stale inventory." : "Inventory could not be loaded."} <Button onClick={() => void activeRequest.retry()}>Retry</Button></p>;
  } else if (!values) {
    message = <p role="status">{fullScope ? "Loading all authorized agents for search and filters…" : "Loading authorized agents…"}</p>;
  }

  const actions = <Button onClick={() => setFullScope(!fullScope)}>{fullScope ? "Browse agent pages" : "Search and filter all agents"}</Button>;
  return <ConnectedInventory {...props} current={current} title="Agents" category="agent" values={values ?? []}
    pageView={{ actions, navigation, message, showRows: Boolean(values), browsing: !fullScope, allowSetup: fullScope || firstPage && !next }} />;
}

const inventoryGuide = { agent: "agents", identity: "identities", runtime: "runtimes", tool: "tools" } as const;

function ConnectedInventory({ current, title, category, values, api, mcpAPI, initialDetailID, canWrite, onNavigate, evidenceEnabled, bomEnabled, pageView }: ConnectedInventoryProps) {
  const purposeSession = useOptionalSession();
  const [mutatedRows, setMutatedRows] = useState<Record<string, InventorySummary>>({});
  const rows = values.map((value) => mutatedRows[value.id] && mutatedRows[value.id].version >= value.version ? mutatedRows[value.id] : value);
  const [requestedFilter, setFilter] = useState<"all" | "unmanaged" | "inactive" | "dismissed">("all");
  const unmanagedCount = rows.filter((row) => row.management_state === "unmanaged").length;
  const dismissedCount = rows.filter((row) => row.management_state === "dismissed").length;
  // Inactive: no activity signal for 30 days. An agent with no activity
  // source is unknown and is not counted here.
  const inactiveCount = rows.filter((row) => row.activity_state === "inactive" && row.management_state !== "dismissed").length;
  // The Dismissed filter exists only while something is dismissed.
  const filter = pageView?.browsing || requestedFilter === "dismissed" && dismissedCount === 0 ? "all" : requestedFilter;
  // A dismissed agent is a recorded false positive: it leaves the agent list
  // and stays reachable under its own filter.
  const visibleRows = category !== "agent" ? rows : filter === "all" ? rows.filter((row) => row.management_state !== "dismissed") : filter === "inactive" ? rows.filter((row) => row.activity_state === "inactive" && row.management_state !== "dismissed") : rows.filter((row) => row.management_state === filter);
  const paged = usePagedRows(visibleRows, inventoryRowText);
  const displayedRows = pageView?.browsing ? visibleRows : paged.rows;
  const [selected, setSelected] = useState<InventoryDetail | null>(null);
  const repositoryIntegration = category === "repository"
    ? selected?.sources.find(source => source.provider === "github" && source.winning)?.integration_id
    : undefined;
  const [agentContext, setAgentContext] = useState<AgentContext | null>(null);
  const [detailError, setDetailError] = useState(false);
  const [owner, setOwner] = useState("");
  const [team, setTeam] = useState("");
  const [tags, setTags] = useState("");
  const [notAnAgent, setNotAnAgent] = useState(false);
  // The reserved tag is the checkbox's, never the free-text field's.
  const populate = (summary: InventorySummary) => { setOwner(summary.owner); setTeam(summary.team); setTags(summary.tags.filter((tag) => tag !== NOT_AN_AGENT_TAG).join(", ")); setNotAnAgent(summary.tags.includes(NOT_AN_AGENT_TAG)); };
  const [mutationError, setMutationError] = useState("");
  const [packState, setPackState] = useState<{ agent: string; busy: boolean; error: string; notice: string }>({ agent: "", busy: false, error: "", notice: "" });
  const [retained, setRetained] = useState<{ agent: string; job: ComplianceExport | null; busy: boolean; error: string; notice: string; key: string }>({ agent: "", job: null, busy: false, error: "", notice: "", key: "" });
  const retainedError = (error: unknown) => error instanceof APIProductError && error.status === 403 ? (error.product.code === "fresh_auth_required" ? "Sign in again, then request the retained pack: a new export needs fresh authentication." : "A retained pack needs the compliance, audit and view permissions.") : error instanceof APIProductError && error.status === 429 ? "The export quota of this Environment is used up. Try again after an export expires." : "The retained evidence pack request failed. Retry.";
  // A retained pack is an export job: request it, then download it once the
  // export worker has stored it. A retry reuses the request's key.
  const requestRetainedPack = async (agent: InventorySummary) => {
    if (!api.requestRetainedEvidencePack || retained.busy) return;
    const key = retained.agent === agent.id && retained.key && !retained.job ? retained.key : `evidence-pack-${crypto.randomUUID()}`;
    setRetained({ agent: agent.id, job: null, busy: true, error: "", notice: "", key });
    try {
      const job = await api.requestRetainedEvidencePack(agent.id, key);
      setRetained({ agent: agent.id, job, busy: false, error: "", notice: "", key });
    } catch (error) { setRetained({ agent: agent.id, job: null, busy: false, error: retainedError(error), notice: "", key }); }
  };
  const refreshRetainedPack = async () => {
    if (!api.getRetainedEvidencePack || !retained.job || retained.busy) return;
    setRetained({ ...retained, busy: true, error: "", notice: "" });
    try { setRetained({ ...retained, job: await api.getRetainedEvidencePack(retained.job.id), busy: false, error: "", notice: "" }); }
    catch (error) { setRetained({ ...retained, busy: false, error: retainedError(error), notice: "" }); }
  };
  const downloadRetainedPack = async (agent: InventorySummary, format: ComplianceDownloadFormat) => {
    if (!api.downloadRetainedEvidencePack || !retained.job || retained.busy) return;
    setRetained({ ...retained, busy: true, error: "", notice: "" });
    try {
      const blob = await api.downloadRetainedEvidencePack(retained.job.id, format);
      const link = document.createElement("a");
      link.href = URL.createObjectURL(blob);
      link.download = `agent-evidence-${agent.name.replace(/[^A-Za-z0-9._-]+/g, "-")}-retained.${format === "human" ? "md" : format}`;
      link.click();
      URL.revokeObjectURL(link.href);
      setRetained({ ...retained, busy: false, error: "", notice: "Retained evidence pack handed to your browser." });
    } catch (error) { setRetained({ ...retained, busy: false, error: retainedError(error), notice: "" }); }
  };
  // The pack is one request; the JSON document and its Markdown rendering are
  // handed to the browser as two files.
  const downloadEvidencePack = async (agent: InventorySummary) => {
    if (!api.getAgentEvidencePack || packState.busy) return;
    setPackState({ agent: agent.id, busy: true, error: "", notice: "" });
    try {
      const response = await api.getAgentEvidencePack(agent.id);
      const base = `agent-evidence-${agent.name.replace(/[^A-Za-z0-9._-]+/g, "-")}`;
      saveFile(`${base}.json`, JSON.stringify(response.pack, null, 2), "application/json");
      saveFile(`${base}.md`, response.markdown, "text/markdown");
      const sections = [["Findings", response.pack.findings.status], ["Security Agent actions", response.pack.security_agent_runs.status], ["Red team definitions", response.pack.red_team_tests.status], ["Red team results", response.pack.red_team_runs.status]] as const;
      const incomplete = sections.filter(([, status]) => status !== "complete").map(([name, status]) => `${name}: ${evidencePackStatusLabels[status]}`);
      setPackState({ agent: agent.id, busy: false, error: "", notice: incomplete.length === 0 ? "Evidence pack downloaded as JSON and Markdown." : `Evidence pack downloaded. Not complete — ${incomplete.join("; ")}.` });
    } catch (error) {
      setPackState({ agent: agent.id, busy: false, error: error instanceof APIProductError && error.status === 403 ? "You may not read this agent's evidence." : "The evidence pack could not be generated. Retry.", notice: "" });
    }
  };
  const [saving, setSaving] = useState(false);
  const [pending, setPending] = useState<{ id: string; version: number; input: AgentOwnershipInput; key: string } | null>(null);
  const detailRequest = useRef<AbortController | null>(null);
  const loadDetail = async (id: string, signal?: AbortSignal) => {
    try {
      const detail = await loadInventoryDetail(api, category, id, signal);
      const context = category === "agent" ? await loadAgentContext(api, id, signal) : null;
      if (signal?.aborted) return;
      setSelected(detail); setAgentContext(context); populate(detail.summary); setDetailError(false);
      captureConsoleInteraction("inventory_detail_opened", category);
    }
    catch { if (!signal?.aborted) setDetailError(true); }
  };
  useEffect(() => {
    if (initialDetailID === "") return;
    const controller = new AbortController();
    detailRequest.current?.abort(); detailRequest.current = controller;
    void loadInventoryDetail(api, category, initialDetailID, controller.signal).then(async (detail) => ({ detail, context: category === "agent" ? await loadAgentContext(api, initialDetailID, controller.signal) : null })).then(
      ({ detail, context }) => {
        if (controller.signal.aborted) return;
        setSelected(detail); setAgentContext(context); populate(detail.summary); setDetailError(false);
        captureConsoleInteraction("inventory_detail_opened", category);
      },
      () => { if (!controller.signal.aborted) setDetailError(true); },
    );
    return () => { controller.abort(); if (detailRequest.current === controller) detailRequest.current = null; };
  }, [api, category, initialDetailID]);
  useEffect(() => () => detailRequest.current?.abort(), []);
  const open = (item: InventorySummary) => {
    detailRequest.current?.abort(); const controller = new AbortController(); detailRequest.current = controller;
    setInventoryDetailURL(item.id); void loadDetail(item.id, controller.signal);
  };
  const close = () => {
    if (saving) return;
    detailRequest.current?.abort();
    detailRequest.current = null;
    if (initialDetailID) onNavigate(window.location.pathname);
    else setInventoryDetailURL("");
    setSelected(null); setAgentContext(null); setMutationError("");
  };
  const save = async () => {
    if (!canWrite || category !== "agent" || !selected || saving) return;
    let retained = pending;
    if (!retained) {
      const dismissible = selected.summary.discovery.method !== "declared";
      const freeTags = tags.split(",").map((value) => value.trim()).filter((value) => value !== "" && value !== NOT_AN_AGENT_TAG);
      const canonicalTags = [...new Set(dismissible && notAnAgent ? [...freeTags, NOT_AN_AGENT_TAG] : freeTags)].sort();
      if (owner.trim() !== owner || team.trim() !== team || owner.length < 1 || owner.length > 128 || team.length < 1 || team.length > 128 || canonicalTags.length > 32 || canonicalTags.some((value) => value.length > 64)) { setMutationError("Enter bounded ownership and canonical tags."); return; }
      retained = { id: selected.summary.id, version: selected.summary.version, input: { owner, team, tags: canonicalTags }, key: `agent_${globalThis.crypto.randomUUID()}` };
      setPending(retained);
    }
    setSaving(true); setMutationError("");
    try {
      const result = await api.updateAgent(retained.id, retained.version, retained.input, retained.key);
      const next = { ...selected, summary: result.agent };
      setSelected(next); setMutatedRows((current) => ({ ...current, [result.agent.id]: result.agent })); setPending(null);
    } catch (error) {
      if (error instanceof APIProductError && error.status === 409) {
        setPending(null);
        try { const authoritative = await api.getAgent(retained.id); setSelected(authoritative); populate(authoritative.summary); setMutationError("Ownership changed elsewhere. The authoritative record was reloaded."); }
        catch { setMutationError("Ownership changed elsewhere and could not be reloaded."); }
      } else setMutationError("The response was interrupted. Retry reuses the exact ownership change.");
    } finally { setSaving(false); }
  };
  const inventoryTable = pageView?.showRows === false ? null
    : current && pageView?.allowSetup !== false && rows.length === 0 && !initialDetailID && category !== "repository"
    ? <CaptureGettingStarted kind={inventoryGuide[category]} onNavigate={onNavigate} />
    : <Card>{pageView?.browsing && visibleRows.length === 0 ? <p>No agents to display on this page.</p> : rows.length === 0 ? <p>No records in this scope.</p> : visibleRows.length === 0 ? <p>{filter === "unmanaged" ? "No unmanaged agents in this scope." : filter === "inactive" ? "No inactive agents in this scope. An agent with no activity source is reported as unknown, not inactive." : "Every agent found in this scope was dismissed."}</p> : <>{!pageView?.browsing && <TableFilter paged={paged} label={`Filter ${title}`} placeholder="Filter by name, source or owner" />}<div className="table-scroll"><table className="data-table"><thead><tr><th>Name</th><th>Source</th><th>Location</th>{category === "agent" && <th>Found by</th>}{category === "agent" && <th>Status</th>}{category === "agent" && <th>Activity</th>}<th>Owner</th><th>Freshness</th><th>Last seen</th></tr></thead><tbody>{displayedRows.map((item) => <tr key={item.id}><td><button className="row-title" title={item.name} aria-label={`Open ${item.name}`} onClick={() => open(item)}>{item.name}</button></td><td><span className="provider-cell"><ProviderLogo provider={item.provider} /><span className="cell-copy" title={sourceLabel(item)}>{sourceLabel(item)}</span></span></td><td>{locationLabel(item)}</td>{category === "agent" && <td>{discoveryMethodLabels[item.discovery.method]}</td>}{category === "agent" && <td>{managementStateLabels[item.management_state]}</td>}{category === "agent" && <td>{activityLabel(item)}</td>}<td>{item.owner || "Unowned"}</td><td>{item.freshness_state}</td><td><Time value={item.last_seen} /></td></tr>)}</tbody></table></div>{!pageView?.browsing && <TablePagination paged={paged} label={title} />}</>}</Card>;
  const discoveredInventory = <>{pageView?.message}{inventoryTable}{pageView?.navigation}</>;
  return <div className={category === "tool" ? undefined : "page"}>{category !== "tool" && <PageHeader title={title} description="Authorized canonical inventory." actions={pageView?.actions} />}{detailError && <div role="alert">Inventory detail unavailable</div>}{category === "agent" && !pageView?.browsing && rows.length > 0 && <div role="group" aria-label="Agent filter" className="page-actions"><Button aria-pressed={filter === "all"} onClick={() => setFilter("all")}>All agents ({rows.length - dismissedCount})</Button><Button aria-pressed={filter === "unmanaged"} onClick={() => setFilter("unmanaged")}>Unmanaged ({unmanagedCount})</Button><Button aria-pressed={filter === "inactive"} onClick={() => setFilter("inactive")}>Inactive ({inactiveCount})</Button>{dismissedCount > 0 && <Button aria-pressed={filter === "dismissed"} onClick={() => setFilter("dismissed")}>Dismissed ({dismissedCount})</Button>}</div>}{category === "agent" && api.listWorkforce ? <SectionTabs sections={[{id:"discovered",label:"Discovered agents",content:discoveredInventory},{id:"workforce",label:"Security workforce",content:<WorkforceInventory list={api.listWorkforce} onViewSecurityAgents={purposeSession?.hasCapability("security-agents.read") ? () => onNavigate("/protect/security-agents") : undefined} />}]}/> : discoveredInventory}{selected && <Drawer open title={selected.summary.name} closeDisabled={saving} onClose={close}><div className="detail-content">{category === "agent" && agentContext && api.getPosture && <AgentPosture key={"posture-" + selected.summary.id} agent={selected.summary.id} capabilities={agentContext.capabilities} getPosture={api.getPosture} />}{category === "agent" && api.reviewEvidence && <InventoryReview key={"review-" + selected.summary.id} id={selected.summary.id} purposes={["agent_discovery_verify","agent_purpose_draft"]} review={api.reviewEvidence} />}<h3>Canonical record</h3><code>{selected.summary.id}</code><h3>Ownership</h3><p>{selected.summary.owner || "Unowned"} · {selected.summary.team || "No team"}</p>{repositoryIntegration && purposeSession?.status === "authenticated" && purposeSession.hasCapability("integrations.read") &&
  <GitHubRepositoryCoverage key={selected.summary.id} integrationID={repositoryIntegration} repositoryID={selected.summary.id} scope={purposeSession}
    canWrite={purposeSession.hasCapability("integrations.write")} onNavigate={onNavigate} />}
<AttributionSection item={selected.summary} disabled={saving || pending !== null} onAssign={canWrite && category === "agent" ? (suggestedOwner, suggestedTeam) => { setOwner(suggestedOwner); if (suggestedTeam !== null) setTeam(suggestedTeam); } : undefined} />{canWrite && category === "agent" && <section aria-label="Agent ownership controls"><Field label="Owner" value={owner} disabled={saving || pending !== null} maxLength={128} onChange={(event) => setOwner(event.target.value)} /><Field label="Team" value={team} disabled={saving || pending !== null} maxLength={128} onChange={(event) => setTeam(event.target.value)} /><Field label="Tags" hint="Comma-separated, up to 32 tags." value={tags} disabled={saving || pending !== null} maxLength={2078} onChange={(event) => setTags(event.target.value)} />{selected.summary.discovery.method !== "declared" && <div className="checkbox-field"><label><input type="checkbox" checked={notAnAgent} disabled={saving || pending !== null} onChange={(event) => setNotAnAgent(event.target.checked)} /> Not an agent</label><small>Marks this as a false positive and removes it from the agent list. An owner and team are needed so the decision has a name on it.</small></div>}<Button disabled={saving} onClick={() => void save()}>{pending ? "Retry ownership change" : "Save ownership"}</Button></section>}{mutationError && <p role="alert">{mutationError}</p>}<h3>Evidence and freshness</h3><p>{selected.summary.evidence_id} · observed <Time value={selected.summary.observed_at} /> · {selected.summary.freshness_state}</p><h3>How it was found</h3><p>{sourceLabel(selected.summary)} · {discoveryMethodLabels[selected.summary.discovery.method]}{category === "agent" ? ` · ${selected.summary.management_state === "dismissed" ? "Dismissed: marked as not an agent" : selected.summary.management_state === "unmanaged" ? "Unmanaged: no owner has claimed this agent" : "Managed"}` : ""}</p>{category === "agent" && <>{purposeSession?.status === "authenticated" && purposeSession.hasCapability("policies.write") && <Button onClick={() => onNavigate(activityLink({ kind: "purpose", id: selected.summary.id }, purposeSession))}>Review agent purpose</Button>}<h3>Activity</h3><p>{activityLabel(selected.summary)}{selected.summary.activity_state === "unknown" ? ". No runtime session or provider log names this agent, so whether it is in use is not known." : selected.summary.activity_state === "inactive" && selected.summary.last_activity_at === null ? ". The provider reports its execution role unused for 90 days." : ""}</p></>}{selected.summary.discovery.signals.length > 0 && <ul aria-label="Discovery signals">{selected.summary.discovery.signals.map((signal) => <li key={signal}><code>{signal}</code>{signal.startsWith("egress:") ? " — seen at run time: this workload resolved the service's name and connected to it" : signal.startsWith("invoke:") ? " — seen in the provider's audit log: this identity invoked a model" : signal.startsWith("surface:") ? " — the platform's own API lists this under one of its AI features" : signal.startsWith("iam:") ? " — the roles or policies of the identity it runs as allow model calls" : signal.startsWith("model:") ? " — the platform's API names the model provider this serves or calls" : ""}</li>)}</ul>}{category === "agent" && bomEnabled && selected.summary.discovery.signals.length > 0 && <p><Button onClick={() => downloadAIBillOfMaterials(selected.summary)}>Download AI bill of materials</Button></p>}{category === "agent" && api.getAgentEvidencePack && <section aria-label="Evidence pack"><h3>Evidence pack</h3>{!evidenceEnabled && <p>Generating new evidence packs is unavailable on this organization’s plan.</p>}<p>One document for an auditor: how this agent was found, its findings with framework references, Security Agent actions with approvals, and red team results. It holds what you can read.</p><Button disabled={!evidenceEnabled || packState.busy} onClick={() => void downloadEvidencePack(selected.summary)}>{packState.busy && packState.agent === selected.summary.id ? "Generating evidence pack…" : "Download evidence pack"}</Button>{packState.agent === selected.summary.id && packState.error && <p role="alert">{packState.error}</p>}{packState.agent === selected.summary.id && packState.notice && <p role="status">{packState.notice}</p>}{api.requestRetainedEvidencePack && <div aria-label="Retained evidence pack"><p>A retained pack is stored as a compliance export: it is captured once, kept until it expires and can be downloaded again. It needs fresh authentication and the compliance permissions. Security Agent runs owned by the workflow executor are only in the pack generated above.</p><Button disabled={!evidenceEnabled || retained.busy} onClick={() => void requestRetainedPack(selected.summary)}>Request retained evidence pack</Button>{retained.agent === selected.summary.id && retained.job && <div aria-label="Retained evidence pack status"><p><code>{retained.job.id}</code> · {retained.job.status === "pending" ? "queued for the export worker" : retained.job.status === "completed" ? "stored" : `failed: ${retained.job.failure_code ?? "unavailable"}`} · expires <Time value={retained.job.expires_at} /></p><Button disabled={retained.busy} onClick={() => void refreshRetainedPack()}>Refresh retained pack status</Button>{retained.job.status === "completed" && <><Button disabled={retained.busy} onClick={() => void downloadRetainedPack(selected.summary, "json")}>Download retained JSON</Button><Button disabled={retained.busy} onClick={() => void downloadRetainedPack(selected.summary, "human")}>Download retained Markdown</Button><Button disabled={retained.busy} onClick={() => void downloadRetainedPack(selected.summary, "csv")}>Download retained CSV</Button></>}</div>}{retained.agent === selected.summary.id && retained.error && <p role="alert">{retained.error}</p>}{retained.agent === selected.summary.id && retained.notice && <p role="status">{retained.notice}</p>}</div>}</section>}<InventoryRelationships key={"relationships-" + selected.summary.id} item={selected.summary} onNavigate={onNavigate} /><h3>Source authority</h3><p>{selected.sources.length} source observation{selected.sources.length === 1 ? "" : "s"} · confidence {selected.summary.confidence_basis_points / 100}%</p>{category === "agent" && mcpAPI && <AgentAccessPanel key={"access-" + selected.summary.id} api={mcpAPI} agentID={selected.summary.id} />}{category === "agent" && agentContext && <AgentContextDetail value={agentContext} agentID={selected.summary.id} onNavigate={onNavigate} />}</div></Drawer>}</div>;
}

const evidencePackStatusLabels = { complete: "complete", truncated: "more records than the pack holds", not_permitted: "not readable with your access", browser_session_required: "needs a browser session", unavailable: "could not be read" } as const;

function saveFile(name: string, content: string, type: string): void {
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([content], { type }));
  link.download = name;
  link.click();
  URL.revokeObjectURL(link.href);
}

// The document is built in the browser from the summary already on screen.
function downloadAIBillOfMaterials(agent: InventorySummary): void {
  const blob = new Blob([JSON.stringify(aiBillOfMaterials(agent, new Date()), null, 2)], { type: "application/vnd.cyclonedx+json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `${agent.name.replace(/[^A-Za-z0-9._-]+/g, "-")}.cdx.json`;
  link.click();
  URL.revokeObjectURL(link.href);
}

const providerLabels = { aws: "AWS", kubernetes: "Kubernetes", github: "GitHub", okta: "Okta", microsoft: "Microsoft", salesforce: "Salesforce", saas: "SaaS", gcp: "Google Cloud" } as const;
// Whether the agent is still in use: the state and, when known, the latest
// time activity was seen.
function activityLabel(item: InventorySummary): string {
  const state = { active: "Active", inactive: "Inactive", unknown: "Unknown", not_applicable: "" }[item.activity_state];
  return item.last_activity_at ? `${state} · last activity ${formatTime(item.last_activity_at)}` : state;
}

export const managementStateLabels = { managed: "Managed", unmanaged: "Unmanaged", dismissed: "Dismissed", not_applicable: "Managed" } as const;
export const discoveryMethodLabels = { declared: "Declared by owner", provider_api: "Provider record", inferred: "Inferred from signals" } as const;
const platformLabels: Readonly<Record<string, string>> = { bedrock_agent: "Bedrock agent", agentcore_runtime: "AgentCore runtime", lambda_function: "Lambda function", iam_role: "IAM role", ec2_instance: "EC2 instance", kubernetes_workload: "workload", kubernetes_agent: "workload", github_repository: "repository", entra_agent_identity: "Entra agent identity", copilot_studio: "Copilot Studio agent", agentforce: "Agentforce agent", vertex_ai_agent_engine: "Vertex AI Agent Engine", conversational_agents: "Conversational Agents agent", gemini_enterprise: "Gemini Enterprise agent", cloud_run_service: "Cloud Run service", cloud_function: "Cloud Function", service_account: "service account" };

// The provider that reported the object and, for an agent, the kind of thing
// it is there: "AWS · Bedrock agent", "Okta · SaaS assistant".
function inventoryRowText(item: InventorySummary): string {
  return `${item.name} ${sourceLabel(item)} ${locationLabel(item)} ${item.owner} ${item.team} ${item.tags.join(" ")}`;
}

export function sourceLabel(item: InventorySummary): string {
  const provider = providerLabels[item.provider];
  if (item.kind !== "agent") return provider;
  const platform = item.discovery.platform;
  // The generic saas provider reports every SaaS platform; the platform is
  // the discovery platform itself ("SaaS · Databricks").
  if (item.provider === "saas") return `${provider} · ${platform.split("_").map((word) => word.slice(0, 1).toUpperCase() + word.slice(1)).join(" ")}`;
  const label = platformLabels[platform] ?? (platform.startsWith("saas_") ? `SaaS ${platform.slice(5).replaceAll("_", " ")}` : platform.replaceAll("_", " "));
  return `${provider} · ${label}`;
}

async function loadAgentContext(api: ProductionAgentSecurityAPI, id: string, signal?: AbortSignal): Promise<AgentContext> {
  const [capabilities, relationships, sessions] = await Promise.all([
    api.getAgentCapabilities(id, signal),
    api.getAgentRelationships(id, signal),
    api.listAgentSessions(id, signal),
  ]);
  return { capabilities, relationships, sessions };
}

const credentialKindLabels: Readonly<Record<string, string>> = { aws_role: "IAM role", aws_user: "IAM user", kubernetes_service_account: "Kubernetes service account", github_app: "GitHub App", okta_application: "Okta application", entra_service_principal: "Entra service principal", gcp_service_account: "Google Cloud service account" };

function AgentContextDetail({ value, agentID, onNavigate }: { value: AgentContext; agentID: string; onNavigate(path: string): void }) {
  const blocked = value.capabilities.filter((capability) => capability.state === "blocked");
  // The identities and credentials the agent acts with: its uses_identity
  // relationships. An identity the caller may not read has no name.
  const credentials = value.relationships.filter((relationship) => relationship.type === "uses_identity" && relationship.from_id === agentID);
  return <><h3>Identities and credentials</h3>{credentials.length === 0 ? <p>No identity or credential is recorded for this agent.</p> : <ul aria-label="Identities and credentials">{credentials.map((relationship) => <li key={relationship.id}>{relationship.to ? <><a href={`/identities?inventory=${relationship.to_id}`} aria-label={`Open identity ${relationship.to.name}`} onClick={(event) => { event.preventDefault(); onNavigate(`/identities?inventory=${relationship.to_id}`); }}>{relationship.to.name}</a> · {credentialKindLabels[relationship.to.source_kind] ?? relationship.to.source_kind.replaceAll("_", " ")} · {providerLabels[relationship.to.provider]}</> : <><code>{relationship.to_id}</code> · not readable with your access</>} · evidence <code>{relationship.evidence_id}</code></li>)}</ul>}<h3>Effective capabilities</h3>{value.capabilities.length === 0 ? <p>No capability evidence recorded.</p> : <ul>{value.capabilities.map((capability) => <li key={`${capability.category}/${capability.target_id}/${capability.outcome}`}>{capability.category} · {capability.state} · {capability.outcome} <code>{capability.target_id}</code> · evidence {capability.evidence_ids.map((id) => <code key={id}>{id}</code>)}</li>)}</ul>}<h3>Relationships</h3>{value.relationships.length === 0 ? <p>No Agent relationships recorded.</p> : <ul>{value.relationships.map((relationship) => <li key={relationship.id}>{relationship.type} · {relationship.from ? relationship.from.name : <code>{relationship.from_id}</code>} → {relationship.to ? relationship.to.name : <code>{relationship.to_id}</code>} · evidence <code>{relationship.evidence_id}</code></li>)}</ul>}<h3>Sessions</h3>{value.sessions.length === 0 ? <p>No observed sessions.</p> : <ul>{value.sessions.map((session) => <li key={session.id}><code>{session.id}</code> · started <Time value={session.started_at} /></li>)}</ul>}<h3>Runtime policy coverage</h3><p>{blocked.length === 0 ? "No blocking capability evidence is active." : `${blocked.length} capability ${blocked.length === 1 ? "is" : "are"} covered by active blocking evidence.`}</p></>;
}

const PRODUCT_ID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

export function inventoryDetailIDFromSearch(search: string): string {
  const values = new URLSearchParams(search); const entries = [...values.keys()]; const id = values.get("inventory");
  return entries.length === 1 && entries[0] === "inventory" && id !== null && PRODUCT_ID.test(id) ? id : "";
}

function setInventoryDetailURL(id: string) {
  if (typeof window === "undefined") return;
  const url = new URL(window.location.href); if (id === "") url.searchParams.delete("inventory"); else url.searchParams.set("inventory", id);
  window.history.pushState({}, "", `${url.pathname}${url.search}`);
}

function State({ title, status, alert, retry }: { title: string; status?: string; alert?: string; retry?: () => void }) {
  return <div className="page"><PageHeader title={title} description="Authorized product data for the selected scope." />{status && <p role="status">{status}</p>}{alert && <div role="alert">{alert}</div>}{retry && <Button onClick={retry}>Retry</Button>}</div>;
}
