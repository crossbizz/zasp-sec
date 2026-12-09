"use client";

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { activityLink, type ActivityScope } from "../../domain/activity-links";
import type { AttackPath, BreakOption, Finding, InventorySummary } from "../../../apps/web/api/generated";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Badge, Button, Card, Drawer, Field, PageHeader } from "../../components/ui";
import { useDetailTabs, type PageSection } from "../../components/section-tabs";
import { PagedTable, TableFilter, TablePagination, usePagedRows } from "../../components/table-tools";
import { discoveryMethodLabels, managementStateLabels, sourceLabel } from "../agents/ProductionAgentSecurityView";
import { AttributionFacts, locationLabel } from "../agents/attribution";
import { SecurityAgentActivityPanel } from "../securityagents/SecurityAgentActivityPanel";
import { useRetainedWorkflowMutation } from "../workflows/useRetainedWorkflowMutation";
import { createProductionRiskAPI, type PathNode, type ProductionRiskAPI, type VersionedRisk } from "./api";
import { useOptionalSession } from "../../auth/SessionProvider";
import { createSecurityAgentsAPI } from "../securityagents/SecurityAgentsView";
import { FindingRemediation, findingRemediation, type FindingRemediationAPI } from "./FindingRemediation";
import { createFindingRemediationAPI } from "./remediation-api";
import { AttackPathEvidence, FindingRelationshipEvidence, PathBreakOptions } from "./AttackPathEvidence";
import { Time } from "../../components/time";
import { CaptureGettingStarted } from "../onboarding/CaptureGettingStarted";
import { FindingQueueView, readFindingQueuePosition, writeFindingQueuePosition, type FindingQueuePosition } from "./FindingQueueView";
import { FindingGroupEvidence, FindingHandoff, FindingRefinement } from "./FindingGroupEvidence";
import { FindingVerification } from "./FindingVerification";
import { FindingTicketReference } from "./FindingTicketReference";
import { isGroupedFinding, type FindingQueueFilters } from "../../../apps/web/api/finding-queue";
import { fixLocation } from "./fix-links";
import "./risk-detail.css";

export function ProductionRiskView({ path, canWrite, api: suppliedAPI, remediationAPI: suppliedRemediationAPI, canRemediate = false, onNavigate = navigateInBrowser, selectedID, selectedOccurrenceID, activityScope, canReadRuns = false, initialFilters }: { path: "/violations" | "/exposure/attack-paths"; canWrite: boolean; canReadRuns?: boolean; api?: ProductionRiskAPI; remediationAPI?: FindingRemediationAPI; canRemediate?: boolean; onNavigate?: (path: string) => void; selectedID?: string; selectedOccurrenceID?: string; activityScope?: ActivityScope; initialFilters?: FindingQueueFilters }) {
  const { client, queryScopeKey, queryGeneration } = useAPI();
  const api = useMemo(() => suppliedAPI ?? createProductionRiskAPI(client), [client, suppliedAPI]);
  const session = useOptionalSession();
  const expectedScope = session?.status === "authenticated" ? `${session.organizationID}/${session.workspaceID}/${session.environmentID}` : undefined;
  // A finding's remediation is a Security Agent run, started through the Security Agent API.
  const remediationAPI = useMemo(() => suppliedRemediationAPI ?? createFindingRemediationAPI(createSecurityAgentsAPI(client, expectedScope)), [client, expectedScope, suppliedRemediationAPI]);
  if (selectedID && queryScopeKey === null) return <RiskState title="Activity detail" status="Checking access…" />;
  const detailKey = `${queryScopeKey}/${queryGeneration}/${selectedID ?? "list"}`;
  const queueAuthority = api.listFindingQueue && activityScope && queryScopeKey && session?.status === "authenticated"
    ? `${session.principal.id}/${queryScopeKey}/${queryGeneration}` : undefined;
  return path === "/violations" ? <ProductionFindingsView key={queueAuthority ?? detailKey} api={api} remediationAPI={remediationAPI} canRemediate={canRemediate} canWrite={canWrite} onNavigate={onNavigate} selectedID={selectedID} selectedOccurrenceID={selectedOccurrenceID} activityScope={activityScope} canReadRuns={canReadRuns} queueAuthority={queueAuthority} initialFilters={initialFilters} /> : <ProductionAttackPathsView key={detailKey} api={api} selectedID={selectedID} onNavigate={onNavigate} activityScope={activityScope} canReadRuns={canReadRuns} />;
}

function ProductionFindingsView({ api, remediationAPI, canRemediate, canWrite, onNavigate, selectedID, selectedOccurrenceID, activityScope, canReadRuns, queueAuthority, initialFilters }: { api: ProductionRiskAPI; remediationAPI: FindingRemediationAPI; canRemediate: boolean; canWrite: boolean; canReadRuns: boolean; onNavigate: (path: string) => void; selectedID?: string; selectedOccurrenceID?: string; activityScope?: ActivityScope; queueAuthority?: string; initialFilters?: FindingQueueFilters }) {
  const query = useAPIQuery("risk:findings", useCallback((signal?: AbortSignal) => api.listFindings(signal), [api]), !selectedID && !api.listFindingQueue);
  const session = useOptionalSession();
  const [loadedDetail, setDetail] = useState<VersionedRisk<Finding> | null>(null);
  const detail = queueAuthority && loadedDetail?.value.id !== selectedID ? null : loadedDetail;
  const [restore] = useState(() => readFindingQueuePosition(queueAuthority));
  const [queueOpened, setQueueOpened] = useState(!selectedID || Boolean(restore));
  const [selectedOccurrence, setSelectedOccurrence] = useState<string>();
  const [occurrenceReceipt, setOccurrenceReceipt] = useState<{ findingID: string; id: string }>();
  const [detailState, setDetailState] = useState<"idle" | "loading" | "error">("idle");
  const [detailID, setDetailID] = useState<string>();
  const [mutationError, setMutationError] = useState<string | null>(null);
	const [ticketID, setTicketID] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [acceptanceOpen, setAcceptanceOpen] = useState(false);
  const [initialTab, setInitialTab] = useState("overview");
  const acceptanceToggle = useRef<HTMLButtonElement>(null);
  const detailRequest = useRef<AbortController | null>(null);
	const { invalidate } = useAPI();
  const update = useRetainedWorkflowMutation<{ id: string; status: "under_review" | "open"; version: string }>("finding:update", canWrite);
  const accept = useRetainedWorkflowMutation<{ id: string; reason: string; version: string }>("finding:accept", canWrite);
	const ticket = useRetainedWorkflowMutation<{ id: string; version: string; idempotencyKey: string }>("finding:ticket", canWrite);
  const locked = update.isUnresolved || accept.isUnresolved || ticket.isUnresolved;

  useEffect(() => () => {
    detailRequest.current?.abort();
    detailRequest.current = null;
  }, []);

  const open = useCallback(async (finding: Pick<Finding, "id">, occurrenceID?: string, tab = occurrenceID ? "evidence" : "overview") => {
    detailRequest.current?.abort(); const controller = new AbortController(); detailRequest.current = controller;
    setDetail(null); setDetailID(finding.id); setSelectedOccurrence(occurrenceID); setReason("");
    setInitialTab(tab); setAcceptanceOpen(false);
		setDetailState("loading"); setMutationError(null); setTicketID(null);
    try {
      const value = await api.getFinding(finding.id, controller.signal);
      if (value.value.id !== finding.id) throw new TypeError("Finding detail identity mismatch");
      if (occurrenceID && !value.value.occurrences?.some(occurrence => occurrence.id === occurrenceID)) {
        throw new TypeError("This finding occurrence is unavailable in this environment.");
      }
      if (controller.signal.aborted || detailRequest.current !== controller) return;
			setDetail(value); setTicketID(value.value.current_ticket_id ?? null); setDetailState("idle");
    } catch (error) {
      if (!controller.signal.aborted && detailRequest.current === controller) { setDetailState("error"); setMutationError(message(error, "Finding detail is unavailable.")); }
    }
  }, [api]);
  const clear = useCallback(() => {
    detailRequest.current?.abort(); detailRequest.current = null;
    setDetail(null); setDetailID(undefined); setSelectedOccurrence(undefined); setReason(""); setMutationError(null); setDetailState("idle");
    setOccurrenceReceipt(undefined);
  }, []);
  useEffect(() => {
    let active = true;
    queueMicrotask(() => {
      if (!active) return;
      if (selectedID) {
        const position = readFindingQueuePosition(queueAuthority);
        void open({ id: selectedID }, selectedOccurrenceID ?? (position?.findingID === selectedID ? position.occurrenceID : undefined));
      } else if (queueAuthority) {
        clear();
      }
    });
    return () => { active = false; detailRequest.current?.abort(); };
  }, [clear, open, queueAuthority, selectedID, selectedOccurrenceID]);
  const close = () => {
    clear();
    if (!selectedID) return;
    if (readFindingQueuePosition(queueAuthority)?.drawer) window.history.back();
    else onNavigate("/violations");
  };
  const openFromQueue = (id: string, occurrenceID?: string, position?: FindingQueuePosition) => {
    if (!activityScope || !position) {
      void open({ id }, occurrenceID);
      return;
    }
    setQueueOpened(true);
    writeFindingQueuePosition(position);
    onNavigate(activityLink({ kind: "finding", id }, activityScope));
    writeFindingQueuePosition({ ...position, drawer: true });
  };
  // Reopen returns an accepted, resolved or under-review finding to open.
  const changeStatus = async (status: "under_review" | "open") => {
    if (!canWrite || !detail || locked) return;
    setMutationError(null);
    try {
      const result = await update.execute({ id: detail.value.id, status, version: detail.version }, (intent, attempt) => api.updateFinding(intent.id, intent.status, intent.version, attempt));
      setDetail({ value: result.value, version: result.version }); invalidate(["risk:findings"]);
    } catch (error) { setMutationError(message(error, "Finding update failed.")); }
  };
  const acceptRisk = async () => {
    if (!canWrite || !detail || locked || reason.trim() !== reason || reason.length < 1 || reason.length > 512) return;
    setMutationError(null);
    try {
      const result = await accept.execute({ id: detail.value.id, reason, version: detail.version }, (intent, attempt) => api.acceptFindingRisk(intent.id, intent.reason, intent.version, attempt));
      setDetail({ value: result.value, version: result.version }); setReason(""); setAcceptanceOpen(false); invalidate(["risk:findings"]);
      acceptanceToggle.current?.focus();
    } catch (error) { setMutationError(message(error, "Risk acceptance failed.")); }
  };
	const createTicket = async () => {
		if (!canWrite || !detail || locked) return;
		setMutationError(null);
		try {
			const idempotencyKey = detail.value.pending_ticket_key ?? `finding-ticket-${detail.value.id}-${detail.value.version}`;
			const result = await ticket.execute({ id: detail.value.id, version: detail.version, idempotencyKey }, (intent) => api.createFindingTicket(intent.id, intent.version, { idempotencyKey: intent.idempotencyKey }));
			setTicketID(result.ticket_id);
		} catch (error) { setMutationError(message(error, "Ticket creation failed.")); }
	};
	const retryTicket = async () => {
		setMutationError(null);
		try {
			const result = await ticket.retry<Awaited<ReturnType<ProductionRiskAPI["createFindingTicket"]>>>();

			setTicketID(result.ticket_id);
		} catch (error) { setMutationError(message(error, "Ticket creation failed.")); }
	};

  // Who owns the agent a finding names, and where that agent was found.
  const [agents, setAgents] = useState<Readonly<Record<string, InventorySummary>>>({});
  useEffect(() => {
    if (api.getFindingAgent || !api.listFindingAgents) return;
    const controller = new AbortController();
    api.listFindingAgents(controller.signal).then((value) => { if (!controller.signal.aborted) setAgents(value); }, () => undefined);
    return () => controller.abort();
  }, [api]);
  const detailAgentID = detail?.value.agent_id;
  const readAgent = useCallback(async (signal?: AbortSignal) => {
    if (!api.getFindingAgent || !detailAgentID) return;
    return api.getFindingAgent(detailAgentID, signal);
  }, [api, detailAgentID]);
  const agentAttribution = useAPIQuery(`risk:agent-attribution:${detailAgentID ?? ""}`, readAgent, Boolean(api.getFindingAgent && detailAgentID));
  const findings = useMemo(() => query.data ?? [], [query.data]);
  const findingText = useCallback((finding: Finding) => { const agent = finding.agent_id ? agents[finding.agent_id] : undefined; return `${findingTitle(finding)} ${finding.rule ?? ""} ${finding.severity} ${finding.status.replace("_", " ")} ${agent ? `${agent.name} ${agent.owner} ${agent.team} ${sourceLabel(agent)} ${locationLabel(agent)}` : ""}`; }, [agents]);
  const paged = usePagedRows(findings, findingText);
  if (!api.listFindingQueue && !selectedID && (query.status === "loading" || query.status === "idle")) return <RiskState title="Findings" status="Loading findings…" />;
  if (query.status === "forbidden") return <RiskState title="Findings" alert="You don’t have access to findings in this environment." />;
  if (query.status === "error") return <RiskState title="Findings" alert="Findings are unavailable." retry={() => void query.retry()} />;
  const detailAgent = agentAttribution.data ?? (detailAgentID ? agents[detailAgentID] : undefined);
  const group = detail && isGroupedFinding(detail.value) ? detail.value : undefined;
  const guidance = detail && guidanceFor(detail.value);
  const describeFinding = (finding: Finding) => {
    const agent = finding.agent_id ? agents[finding.agent_id] : undefined;
    return { title: findingTitle(finding), owner: finding.owner || agent?.owner, location: finding.location || (agent && locationLabel(agent)) };
  };
	return <div className="page"><PageHeader title="Findings" description="Review security issues and the evidence behind them in this environment." />{query.status === "stale" && <div role="alert" className="form-error">Showing stale findings. Retry before making decisions.</div>}
    {detailState === "loading" && <p role="status">Loading finding…</p>}
    {detailState === "error" && <div className="finding-queue__detail-error">
      <p role="alert">{mutationError}</p>
      {detailID && (queueOpened || !selectedID) && <Button type="button" onClick={() => void open({ id: detailID }, selectedOccurrence)}>Retry finding</Button>}
    </div>}
    {api.listFindingQueue && (queueOpened || !selectedID) ? <FindingQueueView list={api.listFindingQueue} readAdvisoryInventory={api.readAdvisoryInventory} reviewAdvisorySourceLink={canWrite ? api.reviewAdvisorySourceLink : undefined} describeFinding={describeFinding} onOpen={openFromQueue} onNavigate={onNavigate} authority={queueAuthority} restore={restore} drawerOpen={Boolean(selectedID || detail)} initialFilters={initialFilters} />
      : query.status === "empty" && !selectedID ? <CaptureGettingStarted kind="findings" onNavigate={onNavigate} /> : <Card>{selectedID ? <><p><span className="label">Linked finding</span> <code>{selectedID}</code></p><div className="button-row"><Button disabled={locked} onClick={() => void open({ id: selectedID }, selectedOccurrenceID)}>Reload linked finding</Button><Button disabled={locked} onClick={() => onNavigate("/violations")}>All findings</Button></div></> : findings.length === 0 ? <p>No findings at the last refresh.</p> : <><TableFilter paged={paged} label="Filter findings" placeholder="Filter by finding, agent, owner or source" /><div className="table-scroll"><table className="data-table"><thead><tr><th>Finding</th><th>Agent</th><th>Owner</th><th>Source</th><th>Location</th><th>Severity</th><th>Status</th><th>Updated</th></tr></thead><tbody>{paged.rows.map((finding) => { const agent = finding.agent_id ? agents[finding.agent_id] : undefined; return <tr key={finding.id}><td><button className="row-title" aria-label={`Open ${findingTitle(finding)}`} onClick={() => void open(finding)}>{findingTitle(finding)}</button></td><td>{agent ? agent.name : <span className="muted">—</span>}</td><td>{agent ? agent.owner || <span className="muted">No owner</span> : <span className="muted">—</span>}</td><td>{agent ? sourceLabel(agent) : <span className="muted">—</span>}</td><td>{agent && locationLabel(agent) || <span className="muted">—</span>}</td><td><Badge tone={finding.severity}>{finding.severity}</Badge></td><td>{finding.status.replace("_", " ")}</td><td><Time value={finding.updated_at} /></td></tr>; })}</tbody></table></div><TablePagination paged={paged} label="Findings" /></>}</Card>}
    {detail && guidance && <RiskDetailDrawer
      key={detail.value.id}
      title={findingTitle(detail.value)}
      closeDisabled={locked}
      onClose={close}
      initial={initialTab}
      headerMeta={<div className="risk-detail-meta">
        <Badge tone={detail.value.severity}>{detail.value.severity}</Badge>
        <Badge tone={detail.value.status === "under_review" ? "info" : "neutral"}>{detail.value.status.replaceAll("_", " ")}</Badge>
        <span>Version {detail.value.version}</span>
      </div>}
      sections={[
        { id: "overview", label: "Overview", content: <div className="risk-detail-overview">
          {group ? <FindingRefinement finding={group} /> : <section className="risk-detail-section"><h3>Why</h3><p>{guidance.why}</p></section>}
          <FindingOverview finding={detail.value} agent={detailAgent} loadingAgent={agentAttribution.status === "loading"} onNavigate={onNavigate} activityScope={activityScope} locked={locked} />
        </div> },
        { id: "evidence", label: "Evidence", content: <>
          {occurrenceReceipt?.findingID === group?.id && occurrenceReceipt && <p role="status">Occurrence change recorded · Receipt <code>{occurrenceReceipt.id}</code></p>}
          {group && <FindingGroupEvidence finding={group} selectedOccurrence={selectedOccurrence} controls={group.source === "code_cloud" && session?.status === "authenticated" ? {
            canWrite,
            canReview: session.permissions.includes("manage_workflows"),
            actorID: session.principal.id,
            onChanged(receiptID) {
              setOccurrenceReceipt({ findingID: group.id, id: receiptID });
              invalidate(["risk:findings"]);
              void open(group, selectedOccurrence, "evidence");
            },
          } : undefined} />}
          <FindingEvidence finding={detail.value} location={detail.value.location || (detailAgent && locationLabel(detailAgent))} />
          {group && activityScope && <div className="risk-detail-section-actions">
            <Button variant="secondary" disabled={locked} onClick={() => void open(group, selectedOccurrence, "evidence")}>Reload finding evidence</Button>
            <a href={activityLink({ kind: "finding", id: group.id }, activityScope)}>Finding link</a>
          </div>}
        </> },
        api.readRelationships && Boolean(detail.value.path_id || detail.value.agent_id) && {
          id: "relationships", label: "Relationships", content: <FindingRelationshipEvidence
            pathID={detail.value.path_id} agentID={detail.value.agent_id} agentName={detailAgent?.name} api={api}
            activityScope={activityScope} onNavigate={!locked && canReadRuns ? onNavigate : undefined} />,
        },
        { id: "fix", label: "Fix & verify", content: <>
          <section className="risk-detail-section"><h3>Fix</h3><p>{guidance.fix}</p><h3>Verify</h3><p>{guidance.verify}</p></section>
          {(group || detail.value.ticket_verification_request) && <FindingVerification finding={detail.value} compact />}
          {group && activityScope && <FindingHandoff finding={group} scope={activityScope} guidance={guidance} />}
          {canRemediate && findingRemediation(detail.value) && <FindingRemediation
            finding={detail.value} api={remediationAPI} disabled={locked} scope={activityScope} onNavigate={onNavigate} />}
        </> },
        canReadRuns && activityScope && { id: "activity", label: "Activity", content: <SecurityAgentActivityPanel
          direction="runs" kind="finding" entityID={detail.value.id} scope={activityScope} permitted disabled={locked} onNavigate={onNavigate} /> },
      ]}
      footer={(canWrite || (group && activityScope) || mutationError) && <div className="risk-detail-footer">
        {mutationError && <p role="alert" className="form-error">{mutationError}</p>}
        {locked && <p role="status">Reconciling finding change…</p>}
        {ticketID && <p role="status">Ticket <FindingTicketReference id={ticketID} /> created.</p>}
        <div className="risk-detail-section-actions" aria-label="Finding actions" role="group">
          {group && activityScope && <Button variant="primary" disabled={locked} onClick={() => onNavigate(fixLocation(group.id, activityScope))}>Open in Fix</Button>}
          {canWrite && <>
            <Button variant={group && activityScope ? "secondary" : "primary"} disabled={locked}
              onClick={() => void changeStatus(detail.value.status === "open" ? "under_review" : "open")}>
              {detail.value.status === "open" ? "Mark under review" : "Reopen finding"}
            </Button>
            {(detail.value.status === "accepted" || detail.value.status === "resolved") && <Button disabled={locked} onClick={() => void changeStatus("under_review")}>Mark under review</Button>}
            {!ticketID && <Button disabled={locked} onClick={() => void createTicket()}>{detail.value.pending_ticket_key ? "Retry ticket creation" : "Create ticket"}</Button>}
            {detail.value.source !== "code_cloud" && <Button ref={acceptanceToggle} variant="ghost" disabled={locked} aria-expanded={acceptanceOpen} onClick={() => setAcceptanceOpen(!acceptanceOpen)}>Accept risk…</Button>}
          </>}
          {ticket.canRetry && <Button onClick={() => void retryTicket()}>Retry retained ticket creation</Button>}
          {update.canRetry && <Button onClick={() => void update.retry()}>Retry retained finding update</Button>}
          {accept.canRetry && <Button onClick={() => void accept.retry()}>Retry retained risk acceptance</Button>}
        </div>
        {acceptanceOpen && canWrite && detail.value.source !== "code_cloud" && <form
          className="risk-detail-acceptance"
          onSubmit={(event) => { event.preventDefault(); void acceptRisk(); }}
        >
          <Field multiline label="Risk acceptance reason" value={reason} disabled={locked} maxLength={512} rows={2} onChange={(event) => setReason(event.target.value)} />
          <div className="risk-detail-section-actions">
            <Button type="button" variant="ghost" disabled={locked} onClick={() => { setAcceptanceOpen(false); acceptanceToggle.current?.focus(); }}>Cancel</Button>
            <Button type="submit" variant="danger" disabled={locked || reason.length < 1 || reason.trim() !== reason}>Accept risk</Button>
          </div>
        </form>}
      </div>}
    />}
  </div>;
}

function RiskDetailDrawer({ title, headerMeta, sections, initial, closeDisabled, onClose, footer }: {
  title: string;
  headerMeta?: ReactNode;
  sections: readonly (PageSection | false | null | undefined)[];
  initial: string;
  closeDisabled?: boolean;
  onClose: () => void;
  footer?: ReactNode;
}) {
  const { navigation, panels } = useDetailTabs(sections, initial);
  return <Drawer open title={title} closeDisabled={closeDisabled} onClose={onClose} headerMeta={headerMeta} navigation={navigation} footer={footer}>
    <div className="risk-detail">{panels}</div>
  </Drawer>;
}

function FindingOverview({ finding, agent, loadingAgent, onNavigate, activityScope, locked }: { finding: Finding; agent?: InventorySummary; loadingAgent: boolean; onNavigate: (path: string) => void; activityScope?: ActivityScope; locked: boolean }) {
  const pathID = finding.path_id;
  return <>
    {finding.agent_id && <section className="risk-detail-section" aria-label="Affected agent">
      <div className="risk-detail-overview__heading">
        <h3>Affected agent</h3>
        {agent && <Button variant="secondary" disabled={locked} onClick={() => onNavigate(`/discovery/assets?inventory=${agent.id}`)}>Open agent</Button>}
      </div>
      {agent ? <>
        <dl className="detail-facts">
          <div><dt>Agent</dt><dd>{agent.name}</dd></div>
          <div><dt>Owner</dt><dd>{agent.owner || "No owner assigned"}</dd></div>
          <div><dt>Team</dt><dd>{agent.team || "No team"}</dd></div>
          <div><dt>Where it runs</dt><dd>{sourceLabel(agent)}</dd></div>
        </dl>
        <details className="risk-detail-disclosure">
          <summary>Agent attribution</summary>
          <dl className="detail-facts">
            <AttributionFacts item={agent} />
            <div><dt>How it was found</dt><dd>{discoveryMethodLabels[agent.discovery.method]}</dd></div>
            <div><dt>Management</dt><dd>{managementStateLabels[agent.management_state]}</dd></div>
            <div><dt>Last seen</dt><dd><Time value={agent.last_seen} /></dd></div>
          </dl>
        </details>
      </> : loadingAgent ? <p role="status">Loading agent attribution…</p> : <p>Agent <code>{finding.agent_id}</code>. Details are unavailable in this environment.</p>}
    </section>}
    {pathID && <section className="risk-detail-section" aria-label="Linked attack path">
      <div className="risk-detail-overview__heading">
        <h3>Linked attack path</h3>
        <Button variant="secondary" disabled={locked || !activityScope} onClick={() => {
          if (activityScope) onNavigate(activityLink({ kind: "attack_path", id: pathID }, activityScope));
        }}>Open attack path</Button>
      </div>
    </section>}
    {finding.acceptance_reason && <section className="risk-detail-section"><h3>Acceptance reason</h3><p>{finding.acceptance_reason}</p></section>}
  </>;
}

function FindingEvidence({ finding, location }: { finding: Finding; location?: string }) {
  return <section className="risk-detail-section" aria-label="Finding evidence">
    <h3>Evidence references</h3>
    {location && !finding.occurrences?.length && <p><span className="label">Location</span> {location}</p>}
    {finding.rule && <p><span className="label">Rule</span> <code>{finding.rule}</code></p>}
    {finding.path_id && <p><span className="label">Path</span> <code>{finding.path_id}</code></p>}
    {finding.risk_factors.length > 0 && <dl className="detail-facts">{finding.risk_factors.map((factor) => <div key={`${factor.name}/${factor.evidence_id}`}>
      <dt>{factor.name}</dt><dd><code>{factor.evidence_id}</code></dd>
    </div>)}</dl>}
    <EvidenceReferences ids={finding.evidence_ids} />
    {!!finding.frameworks?.length && <details className="risk-detail-disclosure">
      <summary>Framework references</summary>
      <ul aria-label="Framework references">{finding.frameworks.map((reference) => <li key={`${reference.framework}:${reference.control}`}>{frameworkNames[reference.framework]} {reference.control}: {reference.title}</li>)}</ul>
    </details>}
  </section>;
}

function EvidenceReferences({ ids }: { ids: readonly string[] }) {
  if (ids.length === 1) return <p><span className="label">Evidence ID</span> <code>{ids[0]}</code></p>;
  return ids.length > 0 ? <details className="risk-detail-disclosure">
    <summary>Evidence IDs ({ids.length})</summary>
    <ul>{ids.map(id => <li key={id}><code>{id}</code></li>)}</ul>
  </details> : <p>No evidence references recorded.</p>;
}

type FindingGuidance = Readonly<{ why: string; fix: string; verify: string }>;

const frameworkNames = { owasp_agentic_top10_2026: "OWASP Agentic Top 10", owasp_llm_top10_2025: "OWASP LLM Top 10", mitre_atlas: "MITRE ATLAS", nist_ai_rmf_1_0: "NIST AI RMF", iso_iec_42001_2023: "ISO/IEC 42001", eu_ai_act: "EU AI Act" } as const;

const postureGuidance: Readonly<Record<string, FindingGuidance>> = {
  ownerless_agent: { why: "The discovered production agent has no assigned security owner.", fix: "Assign a named owner with responsibility for the agent and its production access.", verify: "Run discovery again and confirm the owner is present and this finding resolves." },
  human_credential: { why: "The agent is using a credential associated with a human identity.", fix: "Replace the human credential with a dedicated workload identity scoped to the required actions.", verify: "Rotate the credential, run discovery again, and confirm no human credential remains." },
  shared_credential: { why: "The same credential fingerprint is active on more than one agent.", fix: "Issue a distinct workload credential for each agent and revoke the shared credential.", verify: "Run discovery again and confirm every active agent has a unique credential fingerprint." },
  untrusted_production_write: { why: "Untrusted input can reach an agent that has production write access.", fix: "Separate untrusted input handling from production writes and require an enforced authorization boundary.", verify: "Re-run discovery and confirm the input-to-write condition no longer matches." },
  shell_credential: { why: "Shell execution can use a credential that reaches production.", fix: "Remove interactive shell access or isolate the production credential from the shell runtime.", verify: "Run discovery again and confirm shell execution cannot access the production credential." },
  egress_sensitive: { why: "Unrestricted network egress can reach a sensitive data surface.", fix: "Restrict egress to an approved destination allowlist and remove unnecessary sensitive-data access.", verify: "Re-run discovery and confirm either egress or sensitive-data reach is no longer present." },
  unapproved_tool: { why: "The agent can reach a remote tool outside the approved integration set.", fix: "Remove the remote tool or add it to the approved integration allowlist after a security review.", verify: "Run discovery again and confirm every reachable remote tool is approved." },
  destructive_no_control: { why: "A destructive tool action is reachable without an enforced runtime control.", fix: "Apply a blocking runtime policy or supervised approval before the destructive action can execute.", verify: "Exercise the action through the runtime gateway and confirm the policy blocks or requires approval." },
  no_runtime_coverage: { why: "The production agent does not have supported runtime policy coverage.", fix: "Deploy a supported runtime gateway or sensor and attach an active policy to the agent.", verify: "Confirm runtime readiness, then run discovery again and verify coverage is reported." },
  weak_runtime_isolation: { why: "The runtime is privileged or can access the host filesystem.", fix: "Remove privileged execution and host filesystem mounts, then use the minimum required sandbox permissions.", verify: "Redeploy the runtime and run discovery again to confirm both isolation conditions are absent." },
  cicd_production_secret: { why: "A CI/CD write path can reach production secrets.", fix: "Separate build and production secret authority and require a narrowly scoped deployment identity.", verify: "Run discovery again and confirm CI/CD write authority cannot read production secrets." },
  mcp_server_unapproved: { why: "The agent uses an MCP server nobody has approved in the MCP registry. An unreviewed server can change the tools and instructions the agent receives.", fix: "Review the server on the Tools & MCP page and approve it, or remove it from the agent's configuration.", verify: "Approve the server or run discovery again after removing it, and confirm this finding resolves." },
  mcp_server_blocked: { why: "The agent uses an MCP server the MCP registry blocks.", fix: "Remove the server from the agent's configuration, gateway or repository. If it was blocked by mistake, clear the decision on the Tools & MCP page.", verify: "Run discovery again and confirm the agent no longer uses the server." },
  mcp_server_no_auth: { why: "The agent uses a remote MCP server whose declaration names no authentication: a gateway with no authorizer, or a URL with no credential. A server that handles sign-in by itself (OAuth discovery) declares none either; confirm which it is.", fix: "Require an authorizer on the gateway, or configure the server's credential, so that only the agent can call it.", verify: "Run discovery again and confirm the server reports declared authentication." },
  mcp_server_unpinned_package: { why: "The agent starts an MCP server from a package with no exact version (npx or uvx without a version), so every start runs whatever was published last.", fix: "Pin the package to an exact version in the MCP configuration and update it deliberately.", verify: "Run discovery again and confirm the server's package is pinned." },
  mcp_execute_tool_production: { why: "An MCP server gives the agent a tool that runs code or commands, and the agent has production access. Anything that steers the agent can run code with that access. The attack path runs from the agent through the server to the tool.", fix: "Remove the tool or the server from the agent, or run the agent with an identity that has no production access.", verify: "Run discovery again and confirm the tool is gone or the agent no longer has production access." },
  skill_scripts_production: { why: "A skill in the agent's repository ships scripts (script files or files git marks executable in the skill's directory), and the agent has production access. A skill tells the agent when to run its scripts, so a change to them runs with that access. Only the file tree was read, not the scripts.", fix: "Review the scripts and keep only what the skill needs, or run the agent with an identity that has no production access.", verify: "Run discovery again and confirm the skill ships no script or the agent no longer has production access." },
  skill_unowned: { why: "No code owner is named for a skill or instruction file of the agent's repository: its CODEOWNERS file has no pattern with an owner for the path, or the repository has no CODEOWNERS file. A change to what the agent is told to do then needs no review by a named owner. Only the path patterns of CODEOWNERS were read.", fix: "Add a CODEOWNERS entry with an owner for the skill's path, and require code owner review on the default branch.", verify: "Run discovery again and confirm the skill reports an owner." },
  agent_content_moderation_low: { why: "The agent's platform reports its generative AI content moderation at the lowest level, so harmful or manipulated content is filtered least.", fix: "Raise the agent's content moderation: in Copilot Studio, set the generative AI moderation level to Medium or High; for an Azure AI Foundry agent, give it (or its model deployment) a content filter that blocks hate, sexual, violence and self-harm content; for Agentforce, turn on prompt injection detection and input toxicity detection in Einstein Trust Layer setup.", verify: "Run discovery again and confirm the agent reports a higher moderation level." },
  zombie_credential: { why: "An inactive agent still has an active credential.", fix: "Revoke the credential and remove its provider-side authorization.", verify: "Run discovery again and confirm the inactive agent has no active credential." },
};

// Checks the AWS and Google Cloud collectors raise on a discovered agent. They arrive through
// the discovery finding channel, so the stored title is generic; these are
// the titles and guidance shown.
const agentCheckGuidance: Readonly<Record<string, FindingGuidance & { title: string }>> = {
  agent_guardrail_missing: { title: "Agent has no guardrail attached", why: "The Bedrock agent runs without a guardrail, so prompts and responses are not filtered by the provider.", fix: "Create a Bedrock guardrail with the content, topic and sensitive-information policies the agent needs and attach it to the agent.", verify: "Run discovery again and confirm the agent reports a guardrail and this finding resolves." },
  agent_role_unused_90_days: { title: "Agent's execution role has not been used for 90 days", why: "The role the agent runs as has not made a call in 90 days, so its permissions are standing access nobody is using.", fix: "Confirm the agent is retired, then delete the agent and its role, or remove the role's permissions.", verify: "Run discovery again and confirm the agent is gone or the role has been used." },
  agent_role_unused_ai_permissions: { title: "Agent's role holds model permissions it does not use", why: "The policies of the role the agent runs as allow model calls that the audit log shows the role did not make in the last seven days. Unused permissions are standing access for whoever steers the agent. The agent page lists the granted, used and unused actions.", fix: "Remove the unused model actions from the role's policies, keeping the ones the agent page shows as used.", verify: "Run discovery again and confirm the agent page shows no unused granted action and this finding resolves." },
  agent_data_service_wide_access: { title: "An agent's role can reach every resource of a data service", why: "A policy of a role an agent runs as allows data actions on every resource of the service (for example every S3 bucket), so anything that steers the agent reaches all of that data. The attack path runs from the agent through its role to the data.", fix: "Replace the wildcard resource with the buckets, tables, secrets or parameters the agent needs.", verify: "Run discovery again and confirm the role's policies name specific resources and this finding resolves." },
  agent_service_account_admin_role: { title: "Agent's service account holds an administrator role", why: "The Google Cloud service account the agent runs as holds an administrator-level role on its project (Owner, Editor or an IAM administrator role), so anything that steers the agent can change the whole project or grant itself more. A workload with no service account of its own runs as the Compute Engine default service account, which often holds Editor.", fix: "Give the agent a service account of its own with only the roles it needs (for example Vertex AI User), and remove the administrator role from the project's IAM policy.", verify: "Run discovery again and confirm the agent's service account no longer lists an administrator role." },
  agent_model_armor_missing: { title: "Agent runs without Model Armor", why: "The Vertex AI agent runs in a project where Model Armor screens nothing: the project's floor setting does not cover Vertex AI and no Model Armor template exists in the agent's location, so prompts and responses are not screened for prompt injection, sensitive data or harmful content.", fix: "Enable the Model Armor floor setting for Vertex AI in the project, or create a Model Armor template in the agent's location and call it from the agent.", verify: "Run discovery again and confirm the agent reports a floor setting or a template and this finding resolves." },
  agent_role_administrator_access: { title: "Agent's execution role has administrator access", why: "The role the agent runs as allows every action on every resource, so anything that steers the agent can act on the whole account.", fix: "Replace the administrator policy with one that allows only the model, tool and data actions the agent needs.", verify: "Run discovery again and confirm the role no longer allows every action on every resource." },
};

export function findingTitle(finding: Finding): string {
  return finding.rule && Object.hasOwn(agentCheckGuidance, finding.rule) ? agentCheckGuidance[finding.rule].title : finding.title;
}

function guidanceFor(finding: Finding): FindingGuidance {
  if (finding.rule && postureGuidance[finding.rule]) return postureGuidance[finding.rule];
  if (finding.rule && Object.hasOwn(agentCheckGuidance, finding.rule)) return agentCheckGuidance[finding.rule];
  const authority = finding.rule ?? finding.compliance_context ?? finding.source;
  return {
    why: `Authoritative ${finding.source} evidence matched ${authority}.`,
    fix: "Review the cited evidence and apply the narrowest scoped control that removes the reported condition.",
    verify: "Run the authoritative source sync again and confirm the finding resolves or its linked attack path is blocked.",
  };
}

function navigateInBrowser(path: string): void {
  if (typeof window !== "undefined") window.location.assign(path);
}

function attackPathSearchText(path: AttackPath): string {
  return [path.id, path.state, ...path.node_ids, ...path.evidence_ids, path.updated_at].join(" ");
}

function ProductionAttackPathsView({ api, selectedID, onNavigate, activityScope, canReadRuns }: { api: ProductionRiskAPI; selectedID?: string; onNavigate: (path: string) => void; activityScope?: ActivityScope; canReadRuns: boolean }) {
  const query = useAPIQuery("risk:attack-paths", useCallback((signal?: AbortSignal) => api.listAttackPaths(signal), [api]), !selectedID);
  const [selectedPathID, setSelectedPathID] = useState<string | null>(null);
  const [detail, setDetail] = useState<AttackPath | null>(null);
  const [options, setOptions] = useState<readonly BreakOption[] | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [optionsError, setOptionsError] = useState<string | null>(null);
  const [nodes, setNodes] = useState<Readonly<Record<string, PathNode>>>({});
  const [attempt, setAttempt] = useState(0);
  const request = useRef<AbortController | null>(null);
  useEffect(() => () => {
    request.current?.abort();
    request.current = null;
  }, []);
  // The names of the objects on the open path: an agent, the MCP server or
  // role it goes through, and the tool or data store it ends at.
  useEffect(() => {
    if (!detail || !api.describePathNodes) return;
    const controller = new AbortController();
    api.describePathNodes(detail.node_ids, controller.signal).then((value) => { if (!controller.signal.aborted) setNodes(value); }, () => undefined);
    return () => controller.abort();
  }, [api, detail]);
  const loadOptions = useCallback(async (path: AttackPath, controller: AbortController) => {
    const current = () => !controller.signal.aborted && request.current === controller;
    try {
      const result = await api.getAttackPathBreakOptions(path, controller.signal);
      if (current()) setOptions(result);
    } catch (error) {
      if (current()) setOptionsError(message(error, "Break options are unavailable."));
    }
  }, [api]);
  const open = async (path: AttackPath) => {
    request.current?.abort();
    const controller = new AbortController(); request.current = controller;
    setNodes({}); setSelectedPathID(path.id); setDetailError(null); setOptionsError(null); setDetail(null); setOptions(null);
    const isCurrent = () => !controller.signal.aborted && request.current === controller;
    const detailRequest = api.getAttackPath(path.id, controller.signal).then(value => {
      if (!isCurrent()) return;
      if (value.id !== path.id) throw new TypeError("Attack path detail identity mismatch");
      setDetail(value);
    }).catch(error => { if (isCurrent()) setDetailError(message(error, "Attack path detail is unavailable.")); });
    await Promise.allSettled([detailRequest, loadOptions(path, controller)]);
  };
  useEffect(() => {
    if (!selectedID) return;
    const controller = new AbortController(); request.current = controller;
    const current = () => !controller.signal.aborted && request.current === controller;
    queueMicrotask(() => {
      if (!current()) return;
      setSelectedPathID(selectedID);
      void api.getAttackPath(selectedID, controller.signal).then(async value => {
        if (!current()) return;
        if (value.id !== selectedID) throw new TypeError("Attack path detail identity mismatch");
        setDetail(value);
        await loadOptions(value, controller);
      }).catch(error => {
        if (current()) { setDetailError(message(error, "Attack path detail is unavailable.")); setOptionsError("Load the path details to see break options."); }
      });
    });
    return () => controller.abort();
  }, [api, selectedID, attempt, loadOptions]);
  const close = () => { request.current?.abort(); request.current = null; setSelectedPathID(null); setDetail(null); setOptions(null); setDetailError(null); setOptionsError(null); };
  const retryPath = () => {
    if (selectedID) {
      setDetailError(null); setOptionsError(null); setOptions(null);
      setAttempt(value => value + 1);
    } else {
      const summary = query.data?.find(path => path.id === selectedPathID);
      if (summary) void open(summary);
    }
  };
  const retryOptions = () => {
    const controller = request.current;
    if (!detail || !controller || controller.signal.aborted) { retryPath(); return; }
    setOptionsError(null); setOptions(null);
    void loadOptions(detail, controller);
  };
  if (!selectedID && (query.status === "loading" || query.status === "idle")) return <RiskState title="Attack Paths" status="Loading attack paths…" />;
  if (query.status === "forbidden") return <RiskState title="Attack Paths" alert="You don’t have access to attack paths in this environment." />;
  if (query.status === "error") return <RiskState title="Attack Paths" alert="Attack paths are unavailable." retry={() => void query.retry()} />;
  const paths = query.data ?? [];
  return <div className="page"><PageHeader title="Attack Paths" description="Review how connected assets and permissions could expose your environment." />{query.status === "stale" && <div role="alert" className="form-error">Showing stale attack paths.</div>}
    {query.status === "empty" && !selectedID ? <CaptureGettingStarted kind="paths" onNavigate={onNavigate} /> : <Card className="attack-path-list">
      {selectedID ? <>
        <p>Linked attack path <code>{selectedID}</code></p>
        <Button onClick={() => onNavigate("/exposure/attack-paths")}>All attack paths</Button>
      </> : paths.length === 0 ? <p>No attack paths at the last refresh.</p> : <PagedTable
        items={paths}
        text={attackPathSearchText}
        label="attack paths"
        placeholder="Filter by path ID, node ID or state"
        head={<tr><th>Path</th><th>State</th><th>Nodes</th><th>Updated</th></tr>}
        row={(path) => <tr key={path.id}>
          <td><button
            type="button"
            className="row-title attack-path-list__path"
            aria-label={`Open attack path ${path.id}`}
            aria-describedby={`attack-path-destination-${path.id} attack-path-entry-${path.id}`}
            title={`${path.entry_id} → ${path.sink_id}`}
            onClick={() => void open(path)}
          >
            <span className="attack-path-list__endpoint" id={`attack-path-destination-${path.id}`}><span>To</span>{" "}<code>{path.sink_id}</code></span>{" "}
            <span className="attack-path-list__endpoint" id={`attack-path-entry-${path.id}`}><span>From</span>{" "}<code>{path.entry_id}</code></span>
          </button></td>
          <td>{path.state}</td>
          <td>{path.node_ids.length}</td>
          <td><Time value={path.updated_at} /></td>
        </tr>}
      />}
    </Card>}
    {selectedPathID !== null && <RiskDetailDrawer
      key={selectedPathID}
      title="Attack path detail"
      initial="path"
      onClose={selectedID ? () => onNavigate("/exposure/attack-paths") : close}
      headerMeta={detail && <div className="risk-detail-meta">
        <Badge tone={detail.state === "blocked" ? "success" : "neutral"}>{detail.state}</Badge>
        <span>{detail.node_ids.length} {detail.node_ids.length === 1 ? "step" : "steps"}</span>
        {detail.state === "blocked" && <span>Blocked edge {detail.blocked_edge}</span>}
      </div>}
      sections={[
        { id: "path", label: "Path", content: detailError ? <div className="risk-detail-feedback">
          <p role="alert">{detailError}</p><Button type="button" onClick={retryPath}>Retry path detail</Button>
        </div> : detail
          ? <AttackPathEvidence key={detail.id} path={detail} nodes={nodes} read={api.readRelationships} activityScope={activityScope} onNavigate={canReadRuns ? onNavigate : undefined} showDetails={false} />
          : <p role="status">Loading path detail…</p> },
        { id: "break-options", label: "Break options", content: <PathBreakOptions options={options} error={optionsError} nodes={nodes} onRetry={retryOptions} /> },
        detail && { id: "evidence", label: "Evidence", content: <section className="risk-detail-section" aria-label="Path evidence">
          <h3>Path evidence</h3>
          <dl className="detail-facts">
            <div><dt>Path ID</dt><dd><code>{detail.id}</code></dd></div>
            <div><dt>Version</dt><dd>{detail.version}</dd></div>
            <div><dt>Created</dt><dd><Time value={detail.created_at} /></dd></div>
            <div><dt>Updated</dt><dd><Time value={detail.updated_at} /></dd></div>
          </dl>
          <EvidenceReferences ids={detail.evidence_ids} />
        </section> },
        detail && canReadRuns && activityScope && { id: "activity", label: "Activity", content: <SecurityAgentActivityPanel
          direction="runs" kind="attack_path" entityID={detail.id} scope={activityScope} permitted onNavigate={onNavigate} /> },
      ]}
    />}
  </div>;
}

function RiskState({ title, status, alert, retry }: { title: string; status?: string; alert?: string; retry?: () => void }) {
  return <div className="page"><PageHeader title={title} />{status && <p role="status">{status}</p>}{alert && <p role="alert">{alert}</p>}{retry && <Button onClick={retry}>Retry</Button>}</div>;
}

function message(error: unknown, fallback: string): string {
  return error instanceof Error && error.message ? error.message : fallback;
}
