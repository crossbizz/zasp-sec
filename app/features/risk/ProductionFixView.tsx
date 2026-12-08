"use client";

import { useCallback, useMemo, useState, type ReactNode } from "react";
import type { Finding } from "../../../apps/web/api/generated";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Badge, Button, Card, Drawer, EmptyState, Field, LoadingState, PageHeader, Select, Tabs } from "../../components/ui";
import { TablePagination, usePagedRows } from "../../components/table-tools";
import { activityLink, type ActivityScope } from "../../domain/activity-links";
import { SecurityAgentActivityPanel } from "../securityagents/SecurityAgentActivityPanel";
import { createSecurityAgentsAPI } from "../securityagents/SecurityAgentsView";
import { createProductionRiskAPI, type ProductionRiskAPI } from "./api";
import { FindingRemediation, findingRemediation, type FindingRemediationAPI } from "./FindingRemediation";
import { FindingVerification } from "./FindingVerification";
import { FindingFixProposals } from "./FindingFixProposals";
import { createFindingFixAPI, type FindingFixAPI } from "./fix-api";
import { findingSurfaces, type FindingOccurrence } from "../../../apps/web/api/finding-queue";
import { loadAllCursorPages } from "../../../apps/web/api/pagination";
import { fixLocation, fixPath } from "./fix-links";
import { createFindingRemediationAPI } from "./remediation-api";
import { compactFindingLocation } from "./finding-location";
import "./fix.css";

const categories = [
  { id: "dependencies", label: "Dependencies", emptyTitle: "No dependency fixes", empty: "Dependency findings with source or lockfile evidence appear here." },
  { id: "code", label: "Code", emptyTitle: "No code fixes", empty: "Code findings with a source location appear here." },
  { id: "containers", label: "Containers", emptyTitle: "No container fixes", empty: "Image findings with Dockerfile or running-image evidence appear here." },
  { id: "cloud", label: "Cloud", emptyTitle: "No cloud fixes", empty: "Cloud findings with a supported provider change or owner handoff appear here." },
] as const;

type Category = (typeof categories)[number]["id"];
type FixViewProps = {
  selectedID?: string;
  scope: ActivityScope;
  canRemediate: boolean;
  canWrite?: boolean;
  canReadRuns: boolean;
  onNavigate(path: string): void;
  api?: Pick<ProductionRiskAPI, "listFindings" | "listFindingQueue" | "getFinding">;
  remediationAPI?: FindingRemediationAPI;
  fixAPI?: FindingFixAPI;
};

const codeSources = [
  { id: "sast", label: "SAST" },
  { id: "imported_assessment", label: "Imported assessment" },
  { id: "ai_code_review", label: "AI code review" },
];

function categoryOf(finding: Finding): Category | undefined {
  return categories.find((category) => category.id === finding.finding_type)?.id ??
    (findingRemediation(finding) ? "cloud" : undefined);
}

function findingSearchText(finding: Finding): string {
  return [finding.title, finding.id, finding.rule, finding.owner, finding.application, finding.location, ...(finding.occurrences ?? []).map((item) => item.location)].join(" ");
}

function isOpen(finding: Finding): boolean {
  return (finding.status === "open" || finding.status === "under_review") && finding.refinement?.bucket !== "fully_suppressed" && finding.refinement?.bucket !== "verified";
}

function canRequestCloudChange(finding: Finding): boolean {
  return isOpen(finding) && Boolean(findingRemediation(finding)) && (finding.occurrences ?? []).every((item) => item.disposition === "active");
}

export function ProductionFixView({ selectedID, scope, canRemediate, canReadRuns, canWrite = canRemediate, onNavigate, api: suppliedAPI, remediationAPI: suppliedRemediationAPI, fixAPI: suppliedFixAPI }: FixViewProps) {
  const { client } = useAPI();
  const scopeKey = `${scope.organizationID}/${scope.workspaceID}/${scope.environmentID}`;
  const api = useMemo(() => suppliedAPI ?? createProductionRiskAPI(client), [client, suppliedAPI]);
  const fixAPI = useMemo(() => suppliedFixAPI ?? createFindingFixAPI(client), [client, suppliedFixAPI]);
  const remediationAPI = useMemo(() => suppliedRemediationAPI ?? createFindingRemediationAPI(createSecurityAgentsAPI(client, scopeKey)), [client, scopeKey, suppliedRemediationAPI]);
  const list = useAPIQuery("risk:findings", useCallback(async (signal?: AbortSignal): Promise<readonly Finding[]> => {
    const readQueue = api.listFindingQueue;
    if (!readQueue) return api.listFindings(signal);
    const groups = await loadAllCursorPages((cursor) => readQueue({ view: "all", queue: "open" }, cursor, signal, 100), { maximumItems: 10_000, maximumPages: 100, signal });
    return groups.items;
  }, [api]), !selectedID, { clearOnReload: true });
  const detail = useAPIQuery(`risk:fix:${selectedID}`, useCallback(async (signal?: AbortSignal) => {
    const result = await api.getFinding(selectedID!, signal);
    if (result.value.id !== selectedID) throw new TypeError("Fix detail returned a different finding");
    return result.value;
  }, [api, selectedID]), Boolean(selectedID), { clearOnReload: true });
  const planReadEnabled = Boolean(detail.data && selectedID && (!suppliedAPI || suppliedFixAPI));
  const planQuery = useAPIQuery(`risk:fix-proposals:${selectedID}`, useCallback((signal?: AbortSignal) => fixAPI.read(selectedID!, signal), [fixAPI, selectedID]),
    planReadEnabled, { clearOnReload: true });
  const [selectedCategory, setCategory] = useState<Category>("dependencies");
  const [codeSource, setCodeSource] = useState("");
  const finding = detail.data;
  const category = finding ? categoryOf(finding) : selectedCategory;
  const loadingProposals = planReadEnabled && (planQuery.status === "idle" || planQuery.status === "loading");
  const needsContainerLinkage = category === "containers" && (!planReadEnabled || planQuery.data !== undefined) &&
    !planQuery.data?.items.some((proposal) => proposal.category === "containers");
  const proposalsUnavailable = planReadEnabled && (planQuery.status === "error" || planQuery.status === "forbidden");
  const groups = list.data ?? [];
  const tabs = categories.map((entry) => ({
    ...entry,
    count: groups.filter((group) => categoryOf(group) === entry.id && isOpen(group)).length,
  }));
  const rows = groups.filter((group) =>
    categoryOf(group) === category && isOpen(group) &&
    (category !== "code" || !codeSource || String(group.source) === codeSource));
  const paged = usePagedRows(rows, findingSearchText);

  return <div className="page fix-page">
    <PageHeader title="Fix" description="Review changes and follow them through verification." />
    {selectedID ? <>
      <Button onClick={() => onNavigate(fixPath)}>Back to Fix</Button>
      {detail.status === "loading" || detail.status === "idle" ? <LoadingState label="Loading fix details…" /> : finding && category ?
        <FixReview key={`${finding.id}/${finding.version}`} finding={finding} category={category} scope={scope} canRemediate={canRemediate && (!planReadEnabled || Boolean(planQuery.data))} canReadRuns={canReadRuns} remediationAPI={remediationAPI} onNavigate={onNavigate}
          needsContainerLinkage={needsContainerLinkage}
          proposalNotice={proposalsUnavailable && <div className="fix-read-state" role="alert">
            <p>Fix proposals could not be loaded.</p><Button onClick={() => void planQuery.retry()}>Retry fix proposals</Button>
          </div>}
          proposedWork={loadingProposals
            ? <LoadingState label="Loading fix proposals…" />
            : planQuery.data && (planQuery.data.items.length > 0 || planQuery.data.attempts.length > 0)
              ? <FindingFixProposals work={planQuery.data} finding={finding} api={fixAPI} mayWrite={canWrite && isOpen(finding)} reload={planQuery.retry} /> : undefined}
          reload={() => { void detail.retry(); void planQuery.retry(); }} validateReview={async () => {
            const { value } = await api.getFinding(finding.id);
            if (value.id !== finding.id || value.version !== finding.version || !canRequestCloudChange(value)) {
              throw Object.assign(new Error("Finding version changed"), { code: "remediation_preview_stale" });
            }
          }} /> :
        finding ? <EmptyState title="No fix available" description="Zasp has no supported change or handoff for this finding." action={<Button onClick={() => onNavigate(activityLink({ kind: "finding", id: finding.id }, scope))}>Open finding</Button>} /> :
        <div className="fix-read-state" role="alert"><p>This finding is unavailable in this environment.</p><Button onClick={() => void detail.retry()}>Retry</Button></div>}
    </> : <>
      <Tabs tabs={tabs} active={selectedCategory} onChange={(id) => setCategory(id as Category)} />
      <Card className="fix-groups">
        <div className="table-toolbar">
          <Field type="search" label="Search Fix groups" value={paged.query} maxLength={128} onChange={(event) => paged.setQuery(event.target.value)} />
          {selectedCategory === "code" && <Select label="Code source" value={codeSource} onChange={(event) => setCodeSource(event.target.value)}>
            <option value="">All sources</option>{codeSources.map((source) => <option key={source.id} value={source.id}>{source.label}</option>)}
          </Select>}
        </div>
        {list.status === "loading" || list.status === "idle" ? <LoadingState label="Loading fix groups…" /> : !list.data ?
          <div className="fix-read-state" role="alert"><p>Fix groups are unavailable in this environment.</p><Button onClick={() => void list.retry()}>Retry</Button></div> :
          rows.length === 0 || paged.matched === 0 ? <EmptyState
            title={paged.query || selectedCategory === "code" && codeSource ? "No groups match these filters" : categories.find((entry) => entry.id === selectedCategory)?.emptyTitle}
            description={paged.query || selectedCategory === "code" && codeSource ? "Try a different search or source." : categories.find((entry) => entry.id === selectedCategory)?.empty}
            action={(paged.query || selectedCategory === "code" && codeSource) ? <Button onClick={() => { paged.setQuery(""); if (selectedCategory === "code") setCodeSource(""); }}>Clear filters</Button> : undefined}
          /> : <>
            <p role="status">{paged.matched} {paged.matched === 1 ? "group" : "groups"}</p>
            <div className="table-scroll"><table className="data-table">
              <thead><tr><th>Finding</th><th>Owner</th><th>Application</th><th>Status</th></tr></thead>
              <tbody>{paged.rows.map((group) => <tr key={group.id}>
                <td><a href={fixLocation(group.id, scope)} onClick={(event) => {
                  if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                  event.preventDefault();
                  onNavigate(fixLocation(group.id, scope));
                }}>{group.title}</a></td>
                <td>{group.owner || "Unassigned"}</td><td>{group.application || "Unknown"}</td>
                <td><Badge>{group.status === "under_review" ? "Under review" : "Open"}</Badge></td>
              </tr>)}</tbody>
            </table></div>
            <TablePagination paged={paged} label="Fix groups" />
          </>}
      </Card>
    </>}
  </div>;
}

const reviewCopy: Record<Category, { heading: string; instruction: string; check: string }> = {
  dependencies: { heading: "Dependency and lockfile review", instruction: "Review the advisory and the affected package version. Choose a compatible fixed version and review both the manifest and lockfile changes.", check: "Rescan the resulting lockfile. For affected production workloads, confirm they run an assessed replacement image." },
  code: { heading: "Code locations", instruction: "Review the rule and the selected locations on the recorded revision. Limit the change to the locations in scope.", check: "Rerun the originating rule against the changed revision. Confirm any linked production workload is running the corrected artifact." },
  containers: { heading: "Base image review", instruction: "Confirm the repository owner and Dockerfile at an exact revision. Link the current base digest to build evidence and the affected workloads before reviewing a replacement.", check: "Build the workload image, assess the new workload image digest, then confirm the eligible production workload runs that exact image." },
  cloud: { heading: "Cloud change plan", instruction: "Confirm the account, resource and change scope with the resource owner. Record the intended state and the rollback plan for independent review.", check: "Obtain a fresh provider read-back of the affected scope. Track the original condition separately from approval." },
};

function canSelect(occurrence: FindingOccurrence) {
  return occurrence.disposition === "active" && (occurrence.surface === "repository" || occurrence.surface === "ci") && Boolean(occurrence.revision);
}

function FixReview({ finding, category, scope, canRemediate, canReadRuns, remediationAPI, onNavigate, reload, validateReview, needsContainerLinkage, proposalNotice, proposedWork }: {
  finding: Finding; category: Category; scope: ActivityScope; canRemediate: boolean; canReadRuns: boolean; remediationAPI: FindingRemediationAPI;
  onNavigate(path: string): void; reload(): void; validateReview(): Promise<void>; needsContainerLinkage: boolean; proposalNotice?: ReactNode; proposedWork?: ReactNode;
}) {
  const [selectedIDs, setSelectedIDs] = useState<readonly string[]>([]);
  const [preview, setPreview] = useState(false);
  const [copyStatus, setCopyStatus] = useState("");
  const [history, setHistory] = useState(false);
  const occurrences = finding.occurrences ?? [];
  const eligible = isOpen(finding) ? occurrences.filter(canSelect) : [];
  const selected = eligible.filter((occurrence) => selectedIDs.includes(occurrence.id));
  const revision = selected[0]?.revision;
  const hasSelectableLocations = eligible.length > 0;
  const docs = reviewCopy[category];
  const heading = categories.find((entry) => entry.id === category)?.label;
  const owner = finding.owner || "Unassigned";
  const status = finding.status.replaceAll("_", " ");
  const canRequest = category === "cloud" && canRemediate && canRequestCloudChange(finding);
  const handoffLocations = category === "code" ? selected : isOpen(finding) ? occurrences.filter((item) => item.disposition === "active") : [];
  const instructions = [
    `Finding ${finding.id}`,
    ...handoffLocations.map((item) => item.location),
    ...(revision ? [`Revision ${revision}`] : []),
    category === "code" && !hasSelectableLocations ? "Confirm the repository, revision and owner before preparing a source change." : docs.instruction,
    `Verification. ${docs.check}`,
  ].join("\n");

  const toggle = (occurrence: FindingOccurrence) => {
    setSelectedIDs((ids) => ids.includes(occurrence.id) ? ids.filter((id) => id !== occurrence.id) : [...ids, occurrence.id]);
    setPreview(false);
    setCopyStatus("");
  };
  const copyInstructions = async () => {
    try {
      await navigator.clipboard.writeText(instructions);
      setCopyStatus("Instructions copied.");
    } catch {
      setCopyStatus("Select the instructions below to copy them.");
    }
  };

  return <Card title={finding.title} action={category === "cloud" && canReadRuns && <Button onClick={() => setHistory(true)}>Fix history</Button>}>
    <div className="detail-content fix-review">
      <p className="fix-review__status"><Badge>{heading}</Badge> <Badge>{status.charAt(0).toUpperCase() + status.slice(1)}</Badge></p>
      {proposalNotice}
      <dl className="detail-facts">
        <div><dt>Owner</dt><dd>{owner}</dd></div>
        <div><dt>Application</dt><dd>{finding.application || "Unknown"}</dd></div>
        {finding.rule && <div><dt>Rule or advisory</dt><dd>{finding.rule}</dd></div>}
        <div><dt>Original severity</dt><dd>{finding.severity}</dd></div>
        {finding.refinement && <div className="fix-review__fact-wide"><dt>Evidence for review</dt><dd>{finding.refinement.reason}</dd></div>}
        <div className="fix-review__fact-wide"><dt>Finding</dt><dd><code>{finding.id}</code></dd></div>
      </dl>
      <div className="button-row">
        <Button onClick={() => onNavigate(activityLink({ kind: "finding", id: finding.id }, scope))}>Open finding</Button>
        <Button onClick={reload}>Reload finding</Button>
      </div>
      {(!proposedWork || needsContainerLinkage) && <section aria-label={docs.heading}>
        <h3>{docs.heading}</h3>
        {needsContainerLinkage && <h4>Link Dockerfile source and build evidence</h4>}
        <p>{docs.instruction}</p>
        {occurrences.length ? <ul aria-label="Affected locations" className="fix-review__locations">{occurrences.map((occurrence) => {
          const locationEligible = eligible.includes(occurrence);
          const disabled = !locationEligible || (revision !== undefined && occurrence.revision !== revision);
          const location = compactFindingLocation(occurrence.location);
          return <li key={occurrence.id}>
            {category === "code" ? <label title={occurrence.location}>
              <input type="checkbox" aria-label={occurrence.location} checked={selectedIDs.includes(occurrence.id)} disabled={disabled} onChange={() => toggle(occurrence)} /> {location}
            </label> : <strong title={occurrence.location}>{location}</strong>}
            <small>{findingSurfaces[occurrence.surface]} · {occurrence.severity} · {occurrence.disposition.replaceAll("_", " ")}
              {category === "code" && disabled && <> · {locationEligible ? "Different revision" : "Unavailable for selection"}</>}
            </small>
            {location !== occurrence.location && <details className="fix-review__full-location">
              <summary>Full location</summary><code>{occurrence.location}</code>
            </details>}
          </li>;
        })}</ul> : <p>{finding.location || "Location evidence is unavailable. Confirm scope with the owner."}</p>}
        {category === "code" && <p>{selected.length} of {occurrences.length} locations selected</p>}
        {canRequest ?
          <FindingRemediation finding={finding} api={remediationAPI} disabled={false} onNavigate={onNavigate} scope={scope} validateReview={validateReview} /> :
          <>
            <Button disabled={category === "code" && hasSelectableLocations && selected.length === 0} onClick={() => setPreview((visible) => !visible)}>{preview ? "Hide handoff" : "Review handoff"}</Button>
            {preview && <section aria-label="Handoff preview" className="fix-review__handoff"><h4>Handoff preview</h4><pre>{instructions}</pre><Button onClick={() => void copyInstructions()}>Copy instructions</Button>{copyStatus && <p role="status">{copyStatus}</p>}</section>}
          </>}
      </section>}
      {proposedWork}
      {finding.production_verification?.length || finding.ticket_verification_request ? <FindingVerification finding={finding} /> :
        <section aria-label="Production verification"><h3>Production verification</h3><p>{docs.check}</p></section>}
    </div>
    {history && canReadRuns && <Drawer open title="Fix history" width="medium" headerMeta={finding.title} onClose={() => setHistory(false)}>
      <SecurityAgentActivityPanel direction="runs" kind="finding" entityID={finding.id} scope={scope} permitted={canReadRuns} onNavigate={onNavigate} showRunState embedded />
    </Drawer>}
  </Card>;
}
