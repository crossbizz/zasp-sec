"use client";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { APIProductError, type APIClient } from "../../../apps/web/api/client";
import type { ComplianceControl, ComplianceDownloadFormat, ComplianceEvidence, ComplianceEvidenceDetail, ComplianceEvidenceTarget, ComplianceExport, ComplianceExportInput } from "../../../apps/web/api/generated";
import { BookOpen, Download, Files } from "lucide-react";
import { frameworkNames, type CatalogEdition, type CatalogFramework } from "../../../apps/web/api/framework-coverage";
import { TablePagination, usePagedRows } from "../../components/table-tools";
import type { ActivityScope } from "../../domain/activity-links";
import { activityLink } from "../../domain/activity-links";
import { complianceExportLink, complianceLink } from "../../domain/compliance-links";
import { Badge, Button, Card, LoadingState, PageHeader, Select } from "../../components/ui";
import type { SessionsComplianceAPI } from "./SessionsComplianceView";
import { complianceReadMode, createComplianceAPI } from "./compliance-api";
import type { CatalogTarget } from "../../domain/coverage-links";
import { FrameworkOnboarding } from "./FrameworkOnboarding";
import { FrameworkCoverage } from "./FrameworkCoverage";
import { PilotEvidenceForm } from "./PilotEvidenceForm";
import { CodeCloudPeriodExport } from "./CodeCloudPeriodExport";
import { Time } from "../../components/time";
import "./evidence-layout.css";

export type ComplianceBoundary = ActivityScope & { principalID: string; organizationReference?: string; generation: number; permitted: boolean; canExport?: boolean; canExportPeriod?: boolean; canImportFramework?: boolean; fresh: boolean; isCurrent(): boolean; reauthenticate?(): void };
export type ComplianceViewProps = { api: SessionsComplianceAPI | null; client?: APIClient; complianceBoundary?: ComplianceBoundary; selectedSource?: ComplianceEvidenceTarget; selectedExport?: string; selectedCatalog?: CatalogTarget; onNavigate?(path: string): void };
function message(error: unknown) {
  if (error instanceof APIProductError) {
    if (error.status === 401) return "Session expired. Sign in again.";
    if (error.status === 403) return "Access denied. Recheck your scope and permissions.";
    if (error.status === 404) return "Source unavailable in this scope.";
    if (error.status === 409 && error.product.code === "source_changed") return "Source changed. Return to the evidence list for its current version.";
    if (error.status === 409) return "Request conflicts with current state. Reload before retrying.";
    if (error.status === 410) return "Export expired. Create a new export.";
  }
  return "Compliance request failed. Evidence inspection remains available; retry the request.";
}
type FrameworkID = NonNullable<ComplianceExportInput["framework"]>;
// The two product evidence frameworks, then the AI security frameworks. The
// controls of an AI framework are the framework's own; the evidence of one is
// the findings whose rule maps to it.
export const complianceFrameworks: readonly (readonly [FrameworkID, string])[] = [
  ["soc2_security", "SOC 2 Security"], ["hipaa", "HIPAA"],
  ["owasp_agentic_top10_2026", "OWASP Top 10 for Agentic Applications"], ["owasp_llm_top10_2025", "OWASP Top 10 for LLM Applications"],
  ["mitre_atlas", "MITRE ATLAS"], ["nist_ai_rmf_1_0", "NIST AI RMF 1.0"], ["iso_iec_42001_2023", "ISO/IEC 42001"], ["eu_ai_act", "EU AI Act"],
];
function frameworkID(value: string): FrameworkID | undefined { return value === "HIPAA" ? "hipaa" : value.startsWith("SOC 2") ? "soc2_security" : complianceFrameworks.find(([id]) => id === value)?.[0]; }
function frameworkName(value: string) {
  return complianceFrameworks.find(([id]) => id === value)?.[1] ?? value;
}

const referenceFrameworks: Partial<Record<FrameworkID, CatalogFramework>> = {
  owasp_agentic_top10_2026: "owasp_agentic_top10",
  owasp_llm_top10_2025: "owasp_llm_top10",
  mitre_atlas: "mitre_atlas",
  hipaa: "hipaa_security_rule",
  nist_ai_rmf_1_0: "nist_ai_rmf_1_0",
  eu_ai_act: "eu_ai_act",
};
const catalogOnlyFrameworks = Object.entries(frameworkNames).filter(
  ([id]) => !Object.values(referenceFrameworks).some(framework => framework === id),
);


export function ComplianceEvidenceView(props: ComplianceViewProps) {
  const b = props.complianceBoundary;
  const key = b ? `${b.principalID}/${b.organizationID}/${b.workspaceID}/${b.environmentID}/${b.generation}/${Boolean(b.canExport)}` : "legacy";
  // A changed principal, selected scope or session generation owns fresh state.
  const source = props.selectedSource;
  const catalog = props.selectedCatalog;
  return <ComplianceEvidenceContent key={`${key}/${source ? `${source.source_kind}/${source.source_id}/${source.source_version}` : catalog ? `${catalog.framework}/${catalog.edition}/${catalog.upstream_id}` : "list"}`} {...props} />;
}
function ComplianceEvidenceContent({ api, client, complianceBoundary: boundary, selectedSource, selectedCatalog, selectedExport, onNavigate }: ComplianceViewProps) {
  const remote = useMemo(() => client && boundary ? createComplianceAPI(client, boundary) : null, [client, boundary]);
  const exportAPI = boundary?.canExport ? remote : null;
  const [importedEdition, setImportedEdition] = useState<CatalogEdition>();
  const [importRevision, setImportRevision] = useState(0);
  const [preferredFramework, setPreferredFramework] = useState<CatalogFramework>();
  const [showCatalog, setShowCatalog] = useState(Boolean(selectedCatalog));
  const [controls, setControls] = useState<readonly ComplianceControl[]>([]);
  const [evidence, setEvidence] = useState<readonly ComplianceEvidence[]>([]);
  const [detail, setDetail] = useState<ComplianceEvidenceDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ text: string; retryable: boolean } | null>(null);
  const [exportError, setExportError] = useState<string | null>(null);
  const [framework, setFramework] = useState<"" | FrameworkID>("");
  const [controlID, setControlID] = useState("");
  const [storedJob, setJob] = useState<ComplianceExport | null>(null);
  const job = selectedExport && storedJob?.id !== selectedExport ? null : storedJob;
  const [actionBusy, setBusy] = useState(false);
  const [refreshingExport, setRefreshingExport] = useState<{ id: string; route?: string } | null>(null);
  const busy = actionBusy || (job !== null && refreshingExport?.id === job.id && refreshingExport.route === selectedExport);
  const [notice, setNotice] = useState<string | null>(null);
  const [revision, setRevision] = useState(0);
  const [clock, setClock] = useState(Date.now);
  const lifetime = useRef<AbortController | null>(null);
  const statusRequest = useRef<AbortController | null>(null);
  const retryIntent = useRef<{ input: ComplianceExportInput; key: string } | null>(null);
  const permitted = !boundary || boundary.permitted && boundary.isCurrent();
  const current = () => !lifetime.current?.signal.aborted && (!boundary || boundary.permitted && boundary.isCurrent());
  useEffect(() => {
    const controller = new AbortController(); lifetime.current = controller;
    return () => { controller.abort(); };
  }, []);
  useEffect(() => {
    if (!job) return;
    const timer = setInterval(() => setClock(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [job]);
  const sourceKey = selectedSource ? `${selectedSource.source_kind}/${selectedSource.source_id}/${selectedSource.source_version}` : "";
  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    const valid = () => active && (!boundary || boundary.permitted && boundary.isCurrent());
    if (showCatalog && !selectedSource) return () => { active = false; controller.abort(); };
    queueMicrotask(async () => {
      if (!valid()) { if (active) setLoading(false); return; }
      setLoading(true); setError(null); setDetail(null);
      try {
        if (selectedSource) {
          if (!remote) throw new Error();
          const value = await remote.detail(selectedSource, controller.signal);
          if (valid()) setDetail(value);
        } else {
          if (!api) throw new Error();
          const nextControls = await api.listControls(controller.signal);
          controller.signal.throwIfAborted();
          if (!valid()) return;
          const nextEvidence = await api.listEvidence(controller.signal, complianceReadMode(nextControls));
          if (valid()) { setControls(nextControls); setEvidence(nextEvidence); }
        }
      } catch (e) {
        if (valid()) setError({ text: message(e), retryable: !(e instanceof APIProductError) || e.product.retryable || e.status >= 500 });
      }
      finally { if (valid()) setLoading(false); }
    });
    return () => { active = false; controller.abort(); };
  }, [api, remote, boundary, sourceKey, selectedSource, revision, showCatalog]);
  const readJobStatus = useCallback(async (id: string) => {
    if (!exportAPI || !boundary?.permitted) return;
    statusRequest.current?.abort();
    const controller = new AbortController();
    statusRequest.current = controller;
    const valid = () => !controller.signal.aborted && boundary.isCurrent();
    try {
      const value = await exportAPI.status(id, controller.signal);
      if (valid()) { setJob(value); setExportError(null); }
    } catch (e) {
      if (valid()) {
        if (e instanceof APIProductError && [401, 403, 404, 410].includes(e.status)) setJob(null);
        setExportError(message(e));
      }
    } finally {
      if (valid()) setRefreshingExport(null);
    }
  }, [exportAPI, boundary]);
  useEffect(() => {
    let active = true;
    if (selectedExport) queueMicrotask(() => { if (active) void readJobStatus(selectedExport); });
    return () => { active = false; statusRequest.current?.abort(); };
  }, [selectedExport, readJobStatus]);
  const registered = controls.length > 0 && controls.every(control => control.freshness !== undefined);
  function refreshJob() {
    if (!exportAPI || !job || !current() || busy) return;
    setRefreshingExport({ id: job.id, route: selectedExport }); setExportError(null);
    void readJobStatus(job.id);
  }
  async function createJob(pilot?: ComplianceExportInput) {
    if (!exportAPI || (!registered && !pilot) || !boundary?.fresh || !current() || busy) return;
    statusRequest.current?.abort();
    const input: ComplianceExportInput = pilot ?? { ...(framework ? { framework } : {}), ...(controlID ? { control_id: controlID } : {}) };
    if (!retryIntent.current || JSON.stringify(retryIntent.current.input) !== JSON.stringify(input)) retryIntent.current = { input, key: `compliance-${crypto.randomUUID()}` };
    setBusy(true); setExportError(null); setNotice(null);
    try {
      const value = await exportAPI.create(input, retryIntent.current.key, lifetime.current!.signal);
      if (current()) {
        setJob(value); retryIntent.current = null;
        const link = complianceExportLink(value.id, boundary);
        if (onNavigate) onNavigate(link);
        else window.history.replaceState(window.history.state, "", link);
      }
    } catch (e) { if (current()) setExportError(message(e)); }
    finally { if (current()) setBusy(false); }
  }
  async function download(format: ComplianceDownloadFormat) {
    if (!exportAPI || !job || job.status !== "completed" || Date.parse(job.expires_at) <= Date.now() || !current() || busy) return;
    setBusy(true); setExportError(null); setNotice(null);
    try {
      const blob = await exportAPI.download(job.id, format, lifetime.current!.signal, current);
      if (!current()) return;
      const url = URL.createObjectURL(blob);
      try {
        const anchor = document.createElement("a"); anchor.href = url; anchor.download = `compliance-${job.id}.${format === "human" ? "txt" : format}`;
        document.body.appendChild(anchor); anchor.click(); anchor.remove();
        setNotice("Download handed to your browser. Check its downloads for the saved file.");
      } finally { setTimeout(() => URL.revokeObjectURL(url), 1000); }
    } catch (e) { if (current()) setExportError(message(e)); }
    finally { if (current()) setBusy(false); }
  }
  function openCatalog(next?: CatalogFramework) {
    if (next) setImportedEdition(undefined);
    setPreferredFramework(next);
    setShowCatalog(true);
  }

  const header = <PageHeader title="Compliance evidence" description="Review control evidence in this environment and explore framework coverage." />;
  if (!permitted) return <div className="page compliance-page">{header}<p role="alert">Access denied. Select an authorized scope and session.</p></div>;
  const catalogAvailable = Boolean(client && boundary);
  const views = !selectedSource && catalogAvailable && (
    <div className="compliance-navigation">
      <div className="compliance-views" role="group" aria-label="Compliance views">
        <Button aria-pressed={showCatalog} icon={<BookOpen size={16} aria-hidden="true" />} onClick={() => openCatalog(preferredFramework)}>Framework coverage</Button>
        <Button aria-pressed={!showCatalog} icon={<Files size={16} aria-hidden="true" />} onClick={() => setShowCatalog(false)}>Evidence controls</Button>
      </div>
      {client && boundary?.canImportFramework && <FrameworkOnboarding client={client} boundary={boundary} onImported={edition => {
        setImportedEdition(edition);
        setImportRevision(revision => revision + 1);
        setPreferredFramework(undefined);
        setShowCatalog(true);
      }} />}
    </div>
  );
  if (loading && !showCatalog) return <div className="page compliance-page">{header}{views}<LoadingState label="Loading compliance evidence…" /></div>;
  if (selectedSource) return <div className="page compliance-page">{header}
    <div className="compliance-actions"><Button onClick={() => onNavigate ? onNavigate("/compliance/evidence") : window.location.assign("/compliance/evidence")}>Back to evidence</Button></div>
    {error && <div className="compliance-read-feedback"><p role="alert">{error.text}</p>
      {error.retryable && <Button onClick={() => setRevision(value => value + 1)}>Retry evidence source</Button>}
    </div>}
    {detail && <Card className="evidence-source" title="Evidence source" action={<Badge tone={detail.freshness === "stale" ? "warning" : "success"}>{detail.freshness}</Badge>}>
      <dl className="evidence-source-fields">
        <div><dt>Source</dt><dd>{detail.record.target?.source_kind.replaceAll("_", " ")}</dd></div>
        <div><dt>Source ID</dt><dd><code>{detail.record.id}</code></dd></div>
        <div><dt>Version</dt><dd>{detail.record.target?.source_version}</dd></div>
        <div><dt>Recorded</dt><dd><Time value={detail.record.at} /></dd></div>
      </dl>
      <h3>Recorded metadata</h3>
      <pre>{JSON.stringify(detail.record.metadata, null, 2)}</pre>
    </Card>}
  </div>;

  const matches = controls.filter(c => !framework || frameworkID(c.framework) === framework);
  const linkedCatalog = framework ? referenceFrameworks[framework] : undefined;
  const mappingSource = framework === "soc2_security" || framework === "hipaa" ? "product records" : "finding rules";
  const expired = job !== null && Date.parse(job.expires_at) <= clock;
  const exportAvailable = Boolean(exportAPI && (registered || job || showCatalog));
  return <div className="page compliance-page">{header}{views}
    {showCatalog && importedEdition && <p role="status" className="compliance-import-status">{importedEdition.name ?? importedEdition.framework}, edition {importedEdition.edition}, is available in your organization.</p>}
    {showCatalog && client && boundary ? (
      <FrameworkCoverage key={importRevision} client={client} boundary={boundary}
        initial={preferredFramework || importedEdition ? undefined : selectedCatalog} preferredEdition={importedEdition}
        preferredFramework={preferredFramework} busy={busy} create={selector => void createJob(selector)} />
    ) : <>
      {error && <div className="compliance-read-feedback"><p role="alert">{error.text}</p><Button onClick={() => setRevision(v => v + 1)}>Retry evidence</Button></div>}
      {!error && <section className="compliance-evidence-panel" aria-labelledby="mapped-controls-heading">
        <header className="compliance-section-heading">
          <div><h2 id="mapped-controls-heading">Evidence controls</h2>
            <p>{framework ? <><strong>{matches.length} {matches.length === 1 ? "control" : "controls"}</strong> mapped to {mappingSource} for {frameworkName(framework)}.</> : "Controls mapped to findings and product records in this environment."} {catalogAvailable && "Browse published editions in Framework coverage."}</p></div>
          {registered && exportAPI && <Button variant="primary" icon={<Download size={16} aria-hidden="true" />} disabled={busy || !boundary?.fresh}
            onClick={() => void createJob()}>Create evidence export</Button>}
        </header>
        <div className="compliance-filters">
          <Select label="Framework" value={framework} onChange={event => {
            const value = event.target.value;
            const catalog = catalogOnlyFrameworks.find(([id]) => `catalog-${id}` === value);
            if (catalog) { openCatalog(catalog[0] as CatalogFramework); return; }
            setFramework(value as typeof framework);
            setControlID("");
          }}>
            <option value="">All frameworks</option>
            {complianceFrameworks.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
            {catalogAvailable && catalogOnlyFrameworks.length > 0 && <optgroup label="Browse full catalog">
              {catalogOnlyFrameworks.map(([id, name]) => <option key={id} value={`catalog-${id}`}>{name}</option>)}
            </optgroup>}
          </Select>
          <Select label="Control" value={controlID} onChange={e => setControlID(e.target.value)}>
            <option value="">All controls</option>
            {matches.map(c => <option key={c.framework + "/" + c.id} value={c.id}>{c.finding_count === undefined ? c.name : `${c.id} · ${c.name}`}</option>)}
          </Select>
          {catalogAvailable && linkedCatalog && <Button onClick={() => openCatalog(linkedCatalog)}>Browse framework catalog</Button>}
        </div>
        <EvidenceControls key={framework + "/" + controlID} controls={controlID ? matches.filter(c => c.id === controlID) : matches}
          evidence={evidence} boundary={boundary} onNavigate={onNavigate} />
      </section>}
    </>}
    {exportError && <p role="alert">{exportError}</p>}
    {!showCatalog && !selectedSource && !selectedExport && client && boundary?.canExportPeriod && permitted && <CodeCloudPeriodExport client={client} boundary={boundary} />}
    {(!showCatalog || job || !exportAPI) && <section className="compliance-export-panel" aria-labelledby="compliance-exports-heading">
      <div className="compliance-section-heading">
        <div><h2 id="compliance-exports-heading">{exportAvailable ? "Evidence exports" : "Evidence exports unavailable"}</h2>
          <p>{exportAvailable
            ? "Exports capture evidence for the selected framework and control. Evidence supports review and does not establish certification."
            : remote && !exportAPI ? "The export service is unavailable for this session."
            : "Current source and export service are not available for this view. Legacy records are not current-source proof."}</p></div>
      </div>
      {exportAvailable && !boundary?.fresh && <div className="compliance-actions">Fresh authentication required. <Button onClick={() => boundary?.reauthenticate?.()}>Reauthenticate</Button></div>}
      {notice && <p role="status">{notice}</p>}
      {job && <section aria-label="Compliance export status" className="compliance-export-job">
        <p className="compliance-export-status">{expired ? "Export expired" : job.status === "pending" ? "Export queued" : job.status === "completed" ? "Export completed" : `Export failed: ${job.failure_code ?? "unavailable"}`}</p>
        <dl className="evidence-source-fields"><div><dt>Export ID</dt><dd>{job.id}</dd></div><div><dt>Retrieval expires</dt><dd><Time value={job.expires_at} /></dd></div></dl>
        <div className="compliance-actions">
          <Button disabled={busy} onClick={() => void refreshJob()}>Refresh export status</Button>
          {job.status === "completed" && !expired && <>
            <Button disabled={busy} onClick={() => void download("json")}>Download JSON</Button>
            <Button disabled={busy} onClick={() => void download("csv")}>Download CSV</Button>
            <Button disabled={busy} onClick={() => void download("human")}>Download readable</Button>
          </>}
        </div>
      </section>}
      {!showCatalog && client && exportAPI && boundary?.permitted &&
        <PilotEvidenceForm client={client} environmentID={boundary.environmentID} fresh={boundary.fresh} busy={busy}
          reauthenticate={boundary.reauthenticate} create={(input) => void createJob(input)} />}
    </section>}
  </div>;
}

type SourceRecord = ComplianceEvidence["evidence"][number];
type EvidenceNavigation = Pick<ComplianceViewProps, "onNavigate"> & { boundary?: ComplianceBoundary };

function EvidenceControls({ controls, evidence, boundary, onNavigate }: EvidenceNavigation & {
  controls: readonly ComplianceControl[]; evidence: readonly ComplianceEvidence[];
}) {
  const sources = useMemo(() => {
    const groups = new Map<string, SourceRecord[]>();
    for (const { control, evidence: items } of evidence) {
      const key = (frameworkID(control.framework) ?? control.framework) + "/" + control.id;
      const group = groups.get(key) ?? [];
      group.push(...items);
      groups.set(key, group);
    }
    return groups;
  }, [evidence]);
  const paged = usePagedRows(controls, control => control.name + " " + control.id);
  if (!controls.length) return <p className="compliance-empty">No evidence controls are available for this selection.</p>;
  return <>
    <table className="compliance-control-table" aria-label="Evidence controls">
      <thead><tr><th scope="col">Control</th><th scope="col">Evidence status</th><th scope="col">Evidence sources</th></tr></thead>
      <tbody>{paged.rows.map(control => {
        const key = (frameworkID(control.framework) ?? control.framework) + "/" + control.id;
        const records = sources.get(key) ?? [];
        const count = control.finding_count;
        const recordedStatus = control.freshness ?? "Legacy evidence (current freshness unavailable)";
        return <tr key={key}>
          <th scope="row">
            <span className="compliance-framework-name">{frameworkName(control.framework)}</span>
            <strong>{control.name}</strong>
            {count !== undefined && <span className="compliance-control-id">{control.id}</span>}
          </th>
          <td data-label="Evidence status">{count === undefined ? <>
            <Badge tone={control.freshness === "fresh" ? "success" : control.freshness === "stale" ? "warning" : "neutral"}>{recordedStatus}</Badge>
            {control.freshness && control.freshness !== "missing" && <small>Freshness deadline<br /><Time value={control.fresh_until} /></small>}
          </> : <Badge tone={count ? "info" : "neutral"}>{count === 0 ? "No findings" : count === 1 ? "1 finding" : `${count} findings`}</Badge>}</td>
          <td data-label="Evidence sources">{count === undefined ? (
            records.length ? <ul className="compliance-records" aria-label={`Sources for ${control.name}`}>{records.map(item =>
              <li key={item.source + "/" + item.id + "/" + item.at}><SourceReference item={item} boundary={boundary} onNavigate={onNavigate} /></li>
            )}</ul> : <span className="compliance-empty-value">{control.freshness === "missing" ? "Missing required evidence" : "No recorded sources"}</span>
          ) : count ? <>
            {count > control.evidence_ids.length && <small>Showing the first {control.evidence_ids.length} of {count} findings.</small>}
            <ul className="compliance-records" aria-label={`Findings for ${control.id}`}>{control.evidence_ids.map(id => {
              const href = boundary && activityLink({ kind: "finding", id }, boundary);
              return <li key={id}>{href ? <a href={href} aria-label={`Open finding ${id}`} onClick={onNavigate ? e => { e.preventDefault(); onNavigate(href); } : undefined}>
                Finding <span className="compliance-ref-id">{id}</span></a> : <>Finding {id}</>}</li>;
            })}</ul>
          </> : <span className="compliance-empty-value" aria-label="No linked findings">—</span>}</td>
        </tr>;
      })}</tbody>
    </table>
    <TablePagination paged={paged} label="Evidence controls" />
  </>;
}

function SourceReference({ item, boundary, onNavigate }: { item: SourceRecord } & EvidenceNavigation) {
  const target = item.target;
  const href = target && boundary ? complianceLink(target, boundary) : undefined;
  return <>
    {target && href ? <a href={href} aria-label={`Open ${target.source_kind} ${target.source_id} version ${target.source_version}`}
      onClick={onNavigate ? event => { event.preventDefault(); onNavigate(href); } : undefined}>
      {item.source.replaceAll("_", " ")} · version {target.source_version}
    </a> : <strong>{item.source.replaceAll("_", " ")} · {item.id}</strong>}
    <small>{item.asset_id} · <Time value={item.at} /></small>
  </>;
}
