"use client";

import { FrameworkSurfaceReview } from "./FrameworkSurfaceReview";
import { useCallback, useEffect, useId, useMemo, useState, type ReactNode } from "react";
import { ChevronDown, Download } from "lucide-react";
import { APIProductError, type APIClient } from "../../../apps/web/api/client";
import {
  evidenceNames, frameworkLabel, frameworkCoverageAPI, isCoverageControlID,
  type CatalogEdition, type CatalogFramework, type EditionKey, type CoverageEvidence, type CoverageRow, type CoverageSelector, type EvidenceKind,
  type EvidenceSelector, type SourceSelector,
} from "../../../apps/web/api/framework-coverage";
import { addonVersionLink } from "../../domain/addon-links";
import { activityLink, type ActivityScope } from "../../domain/activity-links";
import { catalogLink, type CatalogTarget } from "../../domain/coverage-links";
import { Badge, Button } from "../../components/ui";
import { Time } from "../../components/time";
import type { ComplianceBoundary } from "./ComplianceEvidenceView";
import "./framework-coverage-layout.css";

const applicabilityNames = { applicable: "Applicable", out_of_scope: "Out of scope", unassessed: "Unassessed" };
const entryKinds = {
  risk: "Risk", technique: "Technique", subtechnique: "Sub-technique", mitigation: "Mitigation",
  subcategory: "Subcategory", article: "Article", control: "Control", section: "Section", standard: "Standard",
  implementation_specification: "Implementation specification",
};
const digestNames = { upstream_bytes: "Upstream source bytes", reviewed_index: "Reviewed catalog index", organization_import: "Imported framework contents" };
type CoverageAPI = ReturnType<typeof frameworkCoverageAPI>;

function ProtectedRead<T>({ load, children }: { load: (signal: AbortSignal) => Promise<T>; children: (data: T) => ReactNode }) {
  const [attempt, setAttempt] = useState(0);
  const [read, setRead] = useState<{ request: typeof load; attempt: number; data: T } | { request: typeof load; attempt: number; error: string }>();
  useEffect(() => {
    const controller = new AbortController();
    load(controller.signal).then(data => {
      if (!controller.signal.aborted) setRead({ request: load, attempt, data });
    }).catch(error => {
      if (controller.signal.aborted) return;
      const msg = error instanceof APIProductError && [401, 403, 404].includes(error.status)
        ? "This evidence is unavailable in your current session and Environment."
        : "Could not load framework coverage. Evidence counts are unknown.";
      setRead({ request: load, attempt, error: msg });
    });
    return () => controller.abort();
  }, [attempt, load]);
  if (!read || read.request !== load || read.attempt !== attempt) return <p role="status">Loading framework coverage…</p>;
  if ("error" in read) return <p role="alert">{read.error} <Button onClick={() => setAttempt(value => value + 1)}>Retry coverage</Button></p>;
  return children(read.data);
}

function PageControls({ label, pages, next, setPages }: { label: string; pages: string[]; next: string | null; setPages(v: string[]): void }) {
  if (!pages.length && !next) return null;
  return <nav className="coverage-pagination" aria-label={label}>
    <Button disabled={!pages.length} onClick={() => setPages(pages.slice(0, -1))}>Previous page</Button>
    <span>Page {pages.length + 1}</span>
    <Button disabled={!next || pages.includes(next)} onClick={() => next && setPages([...pages, next])}>Next page</Button>
  </nav>;
}

function referenceLink(row: CoverageEvidence, scope: ActivityScope): { href: string; label: string } | undefined {
  if (row.source_kind === "addon_version") return { href: addonVersionLink(row.source_id, scope.environmentID), label: "Open add-on version" };
  if (row.source_kind === "finding") return { href: activityLink({ kind: "finding", id: row.source_id }, scope), label: "Open finding" };
  if (row.source_kind === "ticket_test") return { href: activityLink({ kind: "test_run", id: row.source_id }, scope), label: "Open test run" };
  if (row.session_id) return { href: activityLink({ kind: "session", id: row.session_id }, scope), label: "Open session" };
}

function EvidenceList({ api, selector, scope }: { api: CoverageAPI; selector: EvidenceSelector; scope: ActivityScope }) {
  const [pages, setPages] = useState<string[]>([]);
  const after = pages.at(-1);
  const load = useCallback((signal: AbortSignal) => api.evidence(selector, after, signal), [api, selector, after]);
  const fromSource = "source_kind" in selector;
  return <ProtectedRead load={load}>{page => <>
    {!page.items.length && <p>No mapped evidence is available for this selection in this Environment.</p>}
    {page.items.length > 0 && <ul className="coverage-evidence-list" aria-label="Mapped evidence">{page.items.map(row => {
      const target = referenceLink(row, scope);
      const key = [row.framework, row.edition, row.upstream_id, row.source_kind, row.source_id, row.rule, row.rule_version, row.evidence_kind, row.occurred_at].join("/");
      return <li key={key}>
        <div className="coverage-evidence-summary"><strong>{evidenceNames[row.evidence_kind]}</strong><Time value={row.occurred_at} /></div>
        <div className="coverage-evidence-rule">{row.rule} ({row.rule_version})</div>
        {fromSource ? <a className="evidence-reference-link" href={catalogLink(row, scope)}>{frameworkLabel(row.framework)} {row.edition} · {row.upstream_id}</a> :
          target ? <a className="evidence-reference-link" href={target.href}>{target.label}</a> : <span>Decision <code>{row.source_id}</code> · linked product session unavailable</span>}
        {row.manifest_digest && <details><summary>Skill manifest digest</summary><code>{row.manifest_digest}</code></details>}
      </li>;
    })}</ul>}
    <PageControls label="Evidence pages" pages={pages} setPages={setPages} next={page.next_after} />
  </>}</ProtectedRead>;
}

// Lookup is explicit: a reviewer can inspect a source without permission to read Compliance.
export function SourceFrameworkEvidence({ client, scope, kind, id }: {
  client: APIClient; scope: ActivityScope; kind: SourceSelector["source_kind"]; id: string;
}) {
  const [open, setOpen] = useState(false);
  const api = useMemo(() => frameworkCoverageAPI(client), [client]);
  const selector = useMemo(() => ({ source_kind: kind, source_id: id }), [kind, id]);
  return <section className="coverage-source-references" aria-label="Framework references"><Button aria-expanded={open} onClick={() => setOpen(!open)}>
    {open ? "Hide framework references" : "View framework references"}
  </Button>{open && <EvidenceList key={kind + id} api={api} selector={selector} scope={scope} />}</section>;
}

type Actions = { boundary: ComplianceBoundary; busy: boolean; create(input: CoverageSelector): void };
const editionOrder = new Intl.Collator("en", { numeric: true });
const controlExamples: Partial<Record<CatalogFramework, string>> = {
  mitre_atlas: "AML.T0051", mitre_attack_enterprise: "T1059",
  owasp_agentic_top10: "ASI04", owasp_llm_top10: "LLM03",
  nist_ai_rmf_1_0: "GOVERN 1.1", eu_ai_act: "Article 9", hipaa_security_rule: "164.308(a)(1)(ii)(A)",
};

type CatalogChoice = { initial?: CatalogTarget; preferredFramework?: CatalogFramework; preferredEdition?: EditionKey };

export function FrameworkCoverage({ client, ...props }: Actions & CatalogChoice & { client: APIClient }) {
  const api = useMemo(() => frameworkCoverageAPI(client), [client]);
  return <section className="coverage-panel" aria-label="Framework catalog">
    <ProtectedRead load={api.editions}>{editions => editions.length ?
      <EditionPicker editions={editions} api={api} {...props} /> :
      <p>No framework editions are available for this Environment.</p>}
    </ProtectedRead>
  </section>;
}

function EditionPicker({ editions, initial, preferredFramework, preferredEdition, api, ...actions }: Actions & CatalogChoice & { editions: CatalogEdition[]; api: CoverageAPI }) {
  const latestFirst = useMemo(() => [...editions].sort((a, b) => editionOrder.compare(b.edition, a.edition)), [editions]);
  const [choice, setChoice] = useState<EditionKey>(() => {
    if (initial) return initial;
    if (preferredEdition) return preferredEdition;
    const framework = preferredFramework ?? (editions.some(item => item.framework === "owasp_agentic_top10") ? "owasp_agentic_top10" : editions[0].framework);
    return latestFirst.find(item => item.framework === framework) ?? { framework, edition: "" };
  });
  const selected = editions.find(item => item.framework === choice.framework && item.edition === choice.edition);
  const frameworks = [...new Set(editions.map(item => item.framework))];
  const pickers = <>
    <label className="field">Framework <select aria-label="Catalog framework" value={choice.framework} onChange={e => {
      const next = latestFirst.find(item => item.framework === e.target.value);
      if (next) setChoice(next);
    }}>
      {!frameworks.includes(choice.framework) && <option value={choice.framework} disabled>{frameworkLabel(choice.framework)} (unavailable)</option>}
      {frameworks.map(id => {
        const option = selected?.framework === id ? selected : latestFirst.find(item => item.framework === id);
        return <option key={id} value={id}>{frameworkLabel(id, option?.name)}</option>;
      })}
    </select></label>
    <label className="field">Edition <select value={choice.edition} onChange={e => {
      const next = editions.find(item => item.framework === choice.framework && item.edition === e.target.value);
      if (next) setChoice(next);
    }}>
      {!selected && <option value={choice.edition} disabled>{choice.edition} (unavailable)</option>}
      {latestFirst.filter(item => item.framework === choice.framework).map(item => <option key={item.edition}>{item.edition}</option>)}
    </select></label>
  </>;
  if (!selected) return <>
    <div className="coverage-filters">{pickers}</div>
    <p role="alert">This linked edition is unavailable in the selected Environment.</p>
  </>;
  return <EditionCoverage key={selected.framework + "/" + selected.edition} edition={selected} pickers={pickers}
    initialID={initial?.framework === selected.framework && initial.edition === selected.edition ? initial.upstream_id : ""} api={api} {...actions} />;
}

function EditionCoverage({ edition, initialID, pickers, api, ...actions }: Actions & { edition: CatalogEdition; initialID: string; pickers: ReactNode; api: CoverageAPI }) {
  const [kind, setKind] = useState<"" | EvidenceKind>("");
  const [id, setID] = useState(initialID), [draftID, setDraftID] = useState(initialID);
  const selector = useMemo(() => ({
    framework: edition.framework, edition: edition.edition,
    ...(id ? { upstream_id: id } : {}), ...(kind ? { evidence_kind: kind } : {}),
  }), [edition, id, kind]);
  const example = controlExamples[edition.framework];
  const filterID = draftID.trim();
  const invalidID = Boolean(filterID && !isCoverageControlID(filterID));
  const errorID = useId();
  return <>
    <div className="coverage-filters" role="group" aria-label="Catalog filters">
      {pickers}
      <label className="field">Evidence kind <select value={kind} onChange={e => setKind(e.target.value as typeof kind)}><option value="">All evidence kinds</option>
        {Object.entries(evidenceNames).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
      </select></label>
      <form className="coverage-id-filter" onSubmit={e => { e.preventDefault(); if (!invalidID) setID(filterID); }}>
        <label className="field">Control ID <input value={draftID} maxLength={64} spellCheck={false} aria-invalid={invalidID || undefined} aria-describedby={invalidID ? errorID : undefined}
          placeholder={example ? "e.g. " + example : "Exact control ID"} onChange={e => setDraftID(e.target.value)} /></label>
        <Button type="submit" aria-label="Apply control" disabled={invalidID || filterID === id}>Apply</Button>
        {id && <Button type="button" aria-label="Clear control" onClick={() => { setID(""); setDraftID(""); }}>Clear</Button>}
      </form>
    </div>
    {invalidID ? <p className="coverage-filter-note" id={errorID}>Use a control ID from this edition, such as {example ?? "CTRL-01"}.</p> :
      filterID !== id && <p className="coverage-filter-note" role="status">Apply the control ID to update the results{actions.boundary.canExport && " and export"}.</p>}
    <CoveragePage key={id + "/" + kind} api={api} selector={selector} edition={edition} pendingFilter={filterID !== id} {...actions} />
  </>;
}

function entryCount(count: number, singular: string, plural = singular + "s") {
  return count ? count + " " + (count === 1 ? singular : plural) : "";
}

function CoveragePage({ api, selector, edition, boundary, busy, create, pendingFilter }: Actions & { api: CoverageAPI; selector: CoverageSelector; edition: CatalogEdition; pendingFilter: boolean }) {
  const [pages, setPages] = useState<string[]>([]);
  const after = pages.at(-1);
  const load = useCallback(async (signal: AbortSignal) => {
    const page = await api.coverage(selector, after, signal);
    if (page.source_digest !== edition.source_digest || page.total !== edition.total_controls) throw new Error("Edition changed");
    return page;
  }, [api, selector, after, edition]);
  return <ProtectedRead load={load}>{page => <div className="coverage-results">
    <div className="coverage-overview">
      <div className="coverage-heading">
        <div><h2>{frameworkLabel(selector.framework, edition.name)}</h2><p>Edition {selector.edition} · Evidence as of <Time value={page.collected_at} /></p></div>
        {boundary.canExport && <Button variant="primary" icon={<Download size={16} aria-hidden="true" />} disabled={busy || !boundary.fresh || pendingFilter}
          onClick={() => { if (boundary.fresh && boundary.isCurrent()) create(selector); }}>Export this selection</Button>}
      </div>
      <dl className="coverage-metrics" aria-label="Edition coverage">
        <div><dt>Verified in 30 days</dt><dd>{page.summary.verified_applicable_controls} <span>of {page.summary.applicable_controls} applicable</span></dd></div>
        <div><dt>Unassessed</dt><dd>{page.summary.unassessed_controls}</dd></div>
        <div><dt>Out of scope</dt><dd>{page.summary.out_of_scope_controls}</dd></div>
      </dl>
      {boundary.canExport && !boundary.fresh && <div className="coverage-session"><span>Fresh authentication required to export.</span><Button onClick={boundary.reauthenticate}>Reauthenticate to export</Button></div>}
    </div>
    <div className="coverage-matches">
      <strong>{page.matched} of {page.total} catalog entries</strong>
      {page.total > 0 && <span>Edition includes {[
        entryCount(page.summary.techniques, "technique"), entryCount(page.summary.subtechniques, "sub-technique"),
        entryCount(page.summary.mitigations, "mitigation"), entryCount(page.summary.risks, "risk"),
        entryCount(page.summary.subcategories, "subcategory", "subcategories"), entryCount(page.summary.articles, "article"),
        entryCount(page.summary.controls, "control"), entryCount(page.summary.sections, "section"),
        entryCount(page.summary.standards, "standard"), entryCount(page.summary.implementation_specifications, "implementation specification"),
      ].filter(Boolean).join(" · ")}</span>}
    </div>
    {page.items.length === 0 ? <p className="coverage-no-matches">No catalog entries match these filters.</p> :
      <div className="table-scroll coverage-table-wrap"><table className="data-table coverage-table" aria-label="Coverage by control">
        <thead><tr><th scope="col">Control</th><th scope="col">Applicability</th><th scope="col">Mapped evidence</th><th scope="col">Last verified</th></tr></thead>
        <tbody>{page.items.map(row => <ControlRow key={row.control.upstream_id} row={row} api={api} scope={boundary} selector={selector}
          asOf={page.collected_at} initialOpen={selector.upstream_id === row.control.upstream_id} exportable={boundary.fresh && !busy} create={boundary.canExport ? input => { if (boundary.isCurrent()) create(input); } : undefined} />)}</tbody>
      </table></div>}
    <PageControls label="Catalog pages" pages={pages} setPages={setPages} next={page.next_after} />
  </div>}</ProtectedRead>;
}

function ControlRow({ row, api, scope, selector, initialOpen, exportable, create, asOf }: {
  row: CoverageRow; api: CoverageAPI; scope: ActivityScope; selector: CoverageSelector; initialOpen: boolean; exportable: boolean; create?(input: CoverageSelector): void; asOf: string;
}) {
  const [open, setOpen] = useState(initialOpen);
  const detailID = useId();
  const c = row.control;
  const imported = c.digest_basis === "organization_import";
  const target = useMemo(() => ({ ...selector, upstream_id: c.upstream_id }), [selector, c.upstream_id]);
  const counts = Object.entries(row.evidence_counts).filter(([, n]) => n > 0);
  const current = Boolean(row.last_verified_at && Date.parse(asOf) - Date.parse(row.last_verified_at) <= 30 * 86400000);
  return <><tr className="coverage-control-row">
    <th scope="row"><Button type="button" className="coverage-control-toggle" variant="ghost" aria-expanded={open} aria-controls={open ? detailID : undefined}
      aria-label={c.upstream_id + " · " + c.title} onClick={() => setOpen(!open)}>
      <span className="coverage-control-label"><span className="coverage-upstream-id">{c.upstream_id}</span><span className="coverage-title">{c.title}</span></span>
      <ChevronDown size={16} aria-hidden="true" />
    </Button></th>
    <td><span className="coverage-mobile-label" aria-hidden="true">Applicability</span><Badge tone={c.applicability === "applicable" ? "info" : "neutral"}>{applicabilityNames[c.applicability]}</Badge></td>
    <td><span className="coverage-mobile-label" aria-hidden="true">Mapped evidence</span>{counts.length ? counts.map(([kind, count]) => <div key={kind}>{evidenceNames[kind as EvidenceKind]} · {count}</div>) : <span className="coverage-muted">Unknown — no mapped evidence</span>}</td>
    <td><span className="coverage-mobile-label" aria-hidden="true">Last verified</span>{row.last_verified_at ? <div className="coverage-verification">
      <Badge tone={current ? "success" : "warning"}>{current ? "Current" : "Stale"}</Badge><Time value={row.last_verified_at} />
    </div> : <span className="coverage-muted">No verification recorded</span>}</td>
  </tr>{open && <tr className="coverage-detail-row"><td colSpan={4}><section id={detailID} aria-label={c.upstream_id + " details"} className="coverage-details">
    <div className="coverage-tags"><Badge>{entryKinds[c.kind]}</Badge>{c.status === "retired" && <Badge>Retired</Badge>}{c.parent_id && <span>Parent {c.parent_id}</span>}</div>
    <dl className="coverage-facts"><div><dt>Owner</dt><dd>{c.owner}</dd></div><div><dt>Scope</dt><dd>{c.scope}</dd></div><div><dt>Applicability rationale</dt><dd>{c.rationale}</dd></div></dl>
    <div className="coverage-detail-columns">
      <div className="coverage-detail-group">
        <h3>Catalog reference</h3>
        <p><a className="evidence-reference-link" href={c.source_url} target="_blank" rel="noreferrer">{imported ? "Reference supplied by your organization" : "Upstream reference"}</a><span className="coverage-reference-credit">{c.attribution} · {c.license}</span></p>
        <FrameworkSurfaceReview scope={c.scope} applicability={c.applicability} />
        <details><summary>Catalog source digest</summary><p>{digestNames[c.digest_basis]}</p><code>{c.source_digest}</code></details>
      </div>
      <div className="coverage-detail-group">
        <h3>Mapped evidence</h3>
        <EvidenceList api={api} selector={target} scope={scope} />
        {!selector.upstream_id && create && <Button disabled={!exportable} onClick={() => create(target)}>Export {c.upstream_id} evidence</Button>}
      </div>
    </div>
  </section></td></tr>}</>;
}
