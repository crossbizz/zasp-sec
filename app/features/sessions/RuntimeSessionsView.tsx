"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { APITransportError, requireAPIData, type APIClient } from "../../../apps/web/api/client";
import type { RuntimeSession, RuntimeSessionPage, RuntimeSessionSearchStatus } from "../../../apps/web/api/generated";
import { decodeRuntimeSessionPage } from "../../../apps/web/api/runtime-session-decoders";
import { activityLink, type ActivityScope } from "../../domain/activity-links";
import { Badge, Button, Card, Drawer, EmptyState, Field, LoadingState, PageHeader, Select } from "../../components/ui";
import { SessionsComplianceView } from "./SessionsComplianceView";
import { createRuntimeSessionTimelineAPI, RuntimeSessionTimeline, verifyRuntimeSessionScope, type RuntimeSessionTimelineAPI, type RuntimeSessionActivity } from "./RuntimeSessionTimeline";
import { createRuntimeSessionEvidenceAPI, type RuntimeSessionEvidenceAPI } from "./RuntimeSessionEvidence";
import { Time } from "../../components/time";
import "./runtime-sessions.css";

const textSelectors = [
  ["agent_id", "Agent ID", 40], ["principal_id", "Principal ID", 40],
  ["tool", "Tool", 256], ["process", "Process", 4096], ["file", "File", 4096],
  ["domain", "Domain", 253], ["credential_id", "Credential ID", 40], ["resource", "Resource", 4096],
] as const;
type TextSelector = typeof textSelectors[number][0];
const primarySelectors = textSelectors.filter(([key]) => key === "agent_id" || key === "process");
const additionalSelectors = textSelectors.filter(([key]) => key !== "agent_id" && key !== "process");
const confidenceLevels = ["exact", "strong", "probable", "unattributed"] as const;
const confidenceTones = { exact: "success", strong: "info", probable: "warning", unattributed: "neutral" } as const;
export type RuntimeSessionFilters = Partial<Record<TextSelector | "from" | "to", string>> & { decision?: "allow" | "monitor" | "block" };
export interface RuntimeSessionsAPI {
  list(filters: RuntimeSessionFilters, cursor: string | null, signal: AbortSignal): Promise<RuntimeSessionPage>;
}

export function createRuntimeSessionsAPI(client: APIClient, scope?: ActivityScope): RuntimeSessionsAPI {
  return {
    async list(filters, cursor, signal) {
      const result = requireAPIData<RuntimeSessionPage>(await client.GET("/api/v1/sessions", {
        params: { query: { ...filters, kind: "runtime", limit: 25, ...(cursor ? { cursor } : {}) } }, signal,
      }), decodeRuntimeSessionPage);
      if (!result.search) throw new APITransportError("invalid_response", "Runtime search checkpoint is missing");
      for (const session of result.items) verifyRuntimeSessionScope(session, scope);
      return result;
    },
  };
}

export function ProductionSessionsView({ client, enableInvestigation = false, canRevokeConsole, selectedID, onNavigate, activityScope, canReadRuns = false }: { client: APIClient; enableInvestigation?: boolean; canRevokeConsole: boolean; activityScope?: ActivityScope; canReadRuns?: boolean; selectedID?: string; onNavigate?: (path: string) => void }) {
  const [surface, setSurface] = useState<"runtime" | "console">("runtime");
  const api = useMemo(() => createRuntimeSessionsAPI(client, activityScope), [client, activityScope]);
  const timelineAPI = useMemo(() => createRuntimeSessionTimelineAPI(client, activityScope), [client, activityScope]);
  const evidenceAPI = useMemo(() => createRuntimeSessionEvidenceAPI(client), [client]);
  const activity = activityScope && onNavigate ? { scope: activityScope, canReadRuns, onNavigate } : undefined;
  if (selectedID) return <div className="page runtime-session-detail">
    <PageHeader title="Runtime session detail" actions={onNavigate && <Button onClick={() => onNavigate("/investigate/sessions")}>All sessions</Button>} />
    <p className="runtime-session-reference"><span>Session ID</span> <code>{selectedID}</code></p>
    <RuntimeSessionTimeline key={selectedID} id={selectedID} enableInvestigation={enableInvestigation} api={timelineAPI} evidenceAPI={evidenceAPI} activity={activity} />
  </div>;
  return <>
    <div className="page session-types" aria-label="Session types">
      <Button aria-pressed={surface === "runtime"} onClick={() => setSurface("runtime")}>Agent runtime</Button>
      <Button aria-pressed={surface === "console"} onClick={() => setSurface("console")}>Console logins</Button>
    </div>
    {surface === "runtime" ? <RuntimeSessionsView enableInvestigation={enableInvestigation} api={api} timelineAPI={timelineAPI} evidenceAPI={evidenceAPI} activity={activity} /> : <SessionsComplianceView surface="sessions" client={client} canMutate={canRevokeConsole} />}
  </>;
}

type Query = { filters: RuntimeSessionFilters; cursor: string | null; page: number };
type Load = { api: RuntimeSessionsAPI; query: Query; page?: RuntimeSessionPage; error?: boolean };

export function RuntimeSessionsView({ api, timelineAPI, evidenceAPI, activity, enableInvestigation = false }: { api: RuntimeSessionsAPI; enableInvestigation?: boolean; timelineAPI?: RuntimeSessionTimelineAPI; evidenceAPI?: RuntimeSessionEvidenceAPI; activity?: RuntimeSessionActivity }) {
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [filterError, setFilterError] = useState<string | null>(null);
  const [query, setQuery] = useState<Query>({ filters: {}, cursor: null, page: 1 });
  const [load, setLoad] = useState<Load | null>(null);
  const [selection, setSelection] = useState<{ id: string; query: Query; api: RuntimeSessionsAPI } | null>(null);
  const additionalFilters = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const controller = new AbortController();
    queueMicrotask(() => {
      if (controller.signal.aborted) return;
      void api.list(query.filters, query.cursor, controller.signal).then(page => {
        if (!controller.signal.aborted) setLoad({ api, query, page });
      }).catch(() => {
        if (!controller.signal.aborted) setLoad({ api, query, error: true });
      });
    });
    return () => controller.abort();
  }, [api, query]);
  // Hide old data synchronously when query or scoped API identity changes,
  // including the render before effect cleanup cancels an in-flight response.
  const current = load?.api === api && load.query === query ? load : null;
  const page = current?.page;
  const loading = !current;
  const additionalFilterCount = additionalSelectors.filter(([key]) => Boolean(query.filters[key])).length +
    Number(Boolean(query.filters.from)) + Number(Boolean(query.filters.to));
  const renderSelector = ([key, label, maximum]: typeof textSelectors[number]) =>
    <Field key={key} label={label} value={draft[key] ?? ""} maxLength={maximum} onChange={event => setDraft({ ...draft, [key]: event.target.value })} />;
  const search = () => {
    try {
      const filters: RuntimeSessionFilters = {};
      for (const [key] of textSelectors) if (draft[key]) filters[key] = draft[key];
      if (draft.decision) {
        if (!["allow", "monitor", "block"].includes(draft.decision)) throw new Error();
        filters.decision = draft.decision as RuntimeSessionFilters["decision"];
      }
      for (const key of ["from", "to"] as const) if (draft[key]) filters[key] = utcInput(draft[key]);
      if (filters.from && filters.to && Date.parse(filters.from) > Date.parse(filters.to)) throw new Error();
      setFilterError(null);
      setQuery({ filters, cursor: null, page: 1 });
    } catch {
      setFilterError("Enter a valid UTC time range with From no later than To.");
      if (additionalFilters.current) additionalFilters.current.open = true;
    }
  };
  return <div className="page runtime-sessions">
    <PageHeader title="Runtime session investigations" description="Search recorded agent activity by process, tool, or decision." />
    <Card>
      <form className="runtime-session-filters" aria-label="Session filters" onSubmit={event => { event.preventDefault(); search(); }}>
        <div className="runtime-session-filters__fields">
          {primarySelectors.map(renderSelector)}
          <Select label="Decision" value={draft.decision ?? ""} onChange={event => setDraft({ ...draft, decision: event.target.value })}>
            <option value="">Any decision</option><option value="allow">Allow</option><option value="monitor">Monitor</option><option value="block">Block</option>
          </Select>
        </div>
        <details className="runtime-session-disclosure" ref={additionalFilters}>
          <summary>More filters{additionalFilterCount > 0 && <span> ({additionalFilterCount} applied)</span>}</summary>
          <div className="runtime-session-filters__fields">
            {additionalSelectors.map(renderSelector)}
            <Field label="From (UTC)" type="datetime-local" step="1" value={draft.from ?? ""} onChange={event => setDraft({ ...draft, from: event.target.value })} />
            <Field label="To (UTC)" type="datetime-local" step="1" value={draft.to ?? ""} onChange={event => setDraft({ ...draft, to: event.target.value })} />
          </div>
        </details>
        <p className="runtime-session-note">Filters match observed fields on the same event. Counts cover the whole investigation.</p>
        {filterError && <p role="alert">{filterError}</p>}
        <div className="button-row">
          <Button variant="primary" type="submit">Search sessions</Button>
          <Button variant="ghost" type="button" onClick={() => { setDraft({}); setFilterError(null); setQuery({ filters: {}, cursor: null, page: 1 }); }}>Clear filters</Button>
        </div>
      </form>
    </Card>
    {loading && <LoadingState label="Searching runtime sessions…" />}
    {current?.error && <div role="alert"><p>Runtime sessions could not be loaded.</p><Button onClick={() => setQuery({ ...query })}>Retry runtime search</Button></div>}
    {page && <>
      {page.search ? <SearchCheckpoint status={page.search} /> : <p role="alert">Indexing status is unavailable. Results may be incomplete.</p>}
      <section className="runtime-session-result-panel" aria-label="Session results">
        <h2>Session results</h2>
        {page.items.length === 0 ? <EmptyState title="No matching runtime sessions" description={Object.keys(query.filters).length ? "Try changing or clearing the filters." : "New activity appears here after indexing."} />
          : <ul className="runtime-session-results" aria-label="Runtime session results">
            {page.items.map(item => <RuntimeSessionSummary key={item.id} item={item} scope={activity?.scope} onSelect={timelineAPI ? () => setSelection({ id: item.id, query, api }) : undefined} />)}
          </ul>}
        <nav className="table-pagination" aria-label="Runtime session pages">
          <Button disabled={loading || query.page === 1} onClick={() => setQuery({ ...query, cursor: null, page: 1 })}>First session page</Button>
          <span>Page {query.page}</span>
          <Button disabled={loading || !page.page_info.has_more} onClick={() => setQuery({ ...query, cursor: page.page_info.next_cursor, page: query.page + 1 })}>Next session page</Button>
        </nav>
      </section>
      <p className="runtime-session-note">Newly indexed activity may change results. Return to the first page to refresh.</p>
    </>}
    {selection && selection.query === query && selection.api === api && timelineAPI && <Drawer open title="Runtime timeline"
      headerMeta={selection.id === "unattributed" ? "Unattributed evidence" : <code>{selection.id}</code>} onClose={() => setSelection(null)}>
      <RuntimeSessionTimeline key={selection.id} id={selection.id} enableInvestigation={enableInvestigation} api={timelineAPI} evidenceAPI={evidenceAPI} activity={activity} />
    </Drawer>}
  </div>;
}

function SearchCheckpoint({ status }: { status: RuntimeSessionSearchStatus }) {
  const label = { empty: "No indexing checkpoints yet", catching_up: "Indexing is catching up", blocked: "Some indexing work is quarantined", current: "Known indexing work is current" }[status.state];
  const count = (value: number, capped: boolean) => `${value.toLocaleString("en-US")}${capped ? "+" : ""}`;
  return <section className="runtime-search-checkpoint" aria-label="Search indexing status">
    <div className="runtime-search-checkpoint__status">
      <Badge tone={status.state === "blocked" || status.state === "catching_up" ? "warning" : "neutral"}>{label}</Badge>
      <span>{count(status.pending_batches, status.pending_batches_capped)} pending batches · {count(status.quarantined_batches, status.quarantined_batches_capped)} quarantined batches</span>
    </div>
    <p className="runtime-session-note">Search uses observed metadata only.</p>
    <details className="runtime-session-disclosure">
      <summary>Checkpoint details</summary>
      <dl className="runtime-session-facts">
        <div><dt>Checked</dt><dd><Time value={status.checked_at} /></dd></div>
        {status.last_indexed_at && <div><dt>Last indexed</dt><dd><Time value={status.last_indexed_at} /></dd></div>}
        {status.oldest_pending_at && <div><dt>Oldest pending batch</dt><dd><Time value={status.oldest_pending_at} /></dd></div>}
      </dl>
      <p className="runtime-session-note">Checkpoints do not establish collection coverage or provider health.</p>
    </details>
  </section>;
}

function RuntimeSessionSummary({ item, scope, onSelect }: { item: RuntimeSession; scope?: ActivityScope; onSelect?: () => void }) {
  const unattributed = item.kind === "unattributed";
  const title = unattributed ? "Unattributed evidence" : scope
    ? <a href={activityLink({ kind: "session", id: item.id }, scope)} aria-label={`Open session ${item.id}`}><code>{item.id}</code></a>
    : <code>{item.id}</code>;
  return <li className="runtime-session-row">
    <div className="runtime-session-row__summary">
      <div className="runtime-session-row__identity">
        <h3>{title}</h3>
        {!item.agent_id && <p className="runtime-session-note">Unknown or multiple agents</p>}
      </div>
      <div className="runtime-session-row__events">
        <p>{item.event_count.toLocaleString("en-US")} canonical events</p>
        <div className="runtime-session-row__confidence">
          {confidenceLevels.filter(confidence => item.confidence_counts[confidence] > 0).map(confidence =>
            <Badge key={confidence} tone={confidenceTones[confidence]}>{confidence}: {item.confidence_counts[confidence].toLocaleString("en-US")}</Badge>)}
        </div>
      </div>
      <div className="runtime-session-row__latest"><span>Last event</span><Time value={item.last_event_at} /></div>
      {onSelect && <Button aria-label={`Open runtime timeline ${item.id}`} onClick={onSelect}>View timeline</Button>}
    </div>
    <details className="runtime-session-disclosure">
      <summary>{unattributed ? "Collection metadata" : "Session metadata"}</summary>
      {unattributed && <p className="runtime-session-note">This collection groups evidence without inferring a shared session.</p>}
      <dl className="runtime-session-facts">
        <div><dt>Agent ID</dt><dd>{item.agent_id ? <code>{item.agent_id}</code> : "Unknown"}</dd></div>
        <div><dt>Principal ID</dt><dd>{item.principal_id ? <code>{item.principal_id}</code> : "Unknown"}</dd></div>
        <div><dt>First event</dt><dd><Time value={item.first_event_at} /></dd></div>
        <div><dt>Summary projected</dt><dd><Time value={item.projected_at} /></dd></div>
        <div><dt>Confidence breakdown</dt><dd>{confidenceLevels.map(confidence => `${confidence}: ${item.confidence_counts[confidence].toLocaleString("en-US")}`).join(" · ")}</dd></div>
      </dl>
    </details>
  </li>;
}

function utcInput(value: string): string {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?$/.test(value)) throw new Error();
  const canonical = value.length === 16 ? `${value}:00Z` : `${value}Z`;
  const parsed = new Date(canonical);
  if (!Number.isFinite(parsed.valueOf()) || parsed.toISOString().replace(".000Z", "Z") !== canonical) throw new Error();
  return canonical;
}
