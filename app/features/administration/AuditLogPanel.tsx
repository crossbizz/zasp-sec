"use client";

import { useEffect, useRef, useState } from "react";
import { ChevronRight } from "lucide-react";
import { normalizeAuditFilters, type AuditFilters, type AuditLogAPI } from "../../../apps/web/api/audit-log";
import { APIProductError } from "../../../apps/web/api/client";
import type { AuditEventPage } from "../../../apps/web/api/generated";
import { Badge, Button, EmptyState, Field, LoadingState, Select } from "../../components/ui";
import { Time } from "../../components/time";
import "./audit-log-layout.css";

export type AuditReadBoundary = {
  identityKey: string | null;
  getSessionInvalidationGeneration?(): number;
  getScopeStaleGeneration?(): number;
};
type Query = { filters: AuditFilters; cursor?: string };
type Result = { api: AuditLogAPI | null; query: Query; error?: boolean };
const unscoped: AuditReadBoundary = { identityKey: "standalone" };

const actionLabels: Record<string, string> = {
  "api_token.create": "Create API token",
  "api_token.rotate": "Rotate API token",
  "api_token.revoke": "Revoke API token",
  "identity.member.deprovision": "Remove member access",
  "identity_provider.createSSOConnection": "Create SSO connection",
  "identity_provider.deleteSSOConnection": "Delete SSO connection",
  "identity_provider.testSSOConnection": "Test SSO connection",
  "identity_provider.createSCIMConnection": "Create SCIM connection",
  "identity_provider.deleteSCIMConnection": "Delete SCIM connection",
  "member.role.update": "Update member role",
  "policy.create": "Create policy",
  "session.revoke": "Revoke session",
};

function auditActionLabel(action: string) {
  if (Object.hasOwn(actionLabels, action)) return actionLabels[action];
  return action.replace(/[._-]/g, " ").replace(/^\p{L}/u, letter => letter.toUpperCase());
}

function auditAccessUnconfirmed(error: unknown): boolean {
  if (!(error instanceof APIProductError)) return false;
  const { code } = error.product;
  return error.status === 401 || error.status === 403
    || code === "authorization_changed" || code === "scope_stale"
    || code === "authorization_unavailable" || code === "authorization_pending";
}

export function AuditLogPanel({ api, boundary = unscoped }: { api: AuditLogAPI | null; boundary?: AuditReadBoundary }) {
  if (boundary.identityKey === null) return <LoadingState label="Checking audit access…" />;
  return <AuditLogBrowser key={boundary.identityKey} api={api} boundary={boundary} />;
}

function AuditLogBrowser({ api, boundary }: { api: AuditLogAPI | null; boundary: AuditReadBoundary }) {
  const [draft, setDraft] = useState<AuditFilters>({});
  const [filterError, setFilterError] = useState<string | null>(null);
  const [query, setQuery] = useState<Query>({ filters: {} });
  const [result, setResult] = useState<Result | null>(null);
  const [retained, setRetained] = useState<{ api: AuditLogAPI; filters: AuditFilters; page: AuditEventPage } | null>(null);
  const controller = useRef<AbortController | null>(null);
  const filtersPanel = useRef<HTMLDetailsElement>(null);
  const { getSessionInvalidationGeneration, getScopeStaleGeneration } = boundary;
  useEffect(() => {
    const read = new AbortController();
    controller.current = read;
    const sessionGeneration = getSessionInvalidationGeneration?.();
    const scopeGeneration = getScopeStaleGeneration?.();
    const current = () => !read.signal.aborted && getSessionInvalidationGeneration?.() === sessionGeneration && getScopeStaleGeneration?.() === scopeGeneration;
    queueMicrotask(() => {
      if (!current()) return;
      if (!api) { setResult({ api, query, error: true }); return; }
      void api.page(query.filters, query.cursor, 50, read.signal).then(page => {
        if (!current()) return;
        setRetained({ api, filters: query.filters, page });
        setResult({ api, query });
      }).catch(error => {
        if (current()) {
          if (auditAccessUnconfirmed(error)) setRetained(null);
          setResult({ api, query, error: true });
        }
      });
    });
    return () => read.abort();
  }, [api, query, getSessionInvalidationGeneration, getScopeStaleGeneration]);

  const page = retained?.api === api && retained.filters === query.filters ? retained.page : null;
  const settled = result?.api === api && result?.query === query;
  const loading = !settled;
  const error = settled && result.error;
  const read = (next: Query) => { controller.current?.abort(); setQuery(next); };
  const apply = () => {
    try {
      const filters = normalizeAuditFilters(draft);
      setFilterError(null);
      setRetained(null);
      read({ filters });
    } catch (error) { setFilterError(error instanceof Error ? error.message : "Check the audit filters."); }
  };
  const change = (key: "actor_id" | "action" | "from" | "to", value: string) => setDraft({ ...draft, [key]: value || undefined });
  const populateEventFilter = (key: "actor_id" | "action", value: string) => {
    change(key, value);
    if (filtersPanel.current) {
      filtersPanel.current.open = true;
      filtersPanel.current.querySelector<HTMLInputElement>(`input[name="${key}"]`)?.focus();
    }
  };
  const activeFilters = Object.entries(query.filters);

  return <>
    <details className="audit-filters" ref={filtersPanel}>
      <summary className="audit-filters__toggle">
        <strong>Filters</strong>
        {activeFilters.length > 0 && <Badge>{activeFilters.length} active</Badge>}
        <ChevronRight size={16} aria-hidden="true" />
      </summary>
      <form onSubmit={event => { event.preventDefault(); apply(); }}>
        <div className="audit-filters__fields">
          <Field label="Actor ID (exact)" name="actor_id" value={draft.actor_id ?? ""} onChange={event => change("actor_id", event.target.value)} />
          <Field label="Action (exact)" name="action" value={draft.action ?? ""} onChange={event => change("action", event.target.value)} />
          <Select label="Outcome" value={draft.outcome ?? ""} onChange={event => {
            const value = event.target.value;
            if (value === "" || value === "succeeded" || value === "denied" || value === "failed") setDraft({ ...draft, outcome: value || undefined });
          }}><option value="">Any outcome</option><option value="succeeded">Succeeded</option><option value="denied">Denied</option><option value="failed">Failed</option></Select>
          <Field label="From (UTC, inclusive)" placeholder="2026-09-12T00:00:00.000000Z" value={draft.from ?? ""} onChange={event => change("from", event.target.value)} />
          <Field label="To (UTC, exclusive)" placeholder="2026-09-13T00:00:00.000000Z" value={draft.to ?? ""} onChange={event => change("to", event.target.value)} />
        </div>
        <p className="audit-filters__help">Actor ID and action must match exactly. UTC dates must end in Z and can include up to six fractional digits.</p>
        {filterError && <p role="alert">{filterError}</p>}
        <div className="button-row audit-actions">
          <Button type="submit" variant="primary">Apply filters</Button>
          <Button type="button" onClick={() => { setDraft({}); setFilterError(null); setRetained(null); read({ filters: {} }); }}>Clear filters</Button>
        </div>
        <p className="audit-applied-filters" aria-label="Applied audit filters">Applied filters: {activeFilters.map(([key, value]) => `${key}=${value}`).join(" · ") || "All retained organization audit records"}</p>
      </form>
    </details>
    <details className="audit-results-about">
      <summary>About these results</summary>
      <p>The audit log covers the whole organization. Later pages can change as the log updates. Refresh returns to the newest matching events. Switching workspaces or environments restarts browsing.</p>
    </details>
    {loading && <LoadingState label="Loading matching audit events…" />}
    {error && <div className="audit-read-error" role="alert"><p>Audit events could not be loaded.{page && " The previous page is still displayed."}{query.cursor && " Select Refresh to start from the newest matching events."}</p><Button onClick={() => read({ ...query })}>{query.cursor ? "Retry next page" : "Retry page"}</Button></div>}
    {page && <>
      {page.items.length > 0 && <p role="status">Showing {page.items.length} matching audit {page.items.length === 1 ? "event" : "events"}</p>}
      {page.items.length === 0 ? <div role="status"><EmptyState title="No matching audit events" description={activeFilters.length ? "Try changing or clearing the filters." : "New audit events will appear here."} /></div> : <div className="audit-activity">
        <div className="audit-activity__columns" aria-hidden="true"><span>Action</span><span>Outcome</span><span>Time (UTC)</span></div>
        <ol className="audit-activity__list" aria-label="Audit activity">
          {page.items.map(event => <li key={event.id} id={`audit-event-${event.id}`} className="audit-event">
            <details>
              <summary className="audit-event__summary">
                <strong className="audit-event__action">{auditActionLabel(event.action)}</strong>
                <span className="audit-event__outcome"><Badge tone={event.outcome === "succeeded" ? "success" : event.outcome === "failed" ? "critical" : "warning"}>{event.outcome}</Badge></span>
                <span className="audit-event__time"><Time value={event.occurred_at} /></span>
                <ChevronRight className="audit-event__chevron" size={16} aria-hidden="true" />
              </summary>
              <div className="audit-event__details">
                <dl>
                  <div><dt>Action</dt><dd><code>{event.action}</code></dd></div>
                  <div><dt>Recorded at (UTC)</dt><dd><time dateTime={event.occurred_at}>{event.occurred_at}</time></dd></div>
                  <div><dt>Actor</dt><dd><code>{event.actor_id}</code></dd></div>
                  <div><dt>Target</dt><dd><code>{event.target_id}</code></dd></div>
                  <div><dt>Event ID</dt><dd><code>{event.id}</code></dd></div>
                </dl>
                <div className="button-row audit-actions audit-event__actions">
                  <Button type="button" variant="ghost" onClick={() => populateEventFilter("action", event.action)}>Use this action</Button>
                  <Button type="button" variant="ghost" onClick={() => populateEventFilter("actor_id", event.actor_id)}>Use this actor</Button>
                </div>
              </div>
            </details>
          </li>)}
        </ol>
      </div>}
      {page.items.length > 0 && !page.page_info.has_more && <p>No older matching events</p>}
    </>}
    <nav className="button-row audit-actions" aria-label="Audit pages">
      <Button disabled={loading || !query.cursor} onClick={() => { setRetained(null); read({ filters: query.filters }); }}>First</Button>
      <Button disabled={loading || !page?.page_info.has_more || Boolean(error)} onClick={() => { if (page?.page_info.next_cursor) read({ filters: query.filters, cursor: page.page_info.next_cursor }); }}>Next</Button>
      <Button onClick={() => { setRetained(null); read({ filters: query.filters }); }}>Refresh</Button>
    </nav>
  </>;
}
