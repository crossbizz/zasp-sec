"use client";

import { useCallback, useState, type ReactNode } from "react";
import { ChevronLeft, ChevronRight, RotateCw } from "lucide-react";
import { APIProductError } from "../../../apps/web/api/client";
import { listSecurityAgentActivityRuns, listSecurityAgentRunActivity, type SecurityAgentActivityKind } from "../../../apps/web/api/security-agent-activity";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Badge, Button, LoadingState } from "../../components/ui";
import { activityLink, type ActivityScope } from "../../domain/activity-links";
import "./security-agent-details.css";

export type SecurityAgentActivityPanelProps = {
  direction: "runs" | "targets";
  kind: SecurityAgentActivityKind;
  entityID: string;
  scope: ActivityScope;
  permitted: boolean;
  disabled?: boolean;
  showRunState?: boolean;
  embedded?: boolean;
  onNavigate(path: string): void;
};

const labels: Record<SecurityAgentActivityKind, string> = { finding: "finding", attack_path: "attack path", session: "session", audit: "audit record" };
const plurals: Record<SecurityAgentActivityKind, string> = { finding: "findings", attack_path: "attack paths", session: "sessions", audit: "audit records" };

export function SecurityAgentActivityPanel(props: SecurityAgentActivityPanelProps) {
  const { queryScopeKey, queryGeneration } = useAPI();
  const title = props.direction === "runs" ? "Related Security Agent runs" : `Related ${plurals[props.kind]}`;
  if (!props.permitted) return <ActivitySection title={title} embedded={props.embedded}><p role="alert">Related activity access denied.</p></ActivitySection>;
  if (queryScopeKey === null) return <ActivitySection title={title} embedded={props.embedded}><LoadingState label="Revalidating related activity access…" /></ActivitySection>;
  const key = JSON.stringify([queryScopeKey, queryGeneration, props.direction, props.kind, props.entityID, props.scope.organizationID, props.scope.workspaceID, props.scope.environmentID]);
  return <ActivityPage key={key} {...props} title={title} />;
}

function ActivitySection({ title, embedded, action, children }: { title: string; embedded?: boolean; action?: ReactNode; children: ReactNode }) {
  return <section className={`activity-records${embedded ? " activity-records--embedded" : ""}`} aria-label={title}>
    <header className="activity-records__header">
      <h3 className="activity-records__title">{title}</h3>
      {action}
    </header>
    <div className="activity-records__content">{children}</div>
  </section>;
}

function ActivityPage({ direction, kind, entityID, scope, disabled = false, showRunState = false, embedded, onNavigate, title }: SecurityAgentActivityPanelProps & { title: string }) {
  const { client } = useAPI();
  const [history, setHistory] = useState<string[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const cursor = history.at(-1);
  const { organizationID, workspaceID, environmentID } = scope;
  const read = useCallback(async (signal?: AbortSignal) => {
    const bound = { organization_id: organizationID, workspace_id: workspaceID, environment_id: environmentID };
    const options = { limit: 20, cursor, signal };
    return direction === "runs" ? listSecurityAgentActivityRuns(client, entityID, kind, bound, options) : listSecurityAgentRunActivity(client, entityID, kind, bound, options);
  }, [client, direction, kind, entityID, organizationID, workspaceID, environmentID, cursor]);
  const query = useAPIQuery(`security-agent-activity:${direction}:${kind}:${entityID}:${organizationID}/${workspaceID}/${environmentID}:${cursor ?? "first"}`, read);
  const loading = refreshing || query.status === "loading" || query.status === "idle";
  const candidate = !loading && (query.status === "success" || query.status === "empty") ? query.data : undefined;
  const repeated = candidate?.next_cursor !== undefined && history.includes(candidate.next_cursor);
  const page = repeated ? undefined : candidate;
  const status = query.error instanceof APIProductError ? query.error.status : undefined;
  async function reload() { setRefreshing(true); try { await query.retry(); } finally { setRefreshing(false); } }
  return <ActivitySection title={title} embedded={embedded} action={
    <Button type="button" variant="ghost" icon={<RotateCw size={15} aria-hidden="true" />} aria-label="Reload related activity"
      disabled={disabled || loading} onClick={() => void reload()}>Reload</Button>
  }>
    {loading ? <LoadingState label="Loading related activity…" /> : page ? <>
      {page.coverage === "partial" && <p role="status">Coverage is incomplete. Some legacy records do not have verified activity links.</p>}
      {page.items.length === 0 ? <p>{page.coverage === "partial" ? "No verified links on this page." : "No related records on this page."}</p> :
        <ul className="activity-records__list">{page.items.map(item => {
          const label = direction === "runs" ? "run" : labels[kind];
          return <li key={item.id}>
            <button type="button" className="activity-records__row" disabled={disabled} aria-label={`Open ${label} ${item.id}`}
              onClick={() => onNavigate(activityLink({ kind: direction === "runs" ? "run" : kind, id: item.id }, scope))}>
              <code>{item.id}</code>
              {showRunState && "state" in item && <Badge>{item.state.replaceAll("_", " ")}</Badge>}
              <ChevronRight size={16} aria-hidden="true" />
            </button>
          </li>;
        })}</ul>}
    </> : <p role="alert">{status === 401 || status === 403 ? "Related activity access denied." : status === 404 ? "Related activity was not found in this scope." : "Related activity is unavailable. No links are displayed."}</p>}
    {(history.length > 0 || page?.next_cursor) && <div className="activity-records__pagination">
      <Button type="button" variant="ghost" icon={<ChevronLeft size={16} aria-hidden="true" />} aria-label="Previous related page"
        disabled={disabled || loading || history.length === 0} onClick={() => setHistory(value => value.slice(0, -1))}>Previous</Button>
      <span>Page {history.length + 1}</span>
      <Button type="button" variant="ghost" aria-label="Next related page" disabled={disabled || loading || !page?.next_cursor}
        onClick={() => { if (page?.next_cursor) setHistory(value => [...value, page.next_cursor!]); }}>Next <ChevronRight size={16} aria-hidden="true" /></Button>
    </div>}
  </ActivitySection>;
}
