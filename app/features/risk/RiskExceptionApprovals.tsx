"use client";

import { useCallback, useState } from "react";

import { requireAPIData } from "../../../apps/web/api/client";
import { decodeFindingPage } from "../../../apps/web/api/decoders";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Time } from "../../components/time";
import { Badge, Button, Card, EmptyState, PageHeader, Tabs } from "../../components/ui";
import { activityLink, type ActivityScope } from "../../domain/activity-links";
import { ProductionSecurityAgentsView } from "../securityagents/SecurityAgentsView";
import "./risk-exception-approvals.css";

const states = { pending: "Pending independent review", approved: "Approved", declined: "Declined", expired: "Expired" } as const;

export function ProductionApprovalsView({ scope, selectedID, canReadAgentApprovals, canReadExceptions, reviewerID, onNavigate }: {
  scope: ActivityScope;
  selectedID?: string;
  canReadAgentApprovals: boolean;
  canReadExceptions: boolean;
  reviewerID?: string;
  onNavigate(location: string): void;
}) {
  const [tab, setTab] = useState("agent");
  if (selectedID) return canReadAgentApprovals
    ? <ProductionSecurityAgentsView environmentID={scope.environmentID} surface="approvals" selectedID={selectedID} onNavigate={onNavigate} />
    : <div className="page" role="alert">This Security Agent approval is unavailable in the selected scope.</div>;
  const active = canReadAgentApprovals && (tab === "agent" || !canReadExceptions) ? "agent" : "risk";
  return <>
    {canReadAgentApprovals && canReadExceptions && <div className="page-tabs">
      <Tabs tabs={[{ id: "agent", label: "Security Agent approvals" }, { id: "risk", label: "Risk exceptions" }]} active={active} onChange={setTab} />
    </div>}
    {active === "agent"
      ? <ProductionSecurityAgentsView environmentID={scope.environmentID} surface="approvals" onNavigate={onNavigate} />
      : canReadExceptions && <RiskExceptionApprovals scope={scope} reviewerID={reviewerID} onNavigate={onNavigate} />}
  </>;
}

function RiskExceptionApprovals({ scope, reviewerID, onNavigate }: {
  scope: ActivityScope;
  reviewerID?: string;
  onNavigate(location: string): void;
}) {
  const [cursors, setCursors] = useState<readonly (string | undefined)[]>([undefined]);
  const cursor = cursors.at(-1);
  const { client } = useAPI();
  const load = useCallback(async (signal?: AbortSignal) => requireAPIData(await client.GET("/api/v1/findings", {
    params: { query: { risk_exceptions: true, cursor, limit: 25 } }, signal,
  }), value => {
    const page = decodeFindingPage(value);
    if (page.summary || page.items.some(finding => finding.source !== "code_cloud" || !finding.occurrences?.length ||
      finding.occurrences.some(occurrence => !occurrence.exception_request))) throw new TypeError("Invalid scoped risk exception page");
    return page;
  }), [client, cursor]);
  const query = useAPIQuery(`risk:exception-approvals:${cursor ?? ""}`, load, true, { clearOnReload: true });
  const page = query.data;
  const next = page?.page_info.next_cursor;
  return <div className="page">
    <PageHeader title="Risk exception approvals" description="Review requests for individual finding occurrences in this environment." />
    {(query.status === "loading" || query.status === "idle") && <p role="status">Loading risk exception approvals…</p>}
    {query.status === "forbidden" && <p role="alert">Risk exception approvals are unavailable in this scope.</p>}
    {(query.status === "error" || query.status === "stale") && <p role="alert">Risk exception approvals could not be loaded. <Button onClick={() => void query.retry()}>Retry</Button></p>}
    {page && <Card className="risk-requests-card">
      {page.items.length === 0 ? <EmptyState title="No visible risk exception requests." description="Requests submitted from Findings appear here." /> : <div className="table-scroll">
        <table className="data-table risk-requests" aria-label="Risk exception requests">
          <thead><tr><th scope="col">Finding</th><th scope="col">Request</th><th scope="col">Decision</th></tr></thead>
          <tbody>{page.items.flatMap(finding => (finding.occurrences ?? []).flatMap(occurrence => {
            const request = occurrence.exception_request;
            if (!request) return [];
            const link = activityLink({ kind: "finding", id: finding.id, occurrenceID: occurrence.id }, scope);
            const reviewable = request.state === "pending" && reviewerID && request.requester_id !== reviewerID;
            return [<tr key={request.id}>
              <td><strong>{finding.title}</strong>
                <small className="risk-requests__location" title={occurrence.location}>{occurrence.location}</small>
                <details className="risk-requests__disclosure">
                  <summary>Evidence and occurrence</summary>
                  <small>Location <code>{occurrence.location}</code></small>
                  <small>Occurrence <code>{occurrence.id}</code></small>
                  {occurrence.evidence_ids.map(evidence => <div key={evidence}><code>{evidence}</code></div>)}
                </details>
              </td>
              <td>
                <span className="risk-requests__mobile-label" aria-hidden="true">Request</span>
                {request.reason.length > 150 ? <details className="risk-requests__disclosure">
                  <summary><span className="risk-requests__preview">{request.reason.slice(0, 149).trimEnd()}…</span><span className="risk-requests__reason-label">Request reason</span></summary>
                  <p>{request.reason}</p>
                </details> : request.reason}
                <small>Expires <Time value={request.expires_at} /></small>
              </td>
              <td>
                <span className="risk-requests__mobile-label" aria-hidden="true">Decision</span>
                <Badge tone={request.state === "pending" ? "warning" : request.state === "approved" ? "success" : "neutral"}>{states[request.state]}</Badge>
                {request.review_reason && <details className="risk-requests__disclosure"><summary>Decision reason</summary><p>{request.review_reason}</p></details>}
                <a href={link} onClick={event => {
                  if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                  event.preventDefault();
                  onNavigate(link);
                }}>{reviewable ? "Review in Findings" : "Open finding occurrence"}</a>
              </td>
            </tr>];
          }))}</tbody>
        </table>
      </div>}
      <div className="button-row">
        {cursors.length > 1 && <Button onClick={() => setCursors(cursors.slice(0, -1))}>Previous requests</Button>}
        {next && <Button onClick={() => setCursors([...cursors, next])}>Next requests</Button>}
        <Button onClick={() => void query.retry()}>Refresh requests</Button>
      </div>
    </Card>}
  </div>;
}
