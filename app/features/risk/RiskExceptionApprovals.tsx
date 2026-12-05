"use client";

import { useCallback, useState } from "react";

import { requireAPIData } from "../../../apps/web/api/client";
import { decodeFindingPage } from "../../../apps/web/api/decoders";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Time } from "../../components/time";
import { Button, Card, PageHeader, Tabs } from "../../components/ui";
import { activityLink, type ActivityScope } from "../../domain/activity-links";
import { ProductionSecurityAgentsView } from "../securityagents/SecurityAgentsView";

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
    {page && <Card>
      {page.items.length === 0 ? <p>No visible risk exception requests.</p> : <div className="table-scroll">
        <table className="data-table" aria-label="Risk exception requests">
          <thead><tr><th>Finding and occurrence</th><th>Request</th><th>Decision</th><th>Evidence</th><th>Finding detail</th></tr></thead>
          <tbody>{page.items.flatMap(finding => (finding.occurrences ?? []).flatMap(occurrence => {
            const request = occurrence.exception_request;
            if (!request) return [];
            const link = activityLink({ kind: "finding", id: finding.id, occurrenceID: occurrence.id }, scope);
            const reviewable = request.state === "pending" && reviewerID && request.requester_id !== reviewerID;
            return [<tr key={request.id}>
              <td><strong>{finding.title}</strong><div>{occurrence.location}</div><code>{occurrence.id}</code></td>
              <td>{request.reason}<div>Expires <Time value={request.expires_at} /></div></td>
              <td>{states[request.state]}{request.review_reason && <div>{request.review_reason}</div>}</td>
              <td>{occurrence.evidence_ids.map(evidence => <div key={evidence}><code>{evidence}</code></div>)}</td>
              <td><a href={link} onClick={event => {
                if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                event.preventDefault();
                onNavigate(link);
              }}>{reviewable ? "Review in Findings" : "Open finding occurrence"}</a></td>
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
