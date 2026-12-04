"use client";

import { useCallback, useMemo } from "react";

import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Button, Card, MetricGrid } from "../../components/ui";
import { activityLink, findingQueueLink, type ActivityScope } from "../../domain/activity-links";
import { createProductionRiskAPI } from "./api";

export function OverviewFindings({ scope, onNavigate }: { scope: ActivityScope; onNavigate(path: string): void }) {
  const { client } = useAPI();
  const read = useMemo(() => createProductionRiskAPI(client).listFindingQueue, [client]);
  const load = useCallback(async (signal?: AbortSignal) => {
    if (!read) throw new Error("Finding queue unavailable");
    return read({ view: "refined" }, undefined, signal, 1);
  }, [read]);
  const query = useAPIQuery("risk:findings", load, Boolean(read), { clearOnReload: true });
  if (query.status === "forbidden" || query.status === "idle") return null;
  if (query.status === "error") return <Card title="Finding groups"><p>Current findings coverage is unavailable.</p><Button onClick={() => void query.retry()}>Retry findings</Button></Card>;
  if (!query.data) return <Card title="Finding groups"><p role="status">Loading authorized finding counts…</p></Card>;
  const { summary, items } = query.data;
  const finding = items[0];
  return <section aria-label="Finding groups">
    <MetricGrid columns={3} metrics={[
      { label: "Actionable groups", value: summary.prioritized_groups, onClick: () => onNavigate(findingQueueLink("prioritized", scope)) },
      { label: "Open groups", value: summary.open_groups, onClick: () => onNavigate(findingQueueLink("open", scope)) },
      { label: "Awaiting context", value: summary.awaiting_context_groups, onClick: () => onNavigate(findingQueueLink("awaiting_context", scope)) },
    ]} />
    {finding && <Card title="Finding evidence">
      <p>{finding.refinement.reason}</p>
      <Button onClick={() => onNavigate(activityLink({ kind: "finding", id: finding.id }, scope))}>Open {finding.title}</Button>
    </Card>}
  </section>;
}
