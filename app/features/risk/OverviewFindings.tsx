"use client";

import { useCallback, useMemo } from "react";

import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { Button, Card, MetricGrid } from "../../components/ui";
import { activityLink, findingQueueLink, type ActivityScope } from "../../domain/activity-links";
import { createProductionRiskAPI } from "./api";

const findingCounts = [
  { label: "Actionable groups", count: "prioritized_groups", queue: "prioritized" },
  { label: "Open groups", count: "open_groups", queue: "open" },
  { label: "Awaiting context", count: "awaiting_context_groups", queue: "awaiting_context" },
] as const;

export function OverviewFindings({ scope, onNavigate }: { scope: ActivityScope; onNavigate(path: string): void }) {
  const { client } = useAPI();
  const read = useMemo(() => createProductionRiskAPI(client).listFindingQueue, [client]);
  const load = useCallback(async (signal?: AbortSignal) => {
    if (!read) throw new Error("Finding queue unavailable");
    return read({ view: "refined" }, undefined, signal, 1);
  }, [read]);
  const query = useAPIQuery("risk:findings", load, Boolean(read), { clearOnReload: true });
  if (query.status === "forbidden" || query.status === "idle") return null;
  const summary = query.data?.summary;
  const finding = query.data?.items[0];
  return <section className="overview-counts" aria-label="Finding groups" aria-busy={query.status === "loading"}>
    <MetricGrid columns={3} metrics={findingCounts.map(({ label, count, queue }) => ({
      label, value: summary?.[count] ?? "—", onClick: summary ? () => onNavigate(findingQueueLink(queue, scope)) : undefined,
    }))} />
    {query.status === "error" && <Card title="Finding groups" className="overview-finding-card"><div className="overview-feedback" role="alert">
      <p>Couldn’t load finding counts.</p><Button onClick={() => void query.retry()}>Retry findings</Button>
    </div></Card>}
    {finding && <Card title="Finding evidence" className="overview-finding-card">
      <p>{finding.refinement.reason}</p>
      <Button onClick={() => onNavigate(activityLink({ kind: "finding", id: finding.id }, scope))}>Open {finding.title}</Button>
    </Card>}
  </section>;
}
