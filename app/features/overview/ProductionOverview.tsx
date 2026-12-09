"use client";

import type { ReactNode } from "react";
import type { HomeSummary } from "../../../apps/web/api/generated";
import { useConsoleFeatureFlag } from "../../analytics/useConsoleFeatureFlag";
import type { QueryStatus } from "../../api/query";
import { useOptionalSession } from "../../auth/SessionProvider";
import { Button, Card, MetricGrid, PageHeader } from "../../components/ui";
import { GettingStarted } from "../onboarding/GettingStarted";
import { OverviewFindings } from "../risk/OverviewFindings";
import { LocalScanHelp } from "../tools/AddonReviews";
import "./production-overview.css";

function OverviewPage({ healthUnavailable = false, children }: { healthUnavailable?: boolean; children: ReactNode }) {
  return <div className="page production-overview">
    <PageHeader title="Security overview" description={healthUnavailable ? "Resources you can see in this environment." : "Agents, findings, and coverage."} />
    {children}
  </div>;
}

export function OverviewSkeleton() {
  return <OverviewPage><OverviewTotals pending /></OverviewPage>;
}

export function ProductionOverview({ summary, status, onRetry, onNavigate }: {
  summary?: HomeSummary;
  status: QueryStatus;
  onRetry(): void;
  onNavigate(path: string): void;
}) {
  const session = useOptionalSession();
  const setupEnabled = useConsoleFeatureFlag("console-overview-setup-guide", true);
  const canReadPaths = !session || session.hasCapability("attack-paths.read");
  const canReadWorkflows = !session || session.hasCapability("security-agents.read");
  const canReadSensors = !session || session.hasCapability("sensors.read");
  const integrations = { read: session?.hasCapability("integrations.read") === true, write: session?.hasCapability("integrations.write") === true };
  const sensors = { read: session?.hasCapability("sensors.read") === true, write: session?.hasCapability("sensors.write") === true };
  const pending = status === "loading" || status === "idle";
  const healthUnavailable = summary?.healthy === null;
  const noActivity = status === "success" && summary && [summary.agent_count, summary.high_risk_paths, summary.verified_changes, summary.blocked_changes,
    summary.pending_approvals, summary.needs_human_runs, summary.failed_runs, summary.inconclusive_runs,
    summary.recent_contained, summary.recent_remediated].every(count => count === 0);
  const showSetup = setupEnabled && (noActivity || (pending && (integrations.read || sensors.read)));
  if (status === "forbidden") return <OverviewPage><p role="alert">You don’t have access to this overview.</p></OverviewPage>;
  if (status === "error") return <OverviewPage><div className="overview-feedback" role="alert"><p>Couldn’t load the overview.</p><Button onClick={onRetry}>Retry overview</Button></div></OverviewPage>;
  if (!pending && !summary) return <OverviewPage><p role="status">No records in this environment.</p></OverviewPage>;

  return <OverviewPage healthUnavailable={healthUnavailable}>
    {status === "stale" && <div role="alert" className="form-error overview-feedback"><p>Showing earlier data.</p><Button onClick={onRetry}>Retry overview</Button></div>}
    <OverviewTotals summary={summary} pending={pending} canReadPaths={canReadPaths} onNavigate={onNavigate} />
    {showSetup && <GettingStarted pending={pending} environmentVisible={summary?.healthy != null} integrations={integrations} sensors={sensors} onNavigate={onNavigate} />}
    {session?.status === "authenticated" && session.hasCapability("findings.read") && <OverviewFindings scope={session} onNavigate={onNavigate} />}
    <LocalScanHelp onNavigate={onNavigate} />
    {healthUnavailable && <p role="status">Environment health unavailable</p>}
    {summary?.healthy === false && <div role="alert" className="form-error">Coverage is degraded</div>}
    {summary && <OverviewAttention summary={summary} canReadPaths={canReadPaths} canReadWorkflows={canReadWorkflows} canReadSensors={canReadSensors} onNavigate={onNavigate} />}
  </OverviewPage>;
}

function OverviewTotals({ summary, pending, canReadPaths, onNavigate }: {
  summary?: HomeSummary;
  pending: boolean;
  canReadPaths?: boolean;
  onNavigate?(path: string): void;
}) {
  return <section className="overview-counts" aria-label="Security totals" aria-busy={pending}>
    <MetricGrid metrics={[
      { label: "Agents", value: summary?.agent_count ?? "—", onClick: summary && onNavigate ? () => onNavigate("/discovery/assets") : undefined },
      { label: "High-risk paths", value: summary?.high_risk_paths ?? "—", tone: summary && summary.high_risk_paths > 0 ? "danger" : undefined, onClick: summary && canReadPaths && onNavigate ? () => onNavigate("/exposure/attack-paths") : undefined },
      { label: "Verified changes", value: summary?.verified_changes ?? "—" },
      { label: "Blocked changes", value: summary?.blocked_changes ?? "—" },
    ]} />
  </section>;
}

function OverviewAttention({ summary, canReadPaths, canReadWorkflows, canReadSensors, onNavigate }: {
  summary: HomeSummary;
  canReadPaths: boolean;
  canReadWorkflows: boolean;
  canReadSensors: boolean;
  onNavigate(path: string): void;
}) {
  const unfinishedRuns = summary.failed_runs + summary.inconclusive_runs;
  const needsAttention = (canReadPaths && summary.high_risk_paths > 0)
    || (canReadWorkflows && summary.pending_approvals + summary.needs_human_runs + unfinishedRuns > 0)
    || (canReadSensors && summary.healthy === false);
  if (!needsAttention) return null;

  return <Card title="Needs attention"><div className="review-summary">
    {canReadPaths && <button type="button" onClick={() => onNavigate("/exposure/attack-paths")}><span>Critical exposures</span><strong>{summary.high_risk_paths}</strong></button>}
    {canReadWorkflows && <>
      <button type="button" onClick={() => onNavigate("/protect/approvals")}><span>Pending approvals</span><strong>{summary.pending_approvals} · oldest {summary.oldest_approval_age_seconds}s</strong></button>
      <button type="button" onClick={() => onNavigate("/protect/security-agents")}><span>Needs human</span><strong>{summary.needs_human_runs}</strong></button>
      <button type="button" onClick={() => onNavigate("/protect/security-agents")}><span>Failed or inconclusive</span><strong>{unfinishedRuns}</strong></button>
    </>}
    {canReadSensors && summary.healthy !== null && <button type="button" onClick={() => onNavigate("/integrations/sensors")}><span>Sensor coverage</span><strong>{summary.healthy ? "Healthy" : "Degraded"}</strong></button>}
    {canReadWorkflows && <button type="button" onClick={() => onNavigate("/protect/security-agents")}><span>Recent containment</span><strong>{summary.recent_contained + summary.recent_remediated}</strong></button>}
  </div></Card>;
}
