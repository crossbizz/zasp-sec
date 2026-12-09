"use client";

import { useCallback, type ReactNode } from "react";
import { requireAPIData } from "../../../apps/web/api/client";
import { decodeOrganizationPlan } from "../../../apps/web/api/decoders";
import type { OrganizationPlan, OrganizationPlanCapabilities, PlanCapability } from "../../../apps/web/api/generated";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery, type QueryState } from "../../api/query";
import { Badge, Button, Card, LoadingState, PageHeader } from "../../components/ui";
import { Time } from "../../components/time";
import { planPath, samplePath } from "../../domain/production-routes";
import { discoveryConnectionCapacityHelp } from "./organization-plan-errors";

export const organizationPlanQuery = "identity:organization-plan";

const tiers = { free: "Free", startup: "Startup", enterprise: "Enterprise" };
const capabilityLabels: Record<keyof OrganizationPlanCapabilities, string> = {
  discovery: "Hosted discovery",
  posture: "Live inventory and posture",
  outbound_invitations: "Outbound invitations",
  corporate_sso: "Corporate single sign-on",
  generated_evidence_packs: "Generated evidence packs",
  framework_views: "Framework views",
  audit_views: "Audit views",
  managed_endpoints: "Managed endpoints",
  hosted_runtime: "Hosted runtime enforcement",
  scheduled_testing: "Scheduled testing",
  hosted_code_assessment: "Hosted code assessment",
};
const disabledReasons: Record<Extract<PlanCapability, { enabled: false }>["reason"], string> = {
  plan_required: "Requires a different plan",
  scope_not_configured: "Requires a qualified scope",
  release_unavailable: "Unavailable in this release",
};

export function useOrganizationPlan(organizationID: string | undefined, enabled: boolean): QueryState<OrganizationPlan> {
  const { client } = useAPI();
  const read = useCallback(async (signal?: AbortSignal) => {
    if (!organizationID) throw new Error("Organization scope unavailable");
    return requireAPIData(await client.GET("/api/v1/organization/plan", { cache: "no-store", signal }), (value) => decodeOrganizationPlan(value, organizationID));
  }, [client, organizationID]);
  return useAPIQuery(organizationPlanQuery, read, enabled && Boolean(organizationID));
}

export function planConnectionUsage(plan: OrganizationPlan) {
  return plan.usage.active_connections + plan.usage.reserved_connections;
}

export function OrganizationPlanView({ plan, canReadConnections = false, salesURL, navigate }: {
  plan: QueryState<OrganizationPlan>;
  canReadConnections?: boolean;
  salesURL?: string;
  navigate?: (path: string) => void;
}) {
  const current = plan.data;
  return <div className="page organization-plan">
    <PageHeader title="Plan & usage" description="Limits and usage across this organization." />
    {plan.status === "forbidden" ? <p role="alert">You no longer have access to this organization’s plan.</p> :
      plan.status === "loading" || plan.status === "idle" ? <LoadingState label="Loading organization plan…" /> :
      current ? <>
        {plan.status === "stale" && <p role="alert">Plan usage could not be refreshed. <Button onClick={() => void plan.retry()}>Retry</Button></p>}
        <PlanSummary plan={current} canReadConnections={canReadConnections} navigate={navigate} />
        <Card title="Capabilities">
          <ul className="plan-capabilities">{(Object.keys(capabilityLabels) as (keyof OrganizationPlanCapabilities)[]).map((key) => {
            const capability = current.capabilities[key];
            return <li key={key}><strong>{capabilityLabels[key]}</strong><span>{capability.enabled ? "Included" : disabledReasons[capability.reason]}</span></li>;
          })}</ul>
        </Card>
        <Card title="Contact sales">
          <p>Talk with Zasp about a paid plan or a change to your agreement.</p>
          {salesURL ? <a href={salesURL}>Contact sales</a> : <p>Contact your Zasp representative for help.</p>}
        </Card>
      </> : <div role="alert"><p>Plan information could not be loaded.</p><Button onClick={() => void plan.retry()}>Retry</Button></div>}
  </div>;
}

function PlanSummary({ plan, canReadConnections, navigate }: { plan: OrganizationPlan; canReadConnections: boolean; navigate?: (path: string) => void }) {
  const { limits, usage, status, tier } = plan;
  const count = planConnectionUsage(plan);
  const legacy = status === "legacy";
  const hasCap = !legacy && limits.discovery_connections > 0;
  const full = hasCap && count >= limits.discovery_connections;
  const name = legacy ? "Existing agreement" : tier ? tiers[tier] : "Plan unavailable";
  const interval = limits.sync_interval_seconds;
  const scale = interval % 3600 === 0 ? 3600 : interval % 60 === 0 ? 60 : 1;
  const unit = scale === 3600 ? "hour" : scale === 60 ? "minute" : "second";
  const intervalText = new Intl.NumberFormat(undefined, { style: "unit", unitDisplay: "long", unit }).format(interval / scale);
  return <>
    <Card title={name} action={status === "active" ? <Badge tone="success">Active</Badge> : undefined}>
      {status === "missing" && <p role="alert">Contact your administrator to restore the organization’s plan.</p>}
      {status === "expired" && <><p><strong>Contract expired</strong></p><p>History and cleanup remain available to authorized members.</p></>}
      {legacy && <p>Your existing agreement determines your organization’s access.</p>}
      {(plan.starts_at || plan.ends_at) && <dl className="plan-usage">
        {plan.starts_at && <div><dt>Starts</dt><dd><Time value={plan.starts_at} /></dd></div>}
        {plan.ends_at && <div><dt>Ends</dt><dd><Time value={plan.ends_at} /></dd></div>}
      </dl>}
    </Card>
    {status !== "missing" && <Card title="Organization usage">
      <dl className="plan-usage">
        <div><dt>Discovery connections</dt><dd>{legacy ? `${count} connections used` : `${count} of ${limits.discovery_connections} connections used`}</dd><dd className="muted">{usage.active_connections} active · {usage.reserved_connections} reserved</dd></div>
        <div><dt>Workspaces</dt><dd>{legacy ? usage.workspaces : `${usage.workspaces} of ${limits.workspaces}`}</dd></div>
        <div><dt>Environments</dt><dd>{legacy ? usage.environments : `${usage.environments} of ${limits.environments}`}</dd></div>
        <div><dt>Full sync allowance</dt><dd>{legacy ? "Existing agreement" : interval > 0 ? `Every ${intervalText} per source` : "Unavailable"}</dd></div>
        <div><dt>Sync history</dt><dd>{legacy ? "Existing agreement" : limits.sync_history_days > 0 ? `${limits.sync_history_days} days` : "Unavailable"}</dd></div>
      </dl>
      {full && <p>Connection capacity reached. {discoveryConnectionCapacityHelp}</p>}
      {tier === "free" && <p>Free includes local scanning and sample data. A paid plan is required to connect customer data.</p>}
      {canReadConnections && (count > 0 || plan.capabilities.discovery.enabled) && <p><PlanNavigationLink path="/connectors" navigate={navigate}>Manage connections</PlanNavigationLink></p>}
    </Card>}
  </>;
}

function PlanNavigationLink({ path, navigate, children }: { path: string; navigate?: (path: string) => void; children: ReactNode }) {
  return <a href={path} onClick={(event) => {
    if (!navigate || event.defaultPrevented || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
    event.preventDefault();
    navigate(path);
  }}>{children}</a>;
}

export function FreeOrganizationHome({ navigate }: { navigate: (path: string) => void }) {
  return <div className="page organization-plan">
    <PageHeader title="Your Free organization" description="Scan a project on your device or follow an example with fictional data." />
    <Card title="Get started">
      <ul className="plan-home-actions">
        <li><a href="#run-local-scan">Run a local scan</a></li>
        <li><PlanNavigationLink path={samplePath} navigate={navigate}>Explore sample data</PlanNavigationLink></li>
        <li><PlanNavigationLink path={planPath} navigate={navigate}>Plan &amp; usage</PlanNavigationLink></li>
      </ul>
    </Card>
    <Card id="run-local-scan" title="Run a local scan">
      <p>Build the CLI from the Zasp repository with Go 1.26. From your project, run the local scan against a skill directory.</p>
      <pre><code>{"go build -C cmd/zaspctl -o /tmp/zaspctl .\n/tmp/zaspctl addons scan /path/to/skill --local --report-html ./scan.html"}</code></pre>
      <p>Open the report on your device. <a href="https://github.com/crossbizz/zasp-sec/blob/main/docs/getting-started/local-skill-scan.md#build-and-run">Read the CLI instructions</a></p>
    </Card>
  </div>;
}

export function OrganizationSampleView({ navigate }: { navigate: (path: string) => void }) {
  return <div className="page organization-plan">
    <PageHeader title="Sample data" description="A read-only walkthrough using fictional agents and findings." />
    <Card title="Ticket helper">
      <p>This example agent creates support tickets for a fictional team.</p>
      <dl className="plan-usage"><div><dt>Owner</dt><dd>Sample Support Team</dd></div><div><dt>Source</dt><dd>Synthetic repository</dd></div><div><dt>Finding</dt><dd>Broad credential access</dd></div></dl>
      <p>Review the owner and narrow the credential to the ticket queue the helper uses.</p>
    </Card>
    <p><PlanNavigationLink path="/" navigate={navigate}>Return to Overview</PlanNavigationLink></p>
  </div>;
}
