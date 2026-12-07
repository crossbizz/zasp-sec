"use client";

import { useId } from "react";
import { Boxes, Cable, Container, GitBranch, KeyRound, ListChecks, Network, Wrench } from "lucide-react";
import { captureConsoleInteraction } from "../../analytics/browser";
import { useOptionalSession } from "../../auth/SessionProvider";
import { Button } from "../../components/ui";
import "./getting-started.css";

const destinations = {
  integrations: { capability: "integrations.read", path: "/connectors", label: "Open integrations", action: "integrations_open" },
  sensors: { capability: "sensors.read", path: "/integrations/sensors", label: "Open runtime sensors", action: "sensors_open" },
  agents: { capability: "inventory.read", path: "/discovery/assets", label: "View discovered agents", action: "agent_open" },
  findings: { capability: "findings.read", path: "/violations", label: "Review findings", action: "findings_open" },
} as const;

type Guide = {
  icon: typeof Boxes;
  title: string;
  description: string;
  check: string;
  destinations: readonly (keyof typeof destinations)[];
};

const guides = {
  agents: {
    icon: Boxes, title: "Discover your first agent",
    description: "No records in this scope. In Integrations, choose a source for the platform where your agents run, authorize read access, and run a discovery sync.",
    check: "When the sync finishes, return here to see the agents it found in this environment.",
    destinations: ["integrations"],
  },
  identities: {
    icon: KeyRound, title: "Discover identities",
    description: "Choose an integration that reports service accounts or other workload identities. Check its read permissions, then run a discovery sync.",
    check: "After the sync, open a discovered identity here to inspect its source and when it was observed.",
    destinations: ["integrations"],
  },
  runtimes: {
    icon: Container, title: "Discover runtimes",
    description: "Sync an integration that inventories the workloads where your agents run. For activity from those workloads, enroll a runtime sensor.",
    check: "Check the integration’s latest sync for inventory. For sensor coverage, check the first heartbeat and incoming event rate in Sensors.",
    destinations: ["integrations", "sensors"],
  },
  tools: {
    icon: Wrench, title: "Discover your first tool",
    description: "In Integrations, choose a source that reports tools available to your agents. Authorize it and sync its inventory.",
    check: "Open a discovered tool here to inspect its source and last observation.",
    destinations: ["integrations"],
  },
  mcp: {
    icon: Cable, title: "Discover your first MCP server",
    description: "Open an integration that can read your MCP server configuration or gateway inventory. Check its permissions and run a discovery sync.",
    check: "After the source reports a server, look for its name, discovery source, and reported tools in this table.",
    destinations: ["integrations"],
  },
  findings: {
    icon: ListChecks, title: "Start collecting finding evidence",
    description: "Check that an integration has completed discovery or that a runtime sensor is receiving events in this environment.",
    check: "Findings appear when collected evidence meets a detection rule. A healthy source can have zero findings.",
    destinations: ["integrations", "sensors"],
  },
  paths: {
    icon: Network, title: "Map relationships for attack paths",
    description: "Sync a source that reports agents and their access. Open a discovered agent to check which identities, tools, and resources are linked to it.",
    check: "A path appears when the collected relationships support a route from exposure to impact. An empty list alone doesn’t establish coverage.",
    destinations: ["integrations", "agents"],
  },
  lab: {
    icon: GitBranch, title: "Review evidence for Attack Lab",
    description: "This page holds verification results for eligible failed Red Team runs in this environment.",
    check: "You can review existing findings and their source evidence while there are no verification results to inspect here.",
    destinations: ["findings"],
  },
} satisfies Record<string, Guide>;

export function CaptureGettingStarted({ kind, onNavigate }: {
  kind: keyof typeof guides;
  onNavigate?: (path: string) => void;
}) {
  const heading = useId();
  const session = useOptionalSession();
  const guide = guides[kind];
  const actions = guide.destinations.map(key => destinations[key]).filter(action => session?.hasCapability(action.capability));
  const sources = guide.destinations.filter(key => key === "integrations" || key === "sensors");
  const readOnlySources = sources.length > 0 && !sources.some(key =>
    session?.hasCapability(destinations[key].capability) && session.hasCapability(`${key}.write`));
  const Icon = guide.icon;
  return <section className="setup-guide capture-guide" aria-labelledby={heading}>
    <header>
      <Icon size={24} aria-hidden="true" />
      <h2 id={heading}>{guide.title}</h2>
    </header>
    <div className="capture-guide-body">
      <p>{guide.description}</p>
      <p>{guide.check}</p>
      {readOnlySources && <p>Ask your environment administrator to connect or update a data source for this environment.</p>}
      {actions.length > 0 && onNavigate ? <div className="page-actions">
        {actions.map(action => <Button key={action.path} variant="primary" onClick={() => {
          captureConsoleInteraction("onboarding_action", action.action);
          onNavigate(action.path);
        }}>{action.label}</Button>)}
      </div> : kind === "lab" && <p>Ask a teammate with access to findings to review the available evidence.</p>}
    </div>
  </section>;
}
