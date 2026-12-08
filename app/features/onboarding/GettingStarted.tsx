"use client";

import { useCallback, type ReactNode } from "react";
import { Cable, RadioTower } from "lucide-react";
import { requireAPIData } from "../../../apps/web/api/client";
import { decodeInventoryPage, decodeSensorPage } from "../../../apps/web/api/decoders";
import { captureConsoleInteraction } from "../../analytics/browser";
import { createNangoIntegrationsAPI, manifestServes } from "../workflows/api";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery, type QueryState } from "../../api/query";
import { Button } from "../../components/ui";
import { addSourceLocation, enrollSensorLocation } from "../../domain/activity-links";
import "./getting-started.css";

type SourceAccess = { read: boolean; write: boolean };
const inventorySections = [
  { endpoint: "/api/v1/tools", label: "View tool", route: "/inventory/tools", action: "tool_open" },
  { endpoint: "/api/v1/identities", label: "View identity", route: "/identities", action: "identity_open" },
  { endpoint: "/api/v1/runtimes", label: "View runtime", route: "/inventory/runtimes", action: "runtime_open" },
] as const;
type Props = {
  pending?: boolean;
  environmentVisible: boolean;
  integrations: SourceAccess;
  sensors: SourceAccess;
  onNavigate(path: string): void;
};

export function GettingStarted({ pending = false, environmentVisible, integrations, sensors, onNavigate }: Props) {
  const { client } = useAPI();
  const loadInventory = useCallback(async (signal?: AbortSignal) => {
    const options = { params: { query: { limit: 1 } }, signal };
    const pages = await Promise.all(inventorySections.map(section => client.GET(section.endpoint, options)));
    return inventorySections.flatMap((section, index) => {
      const record = requireAPIData(pages[index], decodeInventoryPage).items[0];
      return record ? [{ label: section.label, route: `${section.route}?inventory=${record.id}`, action: section.action }] : [];
    });
  }, [client]);
  const inventory = useAPIQuery("home:other-inventory", loadInventory, environmentVisible);
  const inventoryEmpty = inventory.status === "empty";

  const loadIntegration = useCallback(async (signal?: AbortSignal) => {
    const api = createNangoIntegrationsAPI(client);
    const records = await api.listIntegrations(signal);
    if (!records.length) return false;
    const catalog = await api.listCatalog(signal);
    return records.some(record => catalog.some(manifest => manifestServes(manifest, record)));
  }, [client]);
  const loadSensor = useCallback(async (signal?: AbortSignal) => {
    const result = await client.GET("/api/v1/sensors", { params: { query: { limit: 1 } }, signal });
    return requireAPIData(result, decodeSensorPage).items.length > 0;
  }, [client]);
  const connections = useAPIQuery("home:integration-present", loadIntegration, integrations.read && inventoryEmpty, { clearOnReload: true });
  const enrollments = useAPIQuery("home:sensor-present", loadSensor, sensors.read && inventoryEmpty);

  if (!pending && (!environmentVisible || inventory.status === "forbidden")) return <p className="setup-note">You can’t see any agents here. Ask your administrator to check your access and data sources.</p>;
  if (inventory.status === "error" || inventory.status === "stale") return <div className="overview-feedback" role="status"><p>Couldn’t check discovery setup.</p><Button onClick={() => void inventory.retry()}>Retry setup status</Button></div>;
  if (inventory.status === "success" && inventory.data?.length) return <section className="setup-guide" aria-labelledby="discovery-results-title">
    <header><h2 id="discovery-results-title">Discovery has started</h2>
      <p>Open a resource to see where it came from and when it was last seen.</p></header>
    <div className="capture-guide-body"><div className="page-actions">
      {inventory.data.map(section => <Button key={section.route} onClick={() => {
        captureConsoleInteraction("onboarding_action", section.action);
        onNavigate(section.route);
      }}>{section.label}</Button>)}
    </div></div>
  </section>;
  const hasSources = connections.data === true || enrollments.data === true;
  const firstSetup = inventoryEmpty && !hasSources && (!integrations.read || connections.status === "success") && (!sensors.read || enrollments.status === "success");
  return <section className="setup-guide" aria-labelledby="setup-title">
    <header>
      <h2 id="setup-title">{firstSetup ? "Get started with discovery" : "Check your data collection"}</h2>
      <p>{firstSetup ? "Connect a provider to discover resources or install a sensor to see runtime activity." : "Review discovery syncs and sensor activity."}</p>
    </header>
    <div className="setup-options">
      <SetupSource title="Integrations" icon={<Cable aria-hidden="true" size={24} />} source="integrations" access={integrations} query={connections} onNavigate={onNavigate}
        view={{ description: "See connected providers and their latest discovery sync.", label: "View integrations", route: "/connectors", action: "integrations_open" }}
        setup={{ description: "Connect a provider to discover agents and other resources.", label: "Connect an integration", route: addSourceLocation, action: "integration_connect" }}
        help="Ask your administrator to connect a provider and run discovery." />
      <SetupSource title="Runtime sensors" icon={<RadioTower aria-hidden="true" size={24} />} source="sensors" access={sensors} query={enrollments} onNavigate={onNavigate}
        view={{ description: "Check sensor status and recent heartbeats.", label: "View sensors", route: "/integrations/sensors", action: "sensors_open" }}
        setup={{ description: "Install a sensor to see runtime activity.", label: "Enroll a sensor", route: enrollSensorLocation, action: "sensor_enroll" }}
        help="Ask your administrator to enroll a sensor to see runtime activity." />
    </div>
  </section>;
}

type SourceAction = { description: string; label: string; route: string; action: string };

function SetupSource({ title, icon, source, access, query, view, setup, help, onNavigate }: {
  title: string;
  icon: ReactNode;
  source: string;
  access: SourceAccess;
  query: QueryState<boolean>;
  view: SourceAction;
  setup: SourceAction;
  help: string;
  onNavigate(path: string): void;
}) {
  const failed = access.read && (query.status === "forbidden" || query.status === "error" || query.status === "stale");
  const confirmedEmpty = query.status === "success" && query.data === false;
  const action = access.read && !failed && (!confirmedEmpty || access.write) ? (confirmedEmpty ? setup : view) : null;
  return <article>
    {icon}<h3>{title}</h3>
    {failed ? <p role="status">Couldn’t check {source}.</p> : <p>{action?.description ?? help}</p>}
    {failed && <Button onClick={() => void query.retry()}>Retry {source}</Button>}
    {action && <Button variant="primary" onClick={() => {
      captureConsoleInteraction("onboarding_action", action.action);
      onNavigate(action.route);
    }}>{action.label}</Button>}
  </article>;
}
