import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type { APIClient } from "../../../apps/web/api/client";
import { APIProvider } from "../../api/APIProvider";
import { GettingStarted } from "./GettingStarted";

const captureConsoleInteraction = vi.hoisted(() => vi.fn());
vi.mock("../../analytics/browser", async importOriginal => ({
  ...await importOriginal<typeof import("../../analytics/browser")>(), captureConsoleInteraction,
}));

const admin = { read: true, write: true };
const viewer = { read: true, write: false };
const hidden = { read: false, write: false };
const id = "pid_20000001-0000-4000-8000-000000000001";
const now = "2026-08-19T00:00:00Z";
const integration = { id, connector_key: "slack", name: "Engineering", configuration: { workspace_label: "Engineering" }, status: "active", created_at: now, updated_at: now };
const slackCatalogEntry = {
  key: "slack", provider: "Slack", category: "collaboration", auth_mode: "managed_oauth", description: "Authorize a workspace",
  data_types: ["workspace"], actions: ["read"], access_guidance: "Select your workspace", test_semantics: "Verify access",
  setup_schema: [{ key: "workspace_label", label: "Workspace", type: "string", required: true, description: "Workspace name" }],
};
const sensor = { id, name: "Cluster", kind: "tetragon", mode: "metadata_only", state: "active", version: 1, token_expires_at: "2026-10-19T00:00:00Z", last_heartbeat_at: now, created_at: now, updated_at: now };

function setup({ integrations = admin, sensors = admin, environmentVisible = true, rows = {}, unavailable = "" }: {
  integrations?: typeof admin; sensors?: typeof admin; environmentVisible?: boolean; rows?: Record<string, unknown[]>; unavailable?: string;
} = {}) {
  const navigate = vi.fn();
  const GET = vi.fn(async (path: string) => {
    if (path === unavailable) throw new Error("Offline");
    if (path === "/api/v1/integration-catalog") return { data: { items: rows[path] ?? [] }, response: new Response(null) };
    return { data: { items: rows[path] ?? [], page_info: { has_more: false, next_cursor: null } }, response: new Response(null) };
  });
  render(<APIProvider client={{ GET } as unknown as APIClient}><GettingStarted integrations={integrations} sensors={sensors} environmentVisible={environmentVisible} onNavigate={navigate} /></APIProvider>);
  return { GET, navigate };
}

describe("getting started in the active environment", () => {
  it("opens the catalog and sensor enrollment from an empty environment", async () => {
    captureConsoleInteraction.mockClear();
    const { navigate } = setup();
    fireEvent.click(await screen.findByRole("button", { name: "Connect an integration" }));
    fireEvent.click(await screen.findByRole("button", { name: "Enroll a sensor" }));
    expect(navigate.mock.calls).toEqual([["/connectors#add-source"], ["/integrations/sensors?enroll=1"]]);
    expect(captureConsoleInteraction.mock.calls).toEqual([
      ["onboarding_action", "integration_connect"], ["onboarding_action", "sensor_enroll"],
    ]);
  });
  it("continues configured sources without prompting to create duplicates", async () => {
    const { GET, navigate } = setup({ rows: { "/api/v1/integrations": [integration], "/api/v1/integration-catalog": [slackCatalogEntry], "/api/v1/sensors": [sensor] } });
    const integrations = screen.getByRole("button", { name: "View integrations" });
    const sensors = screen.getByRole("button", { name: "View sensors" });
    expect(integrations).toHaveClass("button--primary");
    expect(sensors).toHaveClass("button--primary");
    expect(screen.getByRole("heading", { name: "Check your data collection" })).toBeVisible();
    fireEvent.click(integrations);
    fireEvent.click(sensors);
    expect(navigate.mock.calls).toEqual([["/connectors"], ["/integrations/sensors"]]);
    await waitFor(() => expect(GET).toHaveBeenCalledTimes(6));
    await act(async () => { await Promise.all(GET.mock.results.map(result => result.value)); });
    expect(screen.getByRole("button", { name: "View integrations" })).toBe(integrations);
    expect(screen.getByRole("button", { name: "View sensors" })).toBe(sensors);
    expect(screen.getByRole("heading", { name: "Check your data collection" })).toBeVisible();
  });
  it("explains who can set up discovery to a reader and skips inaccessible source requests", async () => {
    const { GET } = setup({ integrations: viewer, sensors: hidden });
    expect(await screen.findByText(/Ask your administrator to connect a provider/)).toBeVisible();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(GET.mock.calls.map(([path]) => path)).not.toContain("/api/v1/sensors");
  });
  it("offers an enabled Nango source when the only saved record is native", async () => {
    const native = { ...integration, connector_key: "github", configuration: { authorization_mode: "github_app" } };
    setup({ rows: { "/api/v1/integrations": [native] } });
    expect(await screen.findByRole("button", { name: "Connect an integration" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "View integrations" })).not.toBeInTheDocument();
  });
  it("treats a saved provider disabled in Nango as unavailable for setup", async () => {
    setup({ rows: { "/api/v1/integrations": [integration] } });
    expect(await screen.findByRole("button", { name: "Connect an integration" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "View integrations" })).toBeNull();
  });
  it("reports a catalog failure separately from a confirmed empty catalog", async () => {
    setup({ rows: { "/api/v1/integrations": [integration] }, unavailable: "/api/v1/integration-catalog" });
    expect(await screen.findByRole("button", { name: "Retry integrations" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Connect an integration" })).toBeNull();
  });
  it("does not infer tenant emptiness from an incomplete inventory read", async () => {
    const { GET } = setup({ unavailable: "/api/v1/tools" });
    expect(await screen.findByRole("button", { name: "Retry setup status" })).toBeVisible();
    expect(screen.queryByRole("heading", { name: /Get started/ })).not.toBeInTheDocument();
    expect(GET.mock.calls.map(([path]) => path)).not.toContain("/api/v1/integrations");
  });
  it("opens the first captured inventory without asking to connect a duplicate source", async () => {
    const identity = {
      id, kind: "identity", name: "Deployment role", owner: "security", team: "platform", tags: [],
      evidence_id: id, confidence_basis_points: 9500, first_seen: now, last_seen: now, observed_at: now,
      fresh_until: "2026-08-19T01:00:00Z", freshness_state: "fresh", version: 1, provider: "aws",
      source_kind: "aws_role", discovery: { method: "provider_api", platform: "aws_role", signals: [] },
      management_state: "not_applicable", last_activity_at: null, activity_state: "not_applicable",
    };
    const { GET, navigate } = setup({ rows: { "/api/v1/identities": [identity] } });
    await waitFor(() => expect(GET).toHaveBeenCalledTimes(3));
    await act(async () => { await Promise.all(GET.mock.results.map(result => result.value)); });
    expect(GET.mock.calls.map(([path]) => path)).toEqual(["/api/v1/tools", "/api/v1/identities", "/api/v1/runtimes"]);
    expect(screen.getByRole("heading", { name: "Discovery has started" })).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "View identity" }));
    expect(navigate).toHaveBeenCalledWith(`/identities?inventory=${id}`);
    expect(screen.queryByRole("button", { name: "Connect an integration" })).not.toBeInTheDocument();
  });
  it("keeps an unavailable source distinct from a first-time enrollment", async () => {
    setup({ unavailable: "/api/v1/integrations" });
    expect(await screen.findByRole("button", { name: "Retry integrations" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Connect an integration" })).not.toBeInTheDocument();
    expect(await screen.findByRole("button", { name: "Enroll a sensor" })).toBeVisible();
  });
  it("keeps collection-restricted visibility scoped to the member", () => {
    const { GET } = setup({ environmentVisible: false });
    expect(screen.getByText(/can’t see any agents here/)).toBeVisible();
    expect(GET).not.toHaveBeenCalled();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
