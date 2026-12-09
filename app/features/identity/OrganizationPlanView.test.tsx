import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { createAPIClient } from "../../../apps/web/api/client";
import { APIProvider, useAPI } from "../../api/APIProvider";
import { OrganizationPlanView, useOrganizationPlan } from "./OrganizationPlanView";

const startup = "pid_71000000-0000-4000-8000-000000000001";
const enterprise = "pid_71000000-0000-4000-8000-000000000002";
const scope = (organization: string) => [organization, startup, enterprise].join("/");
const fixtures = (organization: string) => {
  const isEnterprise = organization === enterprise;
  const caps = { enabled: true };
  const qualified = { enabled: false, reason: "scope_not_configured" };
  return {
    organization_id: organization,
    tier: isEnterprise ? "enterprise" : "startup",
    status: "active",
    starts_at: "2026-12-01T00:00:00Z",
    ends_at: "2027-12-01T00:00:00Z",
    usage: { active_connections: 4, reserved_connections: 1, workspaces: 1, environments: 3 },
    limits: { discovery_connections: isEnterprise ? 20 : 5, workspaces: isEnterprise ? 3 : 1, environments: isEnterprise ? 9 : 3, sync_interval_seconds: 86400, sync_history_days: isEnterprise ? 90 : 30 },
    capabilities: {
      discovery: caps, posture: caps, outbound_invitations: caps,
      corporate_sso: { enabled: false, reason: "release_unavailable" },
      generated_evidence_packs: isEnterprise ? caps : { enabled: false, reason: "plan_required" },
      framework_views: caps, audit_views: caps, managed_endpoints: qualified,
      hosted_runtime: qualified, scheduled_testing: qualified, hosted_code_assessment: qualified,
    },
  };
};
const response = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });

function View({ organization = startup }: { organization?: string }) {
  const plan = useOrganizationPlan(organization, true);
  const { setQueryScope, suspendQueryCache } = useAPI();
  return <>
    <button onClick={suspendQueryCache}>Suspend</button>
    <button onClick={() => setQueryScope(scope(enterprise))}>Select Enterprise</button>
    <OrganizationPlanView plan={plan} canReadConnections />
  </>;
}

describe("Plan & usage", () => {
  it("includes pending reservations at capacity and links to existing cleanup", async () => {
    const fetch = vi.fn(async () => response(fixtures(startup)));
    render(<APIProvider client={createAPIClient({ fetch })}><View /></APIProvider>);
    expect(await screen.findByText("5 of 5 connections used")).toBeVisible();
    expect(screen.getByText("4 active · 1 reserved")).toBeVisible();
    expect(screen.getByText("Connection capacity reached. Cancel an unused setup or delete an integration you no longer need to free a slot.")).toBeVisible();
    expect(screen.getByRole("link", { name: "Manage connections" })).toHaveAttribute("href", "/connectors");
    expect(screen.getByText("Every 24 hours per source")).toBeVisible();
    expect(screen.getByText("30 days")).toBeVisible();
  });

  it("discards a delayed plan from the previous scope and never requests that tenant by query", async () => {
    let release!: (value: Response) => void;
    const delayed = new Promise<Response>((resolve) => { release = resolve; });
    const fetch = vi.fn().mockImplementationOnce(() => delayed).mockImplementation(() => Promise.resolve(response(fixtures(enterprise))));
    const client = createAPIClient({ fetch });
    const ui = render(<APIProvider client={client}><View /></APIProvider>);
    await waitFor(() => expect(fetch).toHaveBeenCalledTimes(1));
    fireEvent.click(screen.getByRole("button", { name: "Suspend" }));
    ui.rerender(<APIProvider client={client}><View organization={enterprise} /></APIProvider>);
    expect(screen.queryByText("Startup")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Select Enterprise" }));
    expect(await screen.findByText("Enterprise")).toBeVisible();
    await act(() => release(response(fixtures(startup))));
    expect(screen.queryByText("Startup")).toBeNull();
    expect(screen.getByText("5 of 20 connections used")).toBeVisible();
    for (const [request] of fetch.mock.calls as [Request][]) {
      expect(new URL(request.url).pathname).toBe("/api/v1/organization/plan");
      expect(new URL(request.url).search).toBe("");
    }
  });

  it("shows recoverable plan errors and historical access on contract expiry", async () => {
    const fetch = vi.fn()
      .mockResolvedValueOnce(response({ code: "provider_unavailable", message: "provider", retryable: true, correlation_id: startup }, 503))
      .mockResolvedValueOnce(response({ ...fixtures(startup), status: "expired" }));
    render(<APIProvider client={createAPIClient({ fetch })}><View /></APIProvider>);
    expect(await screen.findByRole("alert")).toHaveTextContent("Plan information could not be loaded");
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByText("Contract expired")).toBeVisible();
    expect(screen.getByText(/History and cleanup remain available/i)).toBeVisible();
  });
});
