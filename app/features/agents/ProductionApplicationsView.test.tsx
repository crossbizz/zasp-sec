import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { createAPIClient } from "../../../apps/web/api/client";
import { APIProvider } from "../../api/APIProvider";
import { activityLink, findingApplicationLink, repositoryInventoryPath } from "../../domain/activity-links";
import { ProductionApplicationsView } from "./ProductionApplicationsView";

const id = (n: number) => `pid_20000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const scope = { organizationID: id(1), workspaceID: id(2), environmentID: id(3) };
const at = "2026-12-02T00:00:00Z";
const application = { id: id(10), owner: "Support Platform", name: "Support Assistant", version: 1, updated_at: at, asset_count: 1 };
const member = { id: id(11), kind: "repository", name: "northstar/support-api", evidence_id: id(12), observed_at: at };
const otherApplication = { ...application, id: id(15), owner: "", name: "CI-only application", asset_count: 0 };

function fixture() {
  const fetch = vi.fn(async (request: Request) => {
    const { pathname } = new URL(request.url);
    if (pathname === "/api/v1/applications") return json({ items: [application, otherApplication], page_info: { has_more: false, next_cursor: null } });
    if (pathname === `/api/v1/applications/${application.id}`) return json({ application, members: [member], complete: true });
    if (pathname === `/api/v1/applications/${otherApplication.id}`) return json({ application: otherApplication, members: [], complete: true });
    return json({ code: "not_found", message: "Resource not found", retryable: false, correlation_id: id(30) }, 404);
  });
  const client = createAPIClient({ fetch, generateCorrelationID: () => id(30) });
  const navigate = vi.fn();
  const view = (selectedID?: string, canReadFindings = true) => <APIProvider client={client}>
    <ProductionApplicationsView scope={scope} selectedID={selectedID} canReadFindings={canReadFindings} onNavigate={navigate} />
  </APIProvider>;
  return { fetch, navigate, view };
}

function json(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
}

describe("production application inventory", () => {
  it("T-G03-a opens the stable application, an authorized repository and the scoped findings queue", async () => {
    const user = userEvent.setup();
    const { view, navigate } = fixture();
    const rendered = render(view());
    await user.click(await screen.findByRole("button", { name: application.name }));
    expect(navigate).toHaveBeenCalledWith(activityLink({ kind: "application", id: application.id }, scope));
    rendered.rerender(view(application.id));
    const drawer = await screen.findByRole("dialog", { name: application.name });
    expect(within(drawer).getByText(application.owner)).toBeVisible();
    expect(within(drawer).getByText(member.evidence_id)).toBeVisible();
    await user.click(within(drawer).getByRole("button", { name: member.name }));
    expect(navigate).toHaveBeenCalledWith(`${repositoryInventoryPath}?inventory=${member.id}`);
    await user.click(within(drawer).getByRole("button", { name: "Open application findings" }));
    expect(navigate).toHaveBeenCalledWith(findingApplicationLink(application.id, scope));
  });

  it("shows an authorized CI-only application without inventing an inventory asset", async () => {
    const { view, fetch } = fixture();
    render(view(otherApplication.id));
    const drawer = await screen.findByRole("dialog", { name: otherApplication.name });
    expect(within(drawer).getByText("Unassigned")).toBeVisible();
    expect(within(drawer).getByText("No linked inventory assets are visible in this scope.")).toBeVisible();
    expect(within(drawer).getByRole("button", { name: "Open application findings" })).toBeVisible();
    expect(fetch.mock.calls.map(([request]) => new URL(request.url).pathname)).toEqual([`/api/v1/applications/${otherApplication.id}`]);
  });

  it("T-F09 opens exact authorized records only and clears the prior application's data after denial", async () => {
    const { view, fetch } = fixture();
    const rendered = render(view(application.id, false));
    expect(await screen.findByRole("dialog", { name: application.name })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Open application findings" })).toBeNull();
    rendered.rerender(view(id(20), false));
    expect(await screen.findByRole("alert")).toHaveTextContent("The application is unavailable");
    expect(screen.queryByText(application.owner)).toBeNull();
    expect(screen.queryByText(member.name)).toBeNull();
    expect(fetch.mock.calls.every(([request]) => request.method === "GET")).toBe(true);
  });
});
