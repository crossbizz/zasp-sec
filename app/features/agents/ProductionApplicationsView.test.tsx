import { render, screen, waitFor, within } from "@testing-library/react";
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

function fixture(applications = [application, otherApplication]) {
  const fetch = vi.fn(async (request: Request) => {
    const { pathname } = new URL(request.url);
    if (pathname === "/api/v1/applications") return json({ items: applications, page_info: { has_more: false, next_cursor: null } });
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
  it("returns to the filtered application list and restores focus when closing details", async () => {
    const applications = [application, ...Array.from({ length: 8 }, (_, index) => ({
      ...otherApplication, id: id(15 + index), name: `Application ${index + 1}`,
    }))];
    const { fetch, view, navigate } = fixture(applications);
    const rendered = render(view());
    const user = userEvent.setup();
    const filter = await screen.findByRole("searchbox", { name: "Filter applications" });
    await user.type(filter, "Support");
    const row = screen.getByRole("button", { name: application.name });
    await user.click(row);
    rendered.rerender(view(application.id));
    expect(await screen.findByRole("dialog", { name: application.name })).toBeVisible();
    await user.keyboard("{Escape}");
    expect(navigate).toHaveBeenLastCalledWith("/inventory/applications");
    rendered.rerender(view());
    await waitFor(() => expect(row).toHaveFocus());
    expect(filter).toHaveValue("Support");
    expect(screen.getByRole("button", { name: application.name })).toBe(row);
    expect(screen.queryByRole("button", { name: "Application 1" })).toBeNull();
    expect(fetch.mock.calls.map(([request]) => new URL(request.url).pathname)).toEqual([
      "/api/v1/applications", `/api/v1/applications/${application.id}`,
    ]);
  });

  it("T-G03-a opens the stable application, an authorized repository and the scoped findings queue", async () => {
    const user = userEvent.setup();
    const { view, navigate } = fixture();
    const rendered = render(view());
    await user.click(await screen.findByRole("button", { name: application.name }));
    expect(navigate).toHaveBeenCalledWith(activityLink({ kind: "application", id: application.id }, scope));
    rendered.rerender(view(application.id));
    const drawer = await screen.findByRole("dialog", { name: application.name });
    expect(within(drawer).getByText(application.owner)).toBeVisible();
    await user.click(within(drawer).getByRole("tab", { name: "Assets" }));
    await user.click(within(drawer).getByText("View evidence"));
    expect(within(drawer).getByText(member.evidence_id)).toBeVisible();
    await user.click(within(drawer).getByRole("button", { name: member.name }));
    expect(navigate).toHaveBeenCalledWith(`${repositoryInventoryPath}?inventory=${member.id}`);
    await user.click(within(drawer).getByRole("button", { name: "Open application findings" }));
    expect(navigate).toHaveBeenCalledWith(findingApplicationLink(application.id, scope));
  });

  it("T-G03-a opens one shared image identity through current asset authorization in both applications", async () => {
    const user = userEvent.setup();
    const image = { ...member, id: id(21), kind: "image", name: "support-api:12" };
    const appOne = { ...application, asset_count: 2 };
    const appTwo = { ...otherApplication, name: "Billing Worker", asset_count: 2 };
    const secondRepository = { ...member, id: id(22), name: "northstar/billing-api" };
    const freshUntil = "2026-12-03T00:00:00Z";
    const summary = {
      id: image.id, name: image.name, kind: "asset", owner: "Image Maintainers", team: "Build Platform", tags: [], evidence_id: image.evidence_id,
      confidence_basis_points: 9500, first_seen: at, last_seen: at, observed_at: at, fresh_until: freshUntil, freshness_state: "fresh",
      version: 1, provider: "aws", source_kind: "aws_ecr_image", discovery: { method: "provider_api", platform: "aws_ecr", signals: [] },
      management_state: "not_applicable", last_activity_at: null, activity_state: "not_applicable",
    };
    const asset = {
      summary,
      sources: [{ integration_id: id(24), provider: "aws", source: "aws", source_identifier: `sha256:${"b".repeat(64)}`,
        snapshot_id: id(25), generation: 1, evidence_id: image.evidence_id, confidence_basis_points: 9500, observed_at: at,
        fresh_until: freshUntil, projection_version: 1, winning: true }],
      evidence: [{ id: image.evidence_id, checksum: `sha256:${"a".repeat(64)}`, media_type: "application/json", schema_version: "raw_v1",
        parser_version: "parser_v1", tool_version: "tool_v1", collected_at: at, size_bytes: 128 }],
    };
    let assetRead = 0;
    const fetch = vi.fn(async (request: Request) => {
      const { pathname } = new URL(request.url);
      if (pathname === `/api/v1/applications/${appOne.id}`) return json({ application: appOne, members: [member, image], complete: true });
      if (pathname === `/api/v1/applications/${appTwo.id}`) return json({ application: appTwo, members: [image, secondRepository], complete: true });
      if (pathname === `/api/v1/assets/${image.id}`) {
        assetRead += 1;
        if (assetRead === 1) return json(asset);
        if (assetRead === 2) return json({ code: "authorization_rejected", message: "Forbidden", retryable: false, correlation_id: id(30) }, 403);
        return json({ ...asset, summary: { ...summary, id: id(23), owner: "Unrelated asset owner" } });
      }
      throw new Error(`Unexpected path ${pathname}`);
    });
    const client = createAPIClient({ fetch, generateCorrelationID: () => id(30) });
    const view = (selectedID: string) => <APIProvider client={client}>
      <ProductionApplicationsView scope={scope} selectedID={selectedID} canReadFindings onNavigate={vi.fn()} />
    </APIProvider>;
    const rendered = render(view(appOne.id));
    let drawer = await screen.findByRole("dialog", { name: appOne.name });
    await user.click(within(drawer).getByRole("tab", { name: "Assets" }));
    expect(within(drawer).getByRole("button", { name: member.name })).toBeVisible();
    const imageButton = within(drawer).getByRole("button", { name: image.name });
    await user.click(imageButton);
    expect(await within(drawer).findByText(summary.owner)).toBeVisible();
    expect(within(drawer).getByText(image.id)).toBeVisible();
    await user.click(within(drawer).getByRole("button", { name: "Close asset details" }));
    expect(imageButton).toHaveFocus();

    rendered.rerender(view(appTwo.id));
    drawer = await screen.findByRole("dialog", { name: appTwo.name });
    await user.click(within(drawer).getByRole("tab", { name: "Assets" }));
    expect(within(drawer).getByRole("button", { name: secondRepository.name })).toBeVisible();
    await user.click(within(drawer).getByRole("button", { name: image.name }));
    expect(await within(drawer).findByRole("alert")).toHaveTextContent("Asset details could not be refreshed");
    expect(within(drawer).queryByText(summary.owner)).toBeNull();
    await user.click(within(drawer).getByRole("button", { name: "Retry" }));
    expect(await within(drawer).findByRole("alert")).toHaveTextContent("Asset details could not be refreshed");
    expect(within(drawer).queryByText("Unrelated asset owner")).toBeNull();
    expect(fetch.mock.calls.filter(([request]) => new URL(request.url).pathname.startsWith("/api/v1/assets/")).map(([request]) =>
      [request.method, new URL(request.url).pathname])).toEqual(Array.from({ length: 3 }, () => ["GET", `/api/v1/assets/${image.id}`]));
  });

  it("T-G12 renders signed lineage between visible members and refuses a link to an absent workload", async () => {
    const workload = { ...member, id: id(13), kind: "workload", name: "Support production workload" };
    const linkedApp = { ...application, asset_count: 2 };
    const unresolved = { ...otherApplication, asset_count: 1 };
    const proof = { repository_id: member.id, workload_id: workload.id,
      commit: "a".repeat(40), image_digest: `sha256:${"b".repeat(64)}`, receipt: `sha256:${"c".repeat(64)}` };
    const fetch = vi.fn(async (request: Request) => {
      const { pathname } = new URL(request.url);
      if (pathname === `/api/v1/applications/${linkedApp.id}`) return json({
        application: linkedApp, members: [member, workload], complete: true, build_lineage: { items: [proof], complete: true },
      });
      if (pathname === `/api/v1/applications/${unresolved.id}`) return json({
        application: unresolved, members: [member], complete: true, build_lineage: { items: [proof], complete: true },
      });
      throw new Error(`Unexpected path ${pathname}`);
    });
    const client = createAPIClient({ fetch, generateCorrelationID: () => id(30) });
    const view = (selectedID: string) => <APIProvider client={client}>
      <ProductionApplicationsView scope={scope} selectedID={selectedID} canReadFindings onNavigate={vi.fn()} />
    </APIProvider>;
    const rendered = render(view(linkedApp.id));
    const user = userEvent.setup();
    await user.click(await screen.findByRole("tab", { name: "Build lineage" }));
    const lineage = screen.getByRole("region", { name: "Verified build lineage" });
    await user.click(within(lineage).getByText("View build evidence"));
    expect(within(lineage).getByText(`${member.name} → ${workload.name}`)).toBeVisible();
    expect(within(lineage).getByText(proof.image_digest)).toBeVisible();
    expect(within(lineage).getByText(proof.receipt)).toBeVisible();
    rendered.rerender(view(unresolved.id));
    expect(await screen.findByRole("alert")).toHaveTextContent("The application is unavailable");
    expect(screen.queryByText(proof.receipt)).toBeNull();
  });

  it("shows an authorized CI-only application without inventing an inventory asset", async () => {
    const { view, fetch } = fixture();
    render(view(otherApplication.id));
    const drawer = await screen.findByRole("dialog", { name: otherApplication.name });
    expect(within(drawer).getByText("Unassigned")).toBeVisible();
    await userEvent.click(within(drawer).getByRole("tab", { name: "Assets" }));
    expect(within(drawer).getByText("No linked assets are visible in this environment.")).toBeVisible();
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
