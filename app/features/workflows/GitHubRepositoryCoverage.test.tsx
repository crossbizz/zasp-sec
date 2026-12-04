import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { createAPIClient } from "../../../apps/web/api/client";
import { APIProvider } from "../../api/APIProvider";
import { GitHubRepositoryCoverage } from "./GitHubRepositoryCoverage";

const id = (n: number) => `pid_20000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const scope = { organizationID: id(1), workspaceID: id(2), environmentID: id(3) };
const integrationID = id(4);
const revision = "b".repeat(40);
const listPath = `/api/v1/integrations/${integrationID}/repositories`;
const repositories = [
  { id: id(10), full_name: "northstar/support-api", scan_enabled: true, coverage: "complete", revision, last_complete_revision: revision, owner: "Support Platform" },
  { id: id(11), full_name: "northstar/billing-worker", scan_enabled: true, coverage: "partial", reason: "missing_lockfile", revision },
  { id: id(12), full_name: "northstar/batch-export", scan_enabled: false, coverage: "unassessed", owner_suggestion: "Export Platform" },
];

function json(value: unknown, status = 200) {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json", "Cache-Control": "no-store" } });
}

describe("GitHub assessment coverage", () => {
  it("T-R09/E01 reconciles distinct authorized, enabled and complete counts and preserves partial/unknown states", async () => {
    const user = userEvent.setup();
    let permitted = true;
    const fetch = vi.fn(async (request: Request) => {
      expect(new URL(request.url).pathname).toBe(listPath);
      return permitted ? json({ items: repositories }) :
        json({ code: "authorization_rejected", correlation_id: id(30), message: "Authorization rejected", retryable: false }, 403);
    });
    render(<APIProvider client={createAPIClient({ fetch, generateCorrelationID: () => id(30) })}>
      <GitHubRepositoryCoverage integrationID={integrationID} scope={scope} canWrite={false} onNavigate={vi.fn()} />
    </APIProvider>);
    const view = screen.getByRole("region", { name: "Repository assessment coverage" });
    for (const [label, count] of [["Authorized repositories", "3"], ["Scan-enabled", "2"], ["Assessed", "1"]]) {
      const metric = await within(view).findByText(label);
      expect(metric.parentElement?.querySelector("strong")).toHaveTextContent(count);
    }
    expect(within(view).getByText(/Support Platform/)).toBeVisible();
    expect(within(view).getByText("Select a revision and path with an npm lockfile.")).toBeVisible();
    expect(within(view).getByText(/Unassessed · Scan disabled/)).toBeVisible();
    expect(within(view).getByText("Suggested owner Export Platform · Awaiting review")).toBeVisible();
    expect(within(view).queryByRole("button", { name: "Assess northstar/billing-worker" })).toBeNull();
    permitted = false;
    await user.click(within(view).getByRole("button", { name: "Refresh assessment coverage" }));
    expect(await within(view).findByText("Current repository coverage is unavailable.")).toBeVisible();
    expect(within(view).queryByText("northstar/support-api")).toBeNull();
    expect(within(view).queryByText("Authorized repositories")).toBeNull();
  });

  it("queues the selected immutable revision and retries the same assessment after loss of acknowledgement", async () => {
    const user = userEvent.setup();
    const submissions: Request[] = [];
    const inputs: unknown[] = [];
    const fetch = vi.fn(async (request: Request) => {
      const pathname = new URL(request.url).pathname;
      if (pathname === listPath) return json({ items: repositories });
      expect(pathname).toBe(`${listPath}/${id(12)}/assessments`);
      submissions.push(request);
      inputs.push(await request.json());
      if (submissions.length === 1) throw new TypeError("Failed to fetch");
      return json({ id: id(33), repository_id: id(12), status: "queued", revision });
    });
    render(<APIProvider client={createAPIClient({ fetch, generateCorrelationID: () => id(30), getCSRFToken: () => "c".repeat(32) })}>
      <GitHubRepositoryCoverage integrationID={integrationID} scope={scope} canWrite onNavigate={vi.fn()} />
    </APIProvider>);
    await user.click(await screen.findByRole("button", { name: "Assess northstar/batch-export" }));
    expect(screen.getByRole("textbox", { name: /^Confirmed owner/ })).toHaveValue("");
    await user.click(screen.getByRole("button", { name: "Use suggested owner Export Platform" }));
    await user.click(screen.getByRole("textbox", { name: "Commit SHA" }));
    await user.paste(revision);
    await user.click(screen.getByRole("button", { name: "Request assessment" }));
    await user.click(await screen.findByRole("button", { name: "Retry retained assessment request" }));
    expect(await screen.findByText(id(33))).toBeVisible();
    expect(inputs).toEqual([
      { scan_enabled: true, revision, lockfile_path: "package-lock.json", owner: "Export Platform" },
      { scan_enabled: true, revision, lockfile_path: "package-lock.json", owner: "Export Platform" },
    ]);
    expect(submissions[0].headers.get("Idempotency-Key")).toBeTruthy();
    expect(submissions[1].headers.get("Idempotency-Key")).toBe(submissions[0].headers.get("Idempotency-Key"));
  });

  it("T-E01 shows five eligible repositories, the two completed assessments, and the interrupted run", async () => {
    let access: "allowed" | "empty" | "denied" = "allowed";
    const completedAt = "2026-12-03T16:10:00+00:00";
    const fetch = vi.fn(async (request: Request) => {
      expect(new URL(request.url).pathname).toBe(listPath);
      if (access === "denied") return json({ code: "authorization_rejected", correlation_id: id(30), message: "Authorization rejected", retryable: false }, 403);
      if (access === "empty") return json({ items: [] });
      return json({ items: [
        { ...repositories[0], assessment_id: id(31), last_completed_at: completedAt },
        { ...repositories[1], assessment_id: id(32), coverage: "unknown", reason: "assessment_interrupted" },
        repositories[2],
        { id: id(13), full_name: "northstar/edge-proxy", scan_enabled: true, coverage: "complete", revision, assessment_id: id(34), last_complete_revision: revision, last_completed_at: completedAt },
        { id: id(14), full_name: "northstar/terraform", scan_enabled: false, coverage: "unassessed" },
      ] });
    });
    await act(async () => {
      render(<APIProvider client={createAPIClient({ fetch, generateCorrelationID: () => id(30) })}>
        <GitHubRepositoryCoverage integrationID={integrationID} scope={scope} canWrite={false} onNavigate={vi.fn()} />
      </APIProvider>);
    });
    for (const [label, count] of [["Authorized repositories", "5"], ["Scan-enabled", "3"], ["Assessed", "2"]]) {
      const metric = screen.getByText(label);
      expect(metric.parentElement?.querySelector("strong")).toHaveTextContent(count);
    }
    const interruptedRow = screen.getByRole("button", { name: "northstar/billing-worker" }).closest("li")!;
    expect(within(interruptedRow).getByText("The assessment was interrupted. Awaiting worker recovery.")).toBeVisible();
    expect(within(interruptedRow).getByText(id(32))).toBeVisible();
    for (const repository of ["northstar/batch-export", "northstar/terraform"]) {
      const row = screen.getByRole("button", { name: repository }).closest("li")!;
      expect(within(row).getByText(/Unassessed · Scan disabled/)).toBeVisible();
    }
    expect(screen.getAllByText("Last completed", { exact: false }).map(row => row.querySelector("time")?.getAttribute("datetime"))).toEqual([completedAt, completedAt]);
    for (const visibility of ["empty", "denied"] as const) {
      access = visibility;
      await act(async () => {
        fireEvent.click(screen.getByRole("button", { name: "Refresh assessment coverage" }));
      });
      expect(screen.getByText("Authorized repository count unknown.")).toBeVisible();
      expect(screen.queryByText("northstar/billing-worker")).toBeNull();
      expect(screen.queryByText(id(32))).toBeNull();
    }
  });
});
