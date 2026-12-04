import { fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { createAPIClient } from "../../../apps/web/api/client";
import { CodeCloudPeriodExport } from "./CodeCloudPeriodExport";

it("T-E03 captures a scoped period and rechecks permission for download", async () => {
  const user = userEvent.setup();
  const boundary = {
    organizationID: "pid_10000001-0000-4000-8000-000000000001", workspaceID: "pid_10000002-0000-4000-8000-000000000002",
    environmentID: "pid_10000003-0000-4000-8000-000000000003", principalID: "pid_10000004-0000-4000-8000-000000000004",
    generation: 1, canExport: true, permitted: true, fresh: true, isCurrent: () => true,
  };
  const id = "pid_10000005-0000-4000-8000-000000000005";
  const fetch = vi.fn(async (request: Request) => {
    const path = new URL(request.url).pathname;
    expect(request.headers.get("x-zasp-expected-scope")).toBe(`${boundary.organizationID}/${boundary.workspaceID}/${boundary.environmentID}`);
    if (request.method === "GET") {
      expect(path).toBe(`/api/v1/code-cloud/evidence-exports/${id}`);
      return Response.json({ code: "not_found", message: "Unavailable", correlation_id: id, retryable: false }, { status: 404 });
    }
    expect(path).toBe("/api/v1/code-cloud/evidence-exports");
    expect(request.headers.get("idempotency-key")).toMatch(/^period_/);
    const period = await request.json() as { period_start: string; period_end: string };
    expect(period).toEqual({ period_start: "2026-01-01T00:00:00Z", period_end: "2026-01-31T00:00:00Z" });
    return Response.json({
      ...period, id, schema: "code-cloud-period.v1", organization_id: boundary.organizationID, workspace_id: boundary.workspaceID,
      environment_id: boundary.environmentID, export_actor: boundary.principalID, eligible_assets: 2, assessed_assets: 1,
      unknown_assets: 1, scoped_exceptions: 0, assets: [{ id: "approved-asset" }, { id: "unknown-asset" }], occurrences: [],
    });
  });
  const client = createAPIClient({ fetch, getExpectedScope: () => `${boundary.organizationID}/${boundary.workspaceID}/${boundary.environmentID}` });
  render(<CodeCloudPeriodExport client={client} boundary={boundary} />);
  fireEvent.change(screen.getByLabelText("Start date"), { target: { value: "2026-01-01" } });
  fireEvent.change(screen.getByLabelText("End date"), { target: { value: "2026-01-31" } });
  await user.click(screen.getByRole("button", { name: "Capture evidence snapshot" }));
  expect(await screen.findByRole("status")).toHaveTextContent("1 of 2 eligible assets assessed");
  expect(screen.getByLabelText("Evidence snapshot ID")).toHaveValue(id);
  await user.click(screen.getByRole("button", { name: "Download evidence JSON" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("period export is unavailable");
  expect(fetch).toHaveBeenCalledTimes(2);
});
