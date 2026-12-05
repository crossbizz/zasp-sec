import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { createAPIClient } from "../../../apps/web/api/client";
import type { FindingOccurrence } from "../../../apps/web/api/finding-queue";
import { APIProvider } from "../../api/APIProvider";
import { FindingOccurrenceActions } from "./FindingOccurrenceActions";

const id = (n: number) => `pid_40000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const at = "2026-12-02T00:00:00Z";
const finding = { id: id(1), source: "code_cloud", title: "Scoped finding", severity: "high", status: "open",
  evidence_ids: [id(2)], risk_factors: [], version: 2, created_at: at, updated_at: at } as const;
const occurrence = { id: id(4), surface: "repository", location: "package-lock.json", first_seen: at, last_seen: at,
  evidence_ids: [id(2)], severity: "high", disposition: "auto_ignored" } as const;
const request = { id: id(6), state: "pending", requester_id: id(7), expires_at: "2026-12-03T00:00:00Z", reason: "Temporary investigation" } as const;

function fixture(target: FindingOccurrence, actorID: string, canWrite = true, canReview = true) {
  const changed = vi.fn();
  const sent = vi.fn(async (request: Request) => {
    const { pathname } = new URL(request.url);
    const body = await request.json();
    return { pathname, body, version: request.headers.get("If-Match"), token: request.headers.get("Idempotency-Key"), method: request.method };
  });
  const fetch = vi.fn(async (request: Request) => {
    await sent(request);
    return new Response(JSON.stringify({ finding_id: finding.id, occurrence_id: target.id, version: 3, disposition: "active", receipt_id: id(9) }),
      { headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ETag: '"3"' } });
  });
  const client = createAPIClient({ fetch, generateCorrelationID: () => id(8), getCSRFToken: () => "c".repeat(32) });
  render(<APIProvider client={client}><FindingOccurrenceActions finding={finding} occurrence={target}
    controls={{ actorID, canWrite, canReview, onChanged: changed }} /></APIProvider>);
  return { changed, sent, fetch };
}

describe("scoped finding occurrence actions", () => {
  it("T-F06 submits a reason-required restore only for the selected occurrence", async () => {
    const user = userEvent.setup();
    const { changed, sent } = fixture(occurrence, id(8));
    await user.click(screen.getByRole("button", { name: "Restore occurrence" }));
    expect(screen.getByRole("button", { name: "Submit restore occurrence" })).toBeDisabled();
    await user.type(screen.getByRole("textbox", { name: "Reason" }), "Review this location");
    await user.click(screen.getByRole("button", { name: "Submit restore occurrence" }));
    await waitFor(() => expect(sent).toHaveBeenCalledTimes(1));
    expect(await sent.mock.results[0].value).toEqual({
      pathname: `/api/v1/findings/${finding.id}/occurrences/${occurrence.id}/disposition`,
      body: { action: "restore", reason: "Review this location" }, version: '"2"', token: expect.any(String), method: "POST",
    });
    await waitFor(() => expect(changed).toHaveBeenCalledWith(id(9)));
  });

  it("T-F07 displays a still-pending request without giving its requester review controls", () => {
    const { fetch } = fixture({ ...occurrence, disposition: "active", exception_request: request }, request.requester_id);
    expect(screen.getByText("Pending independent review")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Approve exception" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Decline exception" })).toBeNull();
    expect(fetch).not.toHaveBeenCalled();
  });

  it("T-F07 sends independent approval to the review operation with the exact request identity", async () => {
    const user = userEvent.setup();
    const { sent } = fixture({ ...occurrence, disposition: "active", exception_request: request }, id(8), false);
    expect(screen.queryByRole("button", { name: "Assign owner" })).toBeNull();
    await user.click(screen.getByRole("button", { name: "Approve exception" }));
    await user.type(screen.getByRole("textbox", { name: "Reason" }), "Current compensating control");
    await user.click(screen.getByRole("button", { name: "Submit approve exception" }));
    await waitFor(() => expect(sent).toHaveBeenCalledTimes(1));
    expect(await sent.mock.results[0].value).toEqual({
      pathname: `/api/v1/findings/${finding.id}/occurrences/${occurrence.id}/disposition/review`,
      body: { action: "approve_exception", request_id: request.id, reason: "Current compensating control" }, version: '"2"', token: expect.any(String), method: "POST",
    });
  });
});
