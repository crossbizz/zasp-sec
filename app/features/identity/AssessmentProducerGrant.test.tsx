import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { createAPIClient } from "../../../apps/web/api/client";
import type { AssessmentProducerGrantInput } from "../../../apps/web/api/generated";
import { AssessmentProducerGrant } from "./AssessmentProducerGrant";

it("T-R07 enrolls a standalone CI subject with a scoped token and reuses it after a lost response", async () => {
  const user = userEvent.setup();
  const credential = "pid_10000001-0000-4000-8000-000000000001";
  const attempts: { url: string; body: AssessmentProducerGrantInput }[] = [];
  const fetch = vi.fn(async (request: Request) => {
    const url = new URL(request.url);
    const body = await request.json() as AssessmentProducerGrantInput;
    expect(request.method).toBe("PUT");
    expect(request.headers.get("x-csrf-token")).toBe("fixture-csrf");
    attempts.push({ url: url.pathname, body });
    if (attempts.length === 1) throw new TypeError("Connection lost after enrollment");
    return Response.json({ producer_id: url.pathname.split("/").at(-1), status: "revoke" in body.grant ? "revoked" : "active", version: body.expected_version + 1 });
  });
  const client = createAPIClient({ fetch, getCSRFToken: () => "fixture-csrf" });
  render(<AssessmentProducerGrant client={client} fresh tokens={[{
    id: credential, name: "Build runner", workspaceId: "workspace", environmentId: "environment",
    permissions: ["submit_assessment_reports"], expiresAt: "2030-01-01T00:00:00Z", revokedAt: null, lastUsedAt: null, version: 1,
  }]} />);
  await user.selectOptions(screen.getByLabelText("CI assessment token"), credential);
  await user.type(screen.getByLabelText("Application name"), "Orders API");
  await user.type(screen.getByLabelText("Ed25519 public key (hex)"), "a".repeat(64));
  await user.click(screen.getByRole("button", { name: "Enroll CI producer" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Retry the same enrollment");
  await user.click(screen.getByRole("button", { name: "Retry producer enrollment" }));
  expect(await screen.findByRole("status")).toHaveTextContent("grant active");
  expect(attempts[0]).toEqual(attempts[1]);
  expect(attempts[1]?.body.grant).toMatchObject({ credential_id: credential, application_name: "Orders API", subject: { repository_id: expect.stringMatching(/^pid_/) } });
  await user.click(screen.getByRole("button", { name: "Revoke producer grant" }));
  expect(await screen.findByText("Assessment producer grant revoked")).toBeVisible();
  expect(attempts[2]).toEqual({ url: attempts[0]?.url, body: { expected_version: 1, grant: { revoke: true } } });
});
