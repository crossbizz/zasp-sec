import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { APIProvider } from "../../api/APIProvider";
import { DeviceMCPUsage, EndpointMCPUsage } from "./EndpointMCPUsage";
import { APIProductError } from "../../../apps/web/api/client";
import type { EndpointMCPAPI } from "../../../apps/web/api/endpoint-mcp";
import type { EndpointMcpPolicyIntent } from "../../../apps/web/api/generated";

const deviceID = "pid_00000000-0000-4000-8000-000000000001";
const anotherDevice = "pid_00000000-0000-4000-8000-000000000002";
const selector = { cohort: "Mac-Pilot", client: "claude_code" as const, adapter: "macos_claude_mcp" as const, tool: "mcp__records__UpdateRecord" };
const observedAt = "2026-12-05T23:00:00Z";
const coverage_digest = "a".repeat(64);

function fixture(): EndpointMCPAPI {
  const devices = [{ device_id: deviceID, desired_revision: 4, delivered_revision: 4, delivered_at: observedAt,
    acknowledged_revision: 4, acknowledged_at: observedAt, state: "applied" as const, delivered_intent_revision: 4,
    acknowledged_intent_revision: 4, expires_at: null, last_attempt_at: null, next_retry_at: null, last_error_code: null }, { device_id: anotherDevice, desired_revision: 4,
    delivered_revision: 0, delivered_at: null, acknowledged_revision: 0, acknowledged_at: null, state: "pending_delivery" as const,
    delivered_intent_revision: 0, acknowledged_intent_revision: 0, expires_at: null, last_attempt_at: null, next_retry_at: null, last_error_code: null }];
  const otherRule = { client: selector.client, adapter: selector.adapter, tool: "mcp__records__OtherTool", mode: "enforce" as const };
  let policy: EndpointMcpPolicyIntent = { cohort: selector.cohort, revision: 4, rules: [otherRule],
    devices, device_count: 2, adapter: selector.adapter, unsupported_device_count: 0, offline_device_count: 1, coverage_digest };
  return {
    listUsage: vi.fn<EndpointMCPAPI["listUsage"]>(async () => ({ items: [{ ...selector, selector_id: "e".repeat(64), origin_scope: "all_matching_aliases",
      attempts: 5, used: 2, succeeded: 1, failed: 1, unknown: 2, denied: 1, would_block: 0, configured: 1, device_count: 1, device_ids: [deviceID],
      source_classes: ["client_reported"], transports: ["unknown"], server_aliases: ["records"],
      last_observed_at: observedAt }], next_after: null, coverage: { expected: 2, online: 1, stale: 1, active: 1, client_pending: 0,
        unsupported: 0, degraded: 0, queued_events: 0, dropped_receipts: 0 } })),
    getDeviceUsage: vi.fn<EndpointMCPAPI["getDeviceUsage"]>(async () => ({ device_id: deviceID, cohort: selector.cohort, next_after: null, mcp_policy: devices[0], health: null,
      items: [{ call_id: "a".repeat(64), credential_generation: 1, client: selector.client,
        tool: selector.tool, adapter: selector.adapter, attempted_at: observedAt, completed_at: null,
        source_class: "client_reported", server_alias: "records", transport: "unknown",
        outcome: "unknown", verdict: "deny", policy_revision: 4, destination_effect: "unknown" }] })),
    getPolicy: vi.fn<EndpointMCPAPI["getPolicy"]>(async () => policy),
    updatePolicy: vi.fn<EndpointMCPAPI["updatePolicy"]>(async (_, { client, adapter, tool, action, mode }) => {
      const rule = { client, tool, adapter, mode: mode ?? "monitor" } as const;
      const rules = action === "block" ? [...policy.rules, rule] : policy.rules.filter(r => r.adapter !== adapter || r.tool !== tool);
      policy = { ...policy, rules, revision: policy.revision + 1, devices: devices.map(d => ({ ...d, desired_revision: policy.revision + 1 })) };
      return { ...policy, audit_id: deviceID };
    }),
  };
}

it("shows signed observed use separately and blocks or removes only the exact selector after review", async () => {
  const user = userEvent.setup();
  const api = fixture();
  render(<APIProvider><EndpointMCPUsage api={api} canManage fresh canViewDevices onReauthenticate={vi.fn()} /></APIProvider>);
  const table = await screen.findByRole("table", { name: "Endpoint MCP usage" });
  const row = within(table).getByRole("row", { name: /UpdateRecord/ });
  expect(within(table).getByRole("columnheader", { name: "Client-reported use" })).toBeVisible();
  expect(within(table).getByRole("columnheader", { name: "Unknown outcome" })).toBeVisible();
  expect(within(table).getByRole("columnheader", { name: "Local denials" })).toBeVisible();
  expect(within(row).getByText("2 (1 succeeded, 1 failed)")).toBeVisible();
  expect(api.getPolicy).not.toHaveBeenCalled();

  await user.click(within(row).getByRole("button", { name: "Review policy" }));
  const review = await screen.findByRole("dialog", { name: "Review endpoint MCP policy" });
  expect(await within(review).findByText(/Every origin configured with this exact alias/)).toBeVisible();
  expect(within(review).getByText(selector.tool)).toBeVisible();
  expect(within(review).getByText(selector.cohort)).toBeVisible();
  expect(within(review).getByText("Claude Code")).toBeVisible();
  expect(within(review).getByRole("link", { name: anotherDevice })).toHaveAttribute("href", `/integrations/sensors?device=${anotherDevice}`);
  expect(within(review).getByText("Acknowledged revision 4")).toBeVisible();
  expect(within(review).getByText("No acknowledgment recorded")).toBeVisible();
  expect(api.updatePolicy).not.toHaveBeenCalled();

  await user.selectOptions(within(review).getByLabelText("Policy mode"), "enforce");
  await user.click(within(review).getByRole("button", { name: "Publish block" }));
  expect(await within(review).findByText(/Block revision 5 queued/)).toBeVisible();
  expect(api.updatePolicy).toHaveBeenNthCalledWith(1, selector.cohort,
    { client: selector.client, adapter: selector.adapter, tool: selector.tool, action: "block", mode: "enforce", expected_revision: 4, coverage_digest }, expect.any(String), expect.any(AbortSignal));
  await user.click(within(review).getByRole("button", { name: "Close" }));
  await user.click(within(row).getByRole("button", { name: "Review policy" }));
  await user.click(await screen.findByRole("button", { name: "Remove block" }));
  expect(await screen.findByText(/Removal revision 6 queued/)).toBeVisible();
  expect(api.updatePolicy).toHaveBeenNthCalledWith(2, selector.cohort,
    { client: selector.client, adapter: selector.adapter, tool: selector.tool, action: "remove_block", expected_revision: 5, coverage_digest }, expect.any(String), expect.any(AbortSignal));
  expect((await api.getPolicy(selector.cohort)).rules).toEqual([{ client: selector.client, adapter: selector.adapter, tool: "mcp__records__OtherTool", mode: "enforce" }]);
});

it.each([false, true])("requires a fresh session and the policy permission (policy permission %s)", async canManage => {
  const user = userEvent.setup();
  const api = fixture();
  const reauthenticate = vi.fn();
  render(<APIProvider><EndpointMCPUsage api={api} canManage={canManage} fresh={false} canViewDevices={false} onReauthenticate={reauthenticate} /></APIProvider>);
  await user.click(await screen.findByRole("button", { name: "Review policy" }));
  expect(await screen.findByText(/Every origin configured/)).toBeVisible();
  expect(screen.queryByRole("button", { name: "Publish block" })).toBeNull();
  expect(screen.queryByRole("link", { name: deviceID })).toBeNull();
  if (canManage) await user.click(screen.getByRole("button", { name: "Confirm your sign-in" }));
  expect(reauthenticate).toHaveBeenCalledTimes(canManage ? 1 : 0);
  expect(api.updatePolicy).not.toHaveBeenCalled();
});

it("shows a device acknowledgment, denial and unknown destination effect as distinct evidence", async () => {
  const api = fixture();
  render(<APIProvider><DeviceMCPUsage api={api} deviceID={deviceID} /></APIProvider>);
  expect(await screen.findByText("Acknowledged revision 4")).toBeVisible();
  const call = within(screen.getByRole("table", { name: "Device MCP calls" })).getByRole("row", { name: /UpdateRecord/ });
  expect(within(call).getByText("Denied before dispatch")).toBeVisible();
  expect(within(call).getAllByText("Unknown")).toHaveLength(2);
});

it("refreshes a competing revision and waits for a new operator action", async () => {
  const user = userEvent.setup();
  const api = fixture();
  const earlier = await api.getPolicy(selector.cohort);
  vi.mocked(api.getPolicy).mockResolvedValueOnce(earlier).mockResolvedValueOnce({ ...earlier, revision: 5, rules: [
    { client: selector.client, adapter: selector.adapter, tool: selector.tool, mode: "enforce" },
  ] });
  vi.mocked(api.updatePolicy).mockRejectedValueOnce(new APIProductError(409,
    { code: "version_conflict", message: "Changed", retryable: false, correlation_id: deviceID }));
  render(<APIProvider><EndpointMCPUsage api={api} canManage fresh canViewDevices onReauthenticate={vi.fn()} /></APIProvider>);
  await user.click(await screen.findByRole("button", { name: "Review policy" }));
  const review = screen.getByRole("dialog", { name: "Review endpoint MCP policy" });
  await user.click(await within(review).findByRole("button", { name: "Publish block" }));
  expect(await within(review).findByText(/Policy or device coverage changed/)).toBeVisible();
  expect(await within(review).findByText("Desired intent revision 5 · Enforce rule configured")).toBeVisible();
  expect(within(review).getByRole("button", { name: "Remove block" })).toBeVisible();
  expect(api.updatePolicy).toHaveBeenCalledOnce();
});

it("reports partial coverage and makes a stale usage row unavailable for policy review", async () => {
  const user = userEvent.setup();
  const api = fixture();
  render(<APIProvider><EndpointMCPUsage api={api} canManage fresh canViewDevices onReauthenticate={vi.fn()} /></APIProvider>);
  expect(await screen.findByText(/Usage evidence may be incomplete/)).toBeVisible();
  vi.mocked(api.listUsage).mockRejectedValueOnce(new Error("Unavailable"));
  await user.click(screen.getByRole("button", { name: "Refresh usage" }));
  expect(await screen.findByText(/Showing the last retrieved usage/)).toBeVisible();
  expect(screen.getByRole("button", { name: "Review policy" })).toBeDisabled();
});

it("applies the selected filters together and starts at the first page", async () => {
  const user = userEvent.setup();
  const api = fixture();
  const page = await api.listUsage();
  const listUsage = vi.mocked(api.listUsage);
  listUsage.mockClear();
  listUsage.mockResolvedValueOnce({ ...page, next_after: "next-page" })
    .mockResolvedValueOnce(page)
    .mockResolvedValue({ ...page, items: [] });
  render(<APIProvider><EndpointMCPUsage api={api} canManage={false} fresh canViewDevices={false} onReauthenticate={vi.fn()} /></APIProvider>);

  await user.click(await screen.findByRole("button", { name: "Next page" }));
  expect(await screen.findByRole("button", { name: "Previous page" })).toBeVisible();
  const filters = within(screen.getByRole("form", { name: "Filter endpoint usage" }));
  await user.type(filters.getByRole("textbox", { name: "Exact cohort name" }), "Other-Cohort");
  await user.selectOptions(filters.getByRole("combobox", { name: "Client adapter" }), selector.adapter);
  await user.selectOptions(filters.getByRole("combobox", { name: "Activity window" }), "7");
  expect(listUsage).toHaveBeenCalledTimes(2);

  const apply = filters.getByRole("button", { name: "Apply filters" });
  expect(apply).toHaveClass("button--primary");
  await user.click(apply);
  expect(await screen.findByText("No endpoint MCP evidence matches these filters.")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Previous page" })).toBeNull();
  expect(listUsage).toHaveBeenLastCalledWith(undefined, expect.any(AbortSignal), { cohort: "Other-Cohort", adapter: selector.adapter, days: 7 });
});

it.each([false, true])("explains configured reports and discovered MCP inventory (usage page empty %s)", async empty => {
  const user = userEvent.setup();
  const api = fixture();
  if (empty) {
    const page = await api.listUsage();
    vi.mocked(api.listUsage).mockResolvedValueOnce({ ...page, items: [] });
  }
  render(<APIProvider><EndpointMCPUsage api={api} canManage={false} fresh canViewDevices={false} onReauthenticate={vi.fn()} /></APIProvider>);
  if (!empty) expect(await screen.findByRole("columnheader", { name: "Configured reports" })).toBeVisible();
  await user.selectOptions(await screen.findByRole("combobox", { name: "Evidence on this page" }), "Configured reports");
  expect(screen.getByText(/Configured tool listings are unavailable from the current Claude Code hooks/)).toBeVisible();
  expect(screen.getByText("MCP servers", { exact: true })).toBeVisible();
  if (empty) expect(screen.getByText("No configured tool reports in this view.")).toBeVisible();
});
