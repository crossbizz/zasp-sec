import { fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { APIProvider } from "../../api/APIProvider";
import { ManagedDeployments } from "./ManagedDeployments";
import type { ManagedEndpointDeployment } from "../../../apps/web/api/generated";

const deployment: ManagedEndpointDeployment = { id: "pid_00000000-0000-4000-8000-000000000001", cohort: "mac-pilot",
  provider: "jamf", provider_tenant: "staging-tenant", provider_group: "99", assigned_count: 3, retired_count: 0,
  roster_status: "stale", roster_version: 3, roster_refreshed_at: "2026-12-04T19:00:00Z" };

it("shows the approved cohort and reviews a complete versioned replacement before publishing it", async () => {
  const user = userEvent.setup();
  const api = { list: vi.fn(async () => [deployment]), create: vi.fn(), replaceRoster: vi.fn(async () => ({ ...deployment, roster_version: 4 })) };
  const device = "00000000-0000-4000-8000-000000000002";
  render(<APIProvider><ManagedDeployments api={api} canManage fresh reauthenticate={vi.fn()} /></APIProvider>);
  expect(await screen.findByText("mac-pilot")).toBeVisible();
  expect(screen.getByText("Stale · enrollment paused")).toBeVisible();
  await user.click(screen.getByRole("button", { name: "Import approved roster" }));
  const dialog = screen.getByRole("dialog", { name: "Import approved roster" });
  await user.click(within(dialog).getByLabelText(/Approved device identifiers/));
  await user.paste(device);
  expect(within(dialog).getByText(/Omitted devices are retired/)).toBeVisible();
  expect(api.replaceRoster).not.toHaveBeenCalled();
  await user.click(within(dialog).getByRole("button", { name: "Replace approved roster" }));
  expect(await screen.findByText("Approved roster revision 4 saved.")).toBeVisible();
  expect(api.replaceRoster).toHaveBeenCalledWith(deployment, { device_ids: [device] }, expect.any(String), expect.any(AbortSignal));
});

it("shows enrollment status to a viewer and keeps roster and deployment writes unavailable", async () => {
  const api = { list: vi.fn(async () => [deployment]), create: vi.fn(), replaceRoster: vi.fn() };
  render(<APIProvider><ManagedDeployments api={api} canManage={false} fresh reauthenticate={vi.fn()} /></APIProvider>);
  expect(await screen.findByText("mac-pilot")).toBeVisible();
  expect(screen.queryByRole("button", { name: "Create managed deployment" })).toBeNull();
  expect(screen.queryByRole("button", { name: "Import approved roster" })).toBeNull();
});

it("requires a new explicit retirement confirmation after editing an empty roster", async () => {
  const api = { list: vi.fn(async () => [deployment]), create: vi.fn(), replaceRoster: vi.fn(async () => ({ ...deployment, roster_version: 4 })) };
  render(<APIProvider><ManagedDeployments api={api} canManage fresh reauthenticate={vi.fn()} /></APIProvider>);
  fireEvent.click(await screen.findByRole("button", { name: "Import approved roster" }));
  const dialog = within(screen.getByRole("dialog", { name: "Import approved roster" }));
  const approve = /Approve an empty roster/;
  fireEvent.click(dialog.getByRole("checkbox", { name: approve }));
  const input = dialog.getByRole("textbox", { name: /Approved device identifiers/ });
  fireEvent.change(input, { target: { value: "00000000-0000-4000-8000-000000000002" } });
  fireEvent.change(input, { target: { value: "" } });
  expect(dialog.getByRole("checkbox", { name: approve })).not.toBeChecked();
  expect(dialog.getByRole("button", { name: "Retire all assigned devices" })).toBeDisabled();
  expect(api.replaceRoster).not.toHaveBeenCalled();
});
