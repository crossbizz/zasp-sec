import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { APIProvider } from "../../api/APIProvider";
import { activityLink } from "../../domain/activity-links";
import type { Finding, FindingOccurrence } from "../../../apps/web/api/generated";
import { ProductionFixView } from "./ProductionFixView";
import { fixLocation, fixPath, parseFixLocation } from "./fix-links";
import type { FindingRemediationAPI } from "./FindingRemediation";

function id(number: number) {
  return `pid_20000000-0000-4000-8000-${String(number).padStart(12, "0")}`;
}

const scope = { organizationID: id(1), workspaceID: id(2), environmentID: id(3) };
const now = "2026-12-03T12:00:00Z";
const base = { id: id(4), title: "Remove email from diagnostic logs", source: "posture", status: "open", severity: "high", evidence_ids: [], risk_factors: [], version: 1, created_at: now, updated_at: now } as const;
const occurrence = { surface: "repository", revision: "1b6d68d", severity: "high", disposition: "active", evidence_ids: [], first_seen: now, last_seen: now } as const;
const first = { ...occurrence, id: id(5), location: "src/contact.ts:42" };
const second = { ...occurrence, id: id(6), location: "src/profile.ts:76" };

function fixture(finding: Finding, { canRemediate = false, remediationAPI, listed = [finding], selected = true }: {
  canRemediate?: boolean; remediationAPI?: FindingRemediationAPI; listed?: readonly Finding[]; selected?: boolean;
} = {}) {
  const onNavigate = vi.fn();
  const api = { listFindings: vi.fn(async () => listed), getFinding: vi.fn(async () => ({ value: finding, version: '"1"' })) };
  render(<APIProvider><ProductionFixView scope={scope} selectedID={selected ? finding.id : undefined} canRemediate={canRemediate} canReadRuns={false} api={api} remediationAPI={remediationAPI} onNavigate={onNavigate} /></APIProvider>);
  return { onNavigate, api, user: userEvent.setup() };
}

describe("production Fix review", () => {
  it("T-F10 scopes links, category counts and entry into the same finding", async () => {
    const finding = { ...base, finding_type: "dependencies", title: "Update package" } as const;
    const { user, onNavigate } = fixture(finding, { selected: false, listed: [finding, { ...base, id: id(7), finding_type: "code" }, { ...base, id: id(8), finding_type: "containers" }, { ...base, id: id(9), finding_type: "cloud" }, { ...base, id: id(10), finding_type: "dependencies", status: "resolved" }] });
    expect(await screen.findByRole("link", { name: finding.title })).toHaveAttribute("href", fixLocation(finding.id, scope));
    for (const label of ["Dependencies", "Code", "Containers", "Cloud"]) expect(screen.getByRole("tab", { name: new RegExp(`${label}\\s*1`) })).toBeVisible();
    await user.click(screen.getByRole("link", { name: finding.title }));
    expect(onNavigate).toHaveBeenCalledWith(fixLocation(finding.id, scope));
    expect(parseFixLocation(fixLocation(finding.id, scope), scope)).toEqual({ state: "selected", target: { kind: "finding", id: finding.id } });
    expect(parseFixLocation(fixLocation(finding.id, scope), { ...scope, environmentID: id(11) })).toEqual({ state: "scope_mismatch" });
    expect(parseFixLocation(`${fixPath}?entity_id=${finding.id}`, scope)).toEqual({ state: "invalid" });
  });

  it("T-F10, T-F14 handoff previews only selected eligible source locations", async () => {
    const older = { ...occurrence, id: id(8), location: "src/older.ts:2", revision: "a825ccc" };
    const accepted = { ...occurrence, id: id(9), location: "src/excepted.ts:18", disposition: "accepted_exception" } as const;
    const finding = { ...base, finding_type: "code", occurrences: [first, second, older, accepted] } as const;
    const { user, onNavigate, api } = fixture(finding);
    expect(await screen.findByRole("heading", { name: "Code locations" })).toBeVisible();
    expect(api.getFinding).toHaveBeenCalledWith(finding.id, expect.any(AbortSignal));
    expect(api.listFindings).not.toHaveBeenCalled();
    expect(screen.getByRole("button", { name: "Review handoff" })).toBeDisabled();
    await user.click(screen.getByRole("checkbox", { name: first.location }));
    expect(screen.getByRole("checkbox", { name: older.location })).toBeDisabled();
    expect(screen.getByRole("checkbox", { name: accepted.location })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Review handoff" }));
    const preview = screen.getByRole("region", { name: "Handoff preview" });
    expect(preview).toHaveTextContent(first.location);
    expect(preview).not.toHaveTextContent(second.location);
    expect(preview).not.toHaveTextContent(older.location);
    expect(preview).toHaveTextContent(`Revision ${first.revision}`);
    expect(within(preview).getByRole("button", { name: "Copy instructions" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Open finding" }));
    expect(onNavigate).toHaveBeenCalledWith(activityLink({ kind: "finding", id: finding.id }, scope));
  });

  it.each([
    ["dependencies", "Dependency and lockfile review", "package-lock.json", "assessed replacement image"],
    ["containers", "Base image review", "Dockerfile:1", "assess its replacement digest"],
    ["cloud", "Cloud change plan", "AWS / billing-worker-role", "fresh provider read-back"],
  ] as const)("T-F10, T-F12, T-F15, T-F16 guides review and verification for %s", async (finding_type, heading, location, evidence) => {
    const affected: FindingOccurrence = { ...first, location };
    const { user } = fixture({ ...base, finding_type, occurrences: [affected] });
    expect(await screen.findByRole("heading", { name: heading })).toBeVisible();
    expect(screen.getByRole("region", { name: "Production verification" })).toHaveTextContent(evidence);
    await user.click(screen.getByRole("button", { name: "Review handoff" }));
    expect(screen.getByRole("region", { name: "Handoff preview" })).toHaveTextContent(location);
    expect(screen.queryByRole("button", { name: /Request approval/ })).toBeNull();
  });

  it("T-F16 routes a supported Cloud finding to supervised approval and keeps production verification pending", async () => {
    const runID = id(7);
    const startRemediation = vi.fn(async () => ({ runID, state: "waiting_approval" }));
    const remediationAPI = {
      listRemediationAgents: vi.fn(async () => [{ id: id(8), name: "Cloud reviewer", version: 1, environmentID: scope.environmentID }]),
      startRemediation,
    };
    const { user, onNavigate } = fixture({ ...base, title: "Narrow admin access", rule: "agent_role_administrator_access", finding_type: "cloud" }, { canRemediate: true, remediationAPI });
    const request = await screen.findByRole("button", { name: /Request approval/ });
    expect(startRemediation).not.toHaveBeenCalled();
    await user.click(request);
    expect(await screen.findByRole("status")).toHaveTextContent("Production verification requires independent provider evidence.");
    await user.click(screen.getByRole("button", { name: "Open remediation run" }));
    expect(onNavigate).toHaveBeenCalledWith(activityLink({ kind: "run", id: runID }, scope));
  });

  it("T-F11, T-F16 refreshes the scoped finding before requesting Cloud approval", async () => {
    const finding = { ...base, title: "Narrow admin access", rule: "agent_role_administrator_access", finding_type: "cloud" } as const;
    const startRemediation = vi.fn(async () => ({ runID: id(7), state: "waiting_approval" }));
    const remediationAPI = {
      listRemediationAgents: vi.fn(async () => [{ id: id(8), name: "Cloud reviewer", version: 1, environmentID: scope.environmentID }]),
      startRemediation,
    };
    const { user, api } = fixture(finding, { canRemediate: true, remediationAPI });
    const approval = await screen.findByRole("button", { name: /Request approval/ });
    api.getFinding.mockResolvedValueOnce({ value: { ...finding, version: 2 }, version: '"2"' });
    await user.click(approval);
    expect(await screen.findByRole("alert")).toHaveTextContent("The finding changed after this review opened.");
    expect(startRemediation).not.toHaveBeenCalled();
  });

  it("T-F10, T-F16 preserves a handoff for a read-only actor without starting Cloud approval", async () => {
    const finding = { ...base, title: "Narrow admin access", rule: "agent_role_administrator_access", finding_type: "cloud" } as const;
    const remediationAPI = { listRemediationAgents: vi.fn(), startRemediation: vi.fn() };
    const { user } = fixture(finding, { remediationAPI });
    await user.click(await screen.findByRole("button", { name: "Review handoff" }));
    expect(screen.getByRole("region", { name: "Handoff preview" })).toHaveTextContent(finding.id);
    expect(screen.queryByRole("button", { name: /Request approval/ })).toBeNull();
    expect(remediationAPI.listRemediationAgents).not.toHaveBeenCalled();
    expect(remediationAPI.startRemediation).not.toHaveBeenCalled();
  });
});
