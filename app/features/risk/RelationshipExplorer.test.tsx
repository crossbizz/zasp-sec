import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import type { RelationshipGraphEdge, RelationshipGraphPage } from "../../../apps/web/api/generated";
import type { RelationshipReader } from "../../../apps/web/api/relationship-graph";
import { RelationshipExplorer } from "./RelationshipExplorer";

const pid = (n: number) => "pid_00000000-0000-4000-8000-" + String(n).padStart(12, "0");
const agent = pid(1), file = pid(2), identity = pid(3);
const first = "2026-01-01T18:01:21Z", second = "2026-01-02T08:01:21Z";
const node = (kind: "agent" | "asset" | "identity", name: string) => ({ name, kind, provider: "gcp" as const, source_kind: "gcp_resource" });
const grant: RelationshipGraphEdge = {
  id: pid(4), from_id: agent, from: node("agent", "Research agent"), to_id: file, to: node("asset", "Pilot project"),
  type: "granted_read", provider: "gcp", record_id: "binding/B", authority_scope: "project/pilot", evidence_kind: "configured",
  operation: "resourcemanager.projects.get", state: "present", observed_at: first, checked_at: first, coverage: "complete", history: [],
};
const removed: RelationshipGraphEdge = {
  ...grant, id: pid(5), state: "removed", checked_at: second, observed_at: second, record_id: "binding/A",
  history: [
    { state: "present", coverage: "complete", change: "added", observed_at: first, source: "getIamPolicy", record_id: "binding/A", generation: 1 },
    { state: "removed", coverage: "complete", change: "removed", observed_at: second, source: "getIamPolicy", record_id: "policies/project/pilot", generation: 2, sync_id: pid(8) },
  ],
};
const page = (items: readonly RelationshipGraphEdge[], total = items.length, cursor?: string): RelationshipGraphPage =>
  ({ items, coverage: [], total_count: total, page_info: cursor ? { next_cursor: cursor, has_more: true } : { next_cursor: null, has_more: false } });
const summary = (record: string) => Array.from(document.querySelectorAll<HTMLElement>("button[aria-expanded],summary")).find(el => el.textContent.includes(record))!;

describe("investigating relationship evidence", () => {
  it("shows pending graph projection without hiding authorized source observations", async () => {
    const observation: RelationshipGraphEdge = {
      ...grant, provider: "code_cloud", type: "observed_on", evidence_kind: "observed", coverage: "projection_pending", record_id: "source-evidence",
    };
    render(<RelationshipExplorer read={async () => page([observation])} rootID={agent} rootLabel="Research agent" />);
    expect(await screen.findByText("Graph projection pending", { exact: true })).toBeVisible();
    expect(summary("source-evidence")).toBeVisible();
    expect(screen.getByText("1 relationship loaded · Both directions")).toBeVisible();
  });

  it("keeps parallel grants, loads the next page and follows an incoming branch with the keyboard", async () => {
    const branch = { ...grant, id: pid(6), from_id: identity, from: node("identity", "Reader B"), record_id: "binding/C" };
    const read = vi.fn<RelationshipReader>(async query => query.state === "removed" ? page([removed])
      : query.rootID === file ? page([grant, branch]) : query.cursor ? page([removed], 2) : page([grant], 2, "cursor-B"));
    const user = userEvent.setup();
    render(<RelationshipExplorer read={read} rootID={agent} rootLabel="Research agent" />);
    expect(await screen.findByText(/1 of 2 relationships loaded/)).toBeVisible();
    const more = screen.getByRole("button", { name: "Load more for Research agent" });
    more.focus();
    await user.keyboard("{Enter}");
    expect(await screen.findByText("2 relationships loaded · Both directions")).toBeVisible();
    expect(summary("binding/B")).toHaveTextContent("Configured");
    expect(summary("binding/A")).toHaveTextContent("Removed");
    summary("binding/A").focus();
    await user.keyboard("{Enter}");
    await user.click(screen.getByText("Verification history (2)"));
    expect(screen.getByText("present → removed", { exact: false })).toBeVisible();
    expect(within(screen.getByRole("table", { name: "Before and after verification" })).getByText("policies/project/pilot")).toBeVisible();
    expect(screen.getByText(pid(8))).toBeVisible();
    const resource = within(screen.getByRole("list", { name: "Graph objects" })).getByRole("button", { name: "Pilot project" });
    resource.focus();
    await user.keyboard("{Enter}");
    expect(resource).toHaveAttribute("aria-pressed", "true");
    await user.click(screen.getByRole("button", { name: "Which agents can reach this resource?" }));
    expect(await screen.findByRole("button", { name: "Reader B" })).toBeVisible();
    expect(read).toHaveBeenCalledWith(expect.objectContaining({ rootID: file, direction: "incoming" }), expect.any(AbortSignal));
    await user.click(screen.getByLabelText("Group objects by provider"));
    expect(screen.getByRole("list", { name: "Google Cloud objects" })).toBeVisible();
    await user.selectOptions(screen.getByLabelText("Relationship state"), "removed");
    await waitFor(() => expect(summary("binding/A")).toBeDefined());
    expect(summary("binding/B")).toBeUndefined();
    expect(read).toHaveBeenLastCalledWith(expect.objectContaining({ rootID: agent, state: "removed" }), expect.any(AbortSignal));
  });

  it("shows one directional load summary for the selected tool", async () => {
    const toolGrant = { ...grant, to: { ...grant.to, kind: "tool" as const, name: "ticket-triage" } };
    const read = vi.fn<RelationshipReader>(async query => query.direction === "outgoing" ? page([]) : page([toolGrant]));
    render(<RelationshipExplorer read={read} rootID={file} rootLabel="ticket-triage" direction="incoming" />);
    const selected = screen.getByRole("region", { name: "Selected object" });
    expect(await within(selected).findByText("1 relationship loaded · Incoming")).toBeVisible();
    await userEvent.click(within(selected).getByRole("button", { name: "What can this object reach?" }));
    expect(await within(selected).findByText("Relationships loaded · Incoming 1 · Outgoing 0")).toBeVisible();
    expect(screen.queryByText(/of [01] relationships loaded/)).not.toBeInTheDocument();
    expect(screen.getAllByRole("button", { name: /Research agent to ticket-triage/ })).toHaveLength(1);
  });

  it("compares an AWS run readback with its actual prior record after an independent sync", async () => {
    const runID = pid(9);
    const check = { coverage: "complete", source: "iam:ListAttachedRolePolicies", record_id: "policy/read", state: "removed" as const };
    const edge = { ...removed, record_id: "policy/read", provider: "aws", history: [
      { ...check, change: "removed", prior_state: "present" as const, prior_record_id: "policy/read", run_id: runID, observed_at: first },
      { ...check, change: "confirmed", sync_id: pid(8), observed_at: second },
    ] };
    const scope = { organizationID: pid(10), workspaceID: pid(11), environmentID: pid(12) };
    const navigate = vi.fn();
    render(<RelationshipExplorer rootID={agent} rootLabel="Pilot agent" read={async () => page([edge])} activityScope={scope} onNavigate={navigate} />);
    await waitFor(() => expect(summary("policy/read")).toBeDefined());
    await userEvent.click(summary("policy/read"));
    const [before, after] = within(screen.getByRole("table", { name: "Before and after verification" })).getAllByRole("cell");
    expect(before).toHaveTextContent("presentRecorded in the same runpolicy/read");
    expect(before.querySelector("time")).toBeNull();
    expect(after.querySelector("time")).toHaveAttribute("datetime", first);
    await userEvent.click(screen.getByText("Verification history (2)"));
    expect(screen.getByText(pid(8))).toBeVisible();
    await userEvent.click(screen.getByRole("button", { name: "Open Zasp run " + runID }));
    expect(navigate).toHaveBeenCalledWith(expect.stringContaining("entity_id=" + runID));
  });

  it("shows runtime observations only on the grant whose history contains them", async () => {
    const observed = { ...grant, history: [
      { state: "present" as const, coverage: "single_call", change: "observed", observed_at: second, source: "data access log", record_id: "request-31", evidence_kind: "runtime", authority_scope: "project/pilot" },
    ] };
    const read: RelationshipReader = async () => page([removed, observed]);
    render(<RelationshipExplorer read={read} rootID={agent} rootLabel="Research agent" />);
    await waitFor(() => expect(summary("binding/B")).toHaveTextContent("Configured · Observed activity"));
    expect(summary("binding/A")).not.toHaveTextContent("Observed activity");
    await userEvent.click(summary("binding/B"));
    await userEvent.click(screen.getByText("Verification history (1)"));
    expect(screen.getByText("data access log", { exact: false })).toBeVisible();
  });

  it("keeps an unknown route's last confirmation, a stale timestamp, and the denied scope visible", async () => {
    const read: RelationshipReader = async () => ({
      ...page([{ ...grant, checked_at: second, state: "unknown", coverage: "denied", fresh_until: first }]),
      coverage: [{ provider: "gcp", entity_id: agent, authority_scope: "project/pilot", coverage: "denied", checked_at: second, record_id: "getIamPolicy" }],
    });
    render(<RelationshipExplorer read={read} rootID={agent} rootLabel="Research agent" />);
    await waitFor(() => expect(summary("binding/B")).toHaveTextContent("Currently unknown · stale"));
    await userEvent.click(summary("binding/B"));
    expect(screen.getByText("Last confirmed observation").nextElementSibling?.querySelector("time")).toHaveAttribute("datetime", first);
    expect(screen.getByText("Last checked").nextElementSibling?.querySelector("time")).toHaveAttribute("datetime", second);
    await userEvent.click(summary("Connector coverage"));
    expect(screen.getByText("getIamPolicy")).toBeVisible();
    expect(summary("binding/B")).not.toHaveTextContent(/observed use|removed/i);
  });

  it("discards a pending expansion after switching graph roots or scope and clears restricted results", async () => {
    let finish!: (v: RelationshipGraphPage) => void;
    const read = vi.fn<RelationshipReader>(async q => q.rootID === agent ? await new Promise(resolve => { finish = resolve; })
      : q.direction === "incoming" ? Promise.reject(Object.assign(new Error("Denied"), { status: 403 })) : page([{ ...grant, from_id: identity, from: node("identity", "Scoped reader") }]));
    const view = render(<RelationshipExplorer read={read} rootID={agent} rootLabel="Research agent" />);
    await waitFor(() => expect(read).toHaveBeenCalled());
    view.rerender(<RelationshipExplorer read={read} rootID={identity} rootLabel="Scoped reader" />);
    await screen.findByText("1 relationship loaded · Both directions");
    await act(async () => { finish(page([removed])); });
    expect(summary("binding/A")).toBeUndefined();
    await userEvent.click(screen.getByRole("button", { name: "Which agents can reach this resource?" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("current access");
    expect(summary("binding/B")).toBeUndefined();
  });
});
