import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { APIProvider } from "../../api/APIProvider";
import { activityLink } from "../../domain/activity-links";
import type { Finding, FindingFixAttempt, FindingFixProposal, FindingFixWork, FindingOccurrence } from "../../../apps/web/api/generated";
import { APITransportError } from "../../../apps/web/api/client";
import { ProductionFixView } from "./ProductionFixView";
import { fixLocation, fixPath, parseFixLocation } from "./fix-links";
import type { FindingRemediationAPI } from "./FindingRemediation";
import type { FindingFixAPI } from "./fix-api";

function id(number: number) {
  return `pid_20000000-0000-4000-8000-${String(number).padStart(12, "0")}`;
}

const scope = { organizationID: id(1), workspaceID: id(2), environmentID: id(3) };
const now = "2026-12-03T12:00:00Z";
const base = { id: id(4), title: "Remove email from diagnostic logs", source: "posture", status: "open", severity: "high", evidence_ids: [], risk_factors: [], version: 1, created_at: now, updated_at: now } as const;
const occurrence = { surface: "repository", revision: "1b6d68d", severity: "high", disposition: "active", evidence_ids: [], first_seen: now, last_seen: now } as const;
const first = { ...occurrence, id: id(5), location: "src/contact.ts:42" };
const second = { ...occurrence, id: id(6), location: "src/profile.ts:76" };

function fixture(finding: Finding, { canRemediate = false, remediationAPI, listed = [finding], selected = true, fixAPI, canWrite }: {
  canRemediate?: boolean; remediationAPI?: FindingRemediationAPI; listed?: readonly Finding[]; selected?: boolean; fixAPI?: FindingFixAPI; canWrite?: boolean;
} = {}) {
  const onNavigate = vi.fn();
  const api = { listFindings: vi.fn(async () => listed), getFinding: vi.fn(async () => ({ value: finding, version: '"1"' })) };
  render(<APIProvider><ProductionFixView scope={scope} selectedID={selected ? finding.id : undefined} canRemediate={canRemediate} canReadRuns={false} canWrite={canWrite} api={api} remediationAPI={remediationAPI} fixAPI={fixAPI} onNavigate={onNavigate} /></APIProvider>);
  return { onNavigate, api, user: userEvent.setup() };
}

function codeDraftFixture() {
  const revision = "1".repeat(40);
  const digest = `sha256:${"a".repeat(64)}`;
  const finding: Finding = { ...base, finding_type: "code", occurrences: [{ ...first, revision }, { ...second, revision }] };
  const proposal: FindingFixProposal = {
    id: id(12), finding_id: finding.id, category: "code", version: 2, confidence: "high", reason: "Remove a personal detail from diagnostics",
    source: {
      source: { repository_id: id(13), revision }, validation: "Rerun diagnostics checks",
      targets: [
        { occurrence_id: first.id, edits: [{ path: "src/contact.ts", start_line: 42, before_digest: digest, before: ["log(contact, email)"], after: ["log(contact)"] }] },
        { occurrence_id: second.id, edits: [{ path: "src/profile.ts", start_line: 76, before_digest: digest, before: ["log(profile, email)"], after: ["log(profile)"] }] },
      ],
    },
  };
  const receipt: FindingFixAttempt = {
    id: id(14), finding_id: finding.id, proposal_id: proposal.id, actor_id: id(15), proposal_version: 2, version: 2, state: "draft_opened",
    revision, selection: { occurrence_ids: [first.id] }, external_receipt: "https://github.com/fixture/selected/pull/42", verification: "pending", available_actions: [], created_at: now, updated_at: now,
  };
  const work: FindingFixWork = { items: [proposal], attempts: [], writable_proposal_ids: [proposal.id] };
  return { finding, proposal, revision, receipt, work };
}

describe("production Fix review", () => {
  it("distinguishes an unavailable proposal read from missing Dockerfile linkage", async () => {
    const finding = { ...base, finding_type: "containers" } as const;
    const read = vi.fn<FindingFixAPI["read"]>().mockRejectedValueOnce(new Error("Read unavailable")).mockResolvedValue({
      items: [], attempts: [], writable_proposal_ids: [],
    });
    const { user } = fixture(finding, { fixAPI: { read, submit: vi.fn(), review: vi.fn() } });
    expect(await screen.findByRole("alert")).toHaveTextContent("Fix proposals could not be loaded.");
    expect(screen.queryByRole("heading", { name: "Link Dockerfile source and build evidence" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retry fix proposals" }));
    expect(await screen.findByRole("heading", { name: "Link Dockerfile source and build evidence" })).toBeVisible();
    expect(read).toHaveBeenCalledTimes(2);
  });

  it("keeps an abbreviated Fix location available for selection and handoff", async () => {
    const location = `registry.example.com/platform/support-api@sha256:${"a".repeat(64)}`;
    const finding = { ...base, finding_type: "code", occurrences: [{ ...first, location }] } as const;
    const { user } = fixture(finding);
    await user.click(await screen.findByRole("checkbox", { name: location }));
    await user.click(screen.getByText("Full location", { selector: "summary" }));
    expect(screen.getByText(location, { selector: "code" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Review handoff" }));
    expect(screen.getByRole("region", { name: "Handoff preview" })).toHaveTextContent(location);
  });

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
    ["containers", "Base image review", "Dockerfile:1", "assess the new workload image digest"],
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

  it("T-F13 shows a closed ticket as a request for production verification", async () => {
    const finding: Finding = {
      ...base, finding_type: "cloud", current_ticket_id: "TRACK-42",
      ticket_verification_request: { delivery_id: id(14), closed_at: now, requested_at: now },
    };
    fixture(finding);
    const verification = await screen.findByRole("region", { name: "Production verification" });
    expect(verification).toHaveTextContent("Ticket TRACK-42 closed");
    expect(verification).toHaveTextContent("Independent production evidence is pending.");
  });

  it("T-F16 resubmits revised Cloud review instructions under the same attempt", async () => {
    const revision = `sha256:${"a".repeat(64)}`;
    const finding: Finding = { ...base, finding_type: "cloud", occurrences: [{ ...first, revision, location: "AWS / billing fixture role" }] };
    const plan = {
      occurrence_id: first.id, account_id: "123456789012", resource_id: "billing-fixture-role", revision,
      current_state: "Named attachment exists", desired_state: "Named attachment removed", rollback: "Restore the named attachment", read_back: "Check the named attachment",
    };
    const proposal: FindingFixProposal = { id: id(12), finding_id: finding.id, category: "cloud", version: 1, confidence: "owner_review", reason: "Review the named attachment", cloud: plan };
    const attempt: FindingFixAttempt = {
      id: id(14), finding_id: finding.id, proposal_id: proposal.id, actor_id: id(15), proposal_version: 1, version: 2, state: "changes_requested",
      revision, selection: { occurrence_ids: [first.id] }, external_receipt: null, verification: "pending", cloud_plan: plan,
      review_feedback: "Clarify the independent read-back",
      available_actions: ["resubmit"], created_at: now, updated_at: now,
    };
    const amended: FindingFixAttempt = { ...attempt, version: 3, state: "awaiting_owner", available_actions: [], review_feedback: undefined, cloud_plan: { ...plan, read_back: "Check the role and its named attachment" } };
    const work = { items: [proposal], attempts: [attempt], writable_proposal_ids: [proposal.id] };
    const fixAPI = {
      read: vi.fn<FindingFixAPI["read"]>().mockResolvedValueOnce(work).mockResolvedValue({ ...work, attempts: [amended] }),
      submit: vi.fn<FindingFixAPI["submit"]>(), review: vi.fn<FindingFixAPI["review"]>().mockResolvedValue(amended),
    };
    const { user } = fixture(finding, { fixAPI, canWrite: true });
    const resubmit = await screen.findByRole("button", { name: "Resubmit review" });
    expect(screen.getByText("Reviewer feedback Clarify the independent read-back")).toBeVisible();
    await user.type(screen.getByRole("textbox", { name: "Review reason" }), "Apply the reviewer’s request");
    expect(resubmit).toBeDisabled();
    const readBack = screen.getByRole("textbox", { name: "Revise required read-back" });
    await user.clear(readBack);
    await user.type(readBack, "Check the role and its named attachment");
    await user.click(resubmit);
    await screen.findByText("Check the role and its named attachment", { selector: "dd" });
    const current = await screen.findByRole("region", { name: "Current Cloud review plan" });
    expect(current).toHaveTextContent("Check the role and its named attachment");
    expect(current).toHaveTextContent("billing-fixture-role");
    expect(screen.getByRole("region", { name: "Fix attempt history" })).toHaveTextContent("Production verification pending");
    expect(screen.queryByRole("button", { name: "Approve plan" })).toBeNull();
    expect(fixAPI.submit).not.toHaveBeenCalled();
    expect(fixAPI.review).toHaveBeenCalledWith(finding.id, 2, {
      attempt_id: attempt.id, decision: "resubmit", reason: "Apply the reviewer’s request",
      amendment: { rollback: "Restore the named attachment", read_back: "Check the role and its named attachment" },
    }, { idempotencyKey: expect.any(String) });
  });

  it("T-F12 reviews the immutable manifest and registry lockfile change before drafting", async () => {
    const revision = "1".repeat(40);
    const packageName = "@fixture/request-kit";
    const edit = (name: string, line: number, before: string, after: string) => ({
      path: `service/${name}`, start_line: line, before_digest: `sha256:${"a".repeat(64)}`, before: [before], after: [after],
    });
    const finding: Finding = { ...base, finding_type: "dependencies", occurrences: [{ ...first, revision, location: "service/package-lock.json" }] };
    const proposal: FindingFixProposal = {
      id: id(12), finding_id: finding.id, category: "dependencies", version: 1, confidence: "high", reason: "Compatible pinned npm patch",
      dependency: { package: packageName, advisory: "FIXTURE-26", current: "2.4.1", replacement: "2.4.2", transitive_changes: [] },
      source: { source: { repository_id: id(13), revision }, validation: "Confirm same-revision CI and package rescan", targets: [{
        occurrence_id: first.id, edits: [
          edit("package-lock.json", 7, `"${packageName}": "2.4.1"`, `"${packageName}": "2.4.2"`),
          edit("package-lock.json", 12, '"resolved": "https://registry.npmjs.org/@fixture/request-kit/-/request-kit-2.4.1.tgz"', '"resolved": "https://registry.npmjs.org/@fixture/request-kit/-/request-kit-2.4.2.tgz"'),
          edit("package.json", 4, `"${packageName}": "2.4.1"`, `"${packageName}": "2.4.2"`),
        ],
      }] },
    };
    const fixAPI = {
      read: vi.fn<FindingFixAPI["read"]>().mockResolvedValue({ items: [proposal], attempts: [], writable_proposal_ids: [proposal.id] }),
      submit: vi.fn<FindingFixAPI["submit"]>(), review: vi.fn<FindingFixAPI["review"]>(),
    };
    const { user } = fixture(finding, { fixAPI, canWrite: true });
    await user.click(await screen.findByRole("button", { name: "Review exact diff" }));
    const diff = screen.getByRole("region", { name: "Selected fix preview" });
    expect(diff).toHaveTextContent("service/package.json:4");
    expect(diff).toHaveTextContent("service/package-lock.json:12");
    expect(diff).toHaveTextContent("request-kit-2.4.1.tgz");
    expect(diff).toHaveTextContent("request-kit-2.4.2.tgz");
    expect(screen.getByText("Confirm same-revision CI and package rescan")).toBeVisible();
    expect(within(diff).getByRole("button", { name: "Request draft pull request" })).toBeEnabled();
    expect(fixAPI.submit).not.toHaveBeenCalled();
  });

  it("T-F11, T-F14 retries the first reviewed file and explicitly adds the second to the recorded draft", async () => {
    const { finding, proposal, revision, receipt, work } = codeDraftFixture();
    const addition: FindingFixAttempt = { ...receipt, id: id(16), selection: { occurrence_ids: [second.id] } };
    const fixAPI = {
      read: vi.fn<FindingFixAPI["read"]>().mockResolvedValueOnce(work).mockResolvedValueOnce({ ...work, attempts: [receipt] })
        .mockResolvedValue({ ...work, attempts: [addition, receipt] }),
      submit: vi.fn<FindingFixAPI["submit"]>().mockRejectedValueOnce(new APITransportError("timeout", "Response lost"))
        .mockResolvedValueOnce(receipt).mockResolvedValue(addition),
      review: vi.fn<FindingFixAPI["review"]>(),
    };
    const { user } = fixture(finding, { fixAPI, canWrite: true });
    await user.click(await screen.findByRole("checkbox", { name: first.location }));
    await user.click(screen.getByRole("button", { name: "Review exact diff" }));
    const preview = screen.getByRole("region", { name: "Selected fix preview" });
    expect(preview).toHaveTextContent("src/contact.ts:42 - log(contact, email) + log(contact)");
    expect(preview).not.toHaveTextContent("src/profile.ts");
    await user.click(within(preview).getByRole("button", { name: "Request draft pull request" }));
    await user.click(await screen.findByRole("button", { name: "Retry original fix submission" }));
    const history = await screen.findByRole("region", { name: "Fix attempt history" });
    expect(history).toHaveTextContent("Production verification pending");
    expect(history).toHaveTextContent(first.location);
    expect(history).not.toHaveTextContent(second.location);
    expect(within(history).getByRole("link", { name: "Open draft pull request" })).toHaveAttribute("href", receipt.external_receipt);
    expect(fixAPI.submit.mock.calls[0]).toEqual([finding.id, proposal.version, { proposal_id: proposal.id, revision, occurrence_ids: [first.id] }, { idempotencyKey: expect.any(String) }]);
    expect(fixAPI.submit.mock.calls[1]).toEqual(fixAPI.submit.mock.calls[0]);

    expect(screen.getByRole("link", { name: "Recorded draft pull request" })).toHaveAttribute("href", receipt.external_receipt);
    const remaining = screen.getByRole("group", { name: "Remaining eligible locations" });
    expect(remaining).toHaveTextContent(`${first.location} · Included in the recorded draft`);
    await user.click(within(remaining).getByRole("checkbox", { name: second.location }));
    await user.click(screen.getByRole("button", { name: "Review additional changes" }));
    const additionPreview = screen.getByRole("region", { name: "Selected fix preview" });
    expect(additionPreview).toHaveTextContent("src/profile.ts:76 - log(profile, email) + log(profile)");
    expect(additionPreview).not.toHaveTextContent("src/contact.ts");
    expect(additionPreview).toHaveTextContent("Zasp checks that the recorded draft still matches the proposal before adding the selected changes.");
    await user.click(within(additionPreview).getByRole("button", { name: "Add selected changes to draft" }));

    expect(await screen.findByText("All eligible locations are included in the recorded draft.", { exact: false })).toBeVisible();
    const completedHistory = screen.getByRole("region", { name: "Fix attempt history" });
    expect(completedHistory).toHaveTextContent(first.location);
    expect(completedHistory).toHaveTextContent(second.location);
    expect(within(completedHistory).getAllByText("Production verification pending", { exact: false })).toHaveLength(2);
    for (const link of within(completedHistory).getAllByRole("link", { name: "Open draft pull request" })) {
      expect(link).toHaveAttribute("href", receipt.external_receipt);
    }
    expect(fixAPI.submit.mock.calls[2]).toEqual([finding.id, proposal.version, { proposal_id: proposal.id, revision, occurrence_ids: [second.id] }, { idempotencyKey: expect.any(String) }]);
    expect(fixAPI.submit.mock.calls[2][3]).not.toEqual(fixAPI.submit.mock.calls[0][3]);
  });

  it.each([
    { external_receipt: "https://github.com/fixture/selected/pull/43" },
    { revision: "2".repeat(40) },
    { proposal_version: 1 },
    { state: "queued" as const, external_receipt: null },
  ])("T-F14 withholds the addition affordance when draft history differs by %o", async (change) => {
    const { finding, receipt, work } = codeDraftFixture();
    const differing: FindingFixAttempt = { ...receipt, id: id(16), selection: { occurrence_ids: [second.id] }, ...change };
    const fixAPI = {
      read: vi.fn<FindingFixAPI["read"]>().mockResolvedValue({ ...work, attempts: [receipt, differing] }),
      submit: vi.fn<FindingFixAPI["submit"]>(), review: vi.fn<FindingFixAPI["review"]>(),
    };
    const { user } = fixture(finding, { fixAPI, canWrite: true });
    await user.click(await screen.findByRole("checkbox", { name: second.location }));
    await user.click(screen.getByRole("button", { name: "Review exact diff" }));
    expect(screen.queryByRole("link", { name: "Recorded draft pull request" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Add selected changes to draft" })).toBeNull();
    expect(fixAPI.submit).not.toHaveBeenCalled();
  });

  it.each([{ disposition: "accepted_exception" as const }, { revision: "2".repeat(40) }])(
    "T-F14 excludes an outstanding location after its eligibility changes to %o", async (change) => {
      const { finding, receipt, work, revision } = codeDraftFixture();
      const changed: Finding = { ...finding, occurrences: [{ ...first, revision }, { ...second, revision, ...change }] };
      const fixAPI = {
        read: vi.fn<FindingFixAPI["read"]>().mockResolvedValue({ ...work, attempts: [receipt] }),
        submit: vi.fn<FindingFixAPI["submit"]>(), review: vi.fn<FindingFixAPI["review"]>(),
      };
      const { user } = fixture(changed, { fixAPI, canWrite: true });
      const outstanding = await screen.findByRole("checkbox", { name: second.location });
      expect(outstanding).toBeDisabled();
      await user.click(outstanding);
      expect(screen.getByRole("button", { name: "Review additional changes" })).toBeDisabled();
      expect(screen.queryByRole("button", { name: "Add selected changes to draft" })).toBeNull();
      expect(fixAPI.submit).not.toHaveBeenCalled();
    },
  );

  it("T-F15 reviews the exact selected digest and requires fresh source and write eligibility", async () => {
    const revision = "1".repeat(40);
    const current = `sha256:${"a".repeat(64)}`;
    const patch = `sha256:${"b".repeat(64)}`;
    const minor = `sha256:${"c".repeat(64)}`;
    const editFor = (digest: string) => ({
      path: "Dockerfile", start_line: 1, before_digest: `sha256:${"d".repeat(64)}`,
      before: [`FROM fixture/image@${current}`], after: [`FROM fixture/image@${digest}`],
    });
    const finding: Finding = { ...base, finding_type: "containers", occurrences: [
      { ...first, revision, location: "Dockerfile:1" },
      { ...second, surface: "runtime", location: "Production support workload" },
    ] };
    const proposal: FindingFixProposal = {
      id: id(12), finding_id: finding.id, category: "containers", version: 1, confidence: "high", reason: "Compare qualified base images",
      source: { source: { repository_id: id(13), revision }, validation: "Run image checks", targets: [{ occurrence_id: first.id, edits: [] }] },
      container: { current_digest: current, occurrence_id: first.id, source_binding_id: id(14), candidates: [
        { id: "patch", label: "Patch image", replacement_digest: patch, fixed: 4, remaining: 1, introduced: 0, compatibility: "Same runtime family", edit: editFor(patch) },
        { id: "minor", label: "Minor image", replacement_digest: minor, fixed: 5, remaining: 0, introduced: 1, compatibility: "Compatibility checks needed", edit: editFor(minor) },
      ] },
    };
    const initial: FindingFixWork = { items: [proposal], attempts: [], writable_proposal_ids: [] };
    const receipt: FindingFixAttempt = {
      id: id(15), finding_id: finding.id, proposal_id: proposal.id, proposal_version: 1, version: 2, actor_id: id(16), revision,
      selection: { occurrence_ids: [first.id], candidate_id: "minor" }, state: "draft_opened", verification: "pending", available_actions: [],
      external_receipt: "https://github.com/fixture/image/pull/23", created_at: now, updated_at: now,
    };
    const fixAPI = {
      read: vi.fn<FindingFixAPI["read"]>().mockResolvedValue(initial),
      submit: vi.fn<FindingFixAPI["submit"]>().mockResolvedValue(receipt), review: vi.fn<FindingFixAPI["review"]>(),
    };
    const { user, api } = fixture(finding, { fixAPI, canWrite: true });
    const clipboard = vi.spyOn(navigator.clipboard, "writeText");
    const candidate = await screen.findByRole("combobox", { name: "Replacement image" });
    expect(screen.getByText("Production support workload")).toBeVisible();
    expect(screen.getByText(/4 fixed · 1 remaining · 0 introduced/)).toHaveTextContent(patch);
    await user.click(screen.getByRole("button", { name: "Review exact diff" }));
    expect(screen.getByRole("region", { name: "Selected fix preview" })).toHaveTextContent(`Dockerfile:1 - FROM fixture/image@${current} + FROM fixture/image@${patch}`);
    await user.selectOptions(candidate, "minor");
    expect(screen.queryByRole("region", { name: "Selected fix preview" })).toBeNull();
    expect(screen.getByText(/5 fixed · 0 remaining · 1 introduced/)).toHaveTextContent(minor);
    await user.click(screen.getByRole("button", { name: "Review exact diff" }));
    const preview = screen.getByRole("region", { name: "Selected fix preview" });
    expect(preview).toHaveTextContent(`+ FROM fixture/image@${minor}`);
    expect(preview).not.toHaveTextContent(patch);
    await user.click(within(preview).getByRole("button", { name: "Copy instructions" }));
    expect(clipboard).toHaveBeenCalledWith(expect.stringContaining(`Replacement base digest ${minor}`));
    expect(clipboard.mock.lastCall?.[0]).toContain("assess the new workload image digest, then confirm the affected production workload runs that exact image");
    expect(clipboard.mock.lastCall?.[0]).not.toContain(patch);
    expect(within(preview).queryByRole("button", { name: "Request draft pull request" })).toBeNull();
    expect(fixAPI.submit).not.toHaveBeenCalled();

    fixAPI.read.mockResolvedValue({ ...initial, writable_proposal_ids: [proposal.id] });
    await user.click(screen.getByRole("button", { name: "Reload finding" }));
    await user.selectOptions(await screen.findByRole("combobox", { name: "Replacement image" }), "minor");
    await user.click(screen.getByRole("button", { name: "Review exact diff" }));
    fixAPI.read.mockResolvedValue({ ...initial, attempts: [receipt], writable_proposal_ids: [proposal.id] });
    await user.click(screen.getByRole("button", { name: "Request draft pull request" }));
    const history = await screen.findByRole("region", { name: "Fix attempt history" });
    expect(history).toHaveTextContent("Production verification pending");
    expect(fixAPI.submit).toHaveBeenCalledExactlyOnceWith(finding.id, 1, {
      proposal_id: proposal.id, revision, occurrence_ids: [first.id], candidate_id: "minor",
    }, { idempotencyKey: expect.any(String) });

    api.getFinding.mockResolvedValue({ value: { ...finding, version: 2, occurrences: [{ ...first, revision: "2".repeat(40) }] }, version: '"2"' });
    await user.click(screen.getByRole("button", { name: "Reload finding" }));
    expect(await screen.findByText(/confirm the Dockerfile revision and build evidence for the current occurrence/)).toBeVisible();
    expect(screen.getByRole("button", { name: "Review exact diff" })).toBeDisabled();
    expect(screen.queryByRole("button", { name: "Request draft pull request" })).toBeNull();
    clipboard.mockRestore();
  });
});
