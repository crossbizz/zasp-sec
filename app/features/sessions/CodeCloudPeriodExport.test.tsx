import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { expect, it, vi } from "vitest";
import { createAPIClient } from "../../../apps/web/api/client";
import { CodeCloudPeriodExport } from "./CodeCloudPeriodExport";

const boundary = {
  organizationID: "pid_10000001-0000-4000-8000-000000000001", workspaceID: "pid_10000002-0000-4000-8000-000000000002",
  environmentID: "pid_10000003-0000-4000-8000-000000000003", principalID: "pid_10000004-0000-4000-8000-000000000004",
  generation: 1, canExport: true, permitted: true, fresh: true, isCurrent: () => true,
};
const id = "pid_10000005-0000-4000-8000-000000000005";

it("T-E03 captures a scoped period and rechecks permission for download", async () => {
  const user = userEvent.setup();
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
  expect(screen.getByText("This snapshot predates recorded SLA and control-coverage history.")).toBeVisible();
  expect(screen.getByLabelText("Evidence snapshot ID")).toHaveValue(id);
  await user.click(screen.getByRole("button", { name: "Download evidence JSON" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("period export is unavailable");
  expect(screen.queryByText(/1 of 2 eligible assets assessed/)).toBeNull();
  expect(fetch).toHaveBeenCalledTimes(2);
});

it("T-E07 reports both owners at their dated cutoffs, preserves the original SLA, and identifies the scoped control gap", async () => {
  const pid = (suffix: number) => `pid_20000001-0000-4000-8000-${String(suffix).padStart(12, "0")}`;
  const start = "2026-01-01T00:00:00Z";
  const end = "2026-01-31T00:00:00Z";
  const discovered = "2025-12-30T00:00:00Z";
  const reassigned = "2026-01-14T00:00:00Z";
  const due = "2026-01-07T00:00:00Z";
  const approved = "2026-01-22T00:00:00Z";
  const expires = "2026-02-14T00:00:00Z";
  const baseOccurrence = { evidence_id: pid(20), first_seen: discovered, last_seen: approved, sla_due: due, surface: "repository", disposition_at_capture: "verified" };
  const knownState = { finding_id: pid(22), owner_state: "assigned", evidence_id: pid(20) };
  const unknownState = { finding_id: pid(25), owner_state: "unknown", sla_state: "unknown" };
  const counts = { occurrences: 1, overdue: 0, within_sla: 0, verified_on_time: 0, verified_late: 0, unknown: 0, scoped_exceptions: 0 };
  const fetch = vi.fn(async (request: Request) => {
    const period = await request.json() as { period_start: string; period_end: string };
    expect(period).toEqual({ period_start: start, period_end: end });
    return Response.json({
      ...period, id, schema: "code-cloud-period.v1", organization_id: boundary.organizationID, workspace_id: boundary.workspaceID,
      environment_id: boundary.environmentID, export_actor: boundary.principalID, eligible_assets: 2, assessed_assets: 1,
      unknown_assets: 1, scoped_exceptions: 0,
      assets: [
        { id: pid(27), name: "Support API", kind: "repository", assessment_status: "complete", assessment_id: pid(28), assessed_at: approved },
        { id: pid(29), name: "Unassessed shared image", kind: "image", assessment_status: "unknown" },
      ],
      occurrences: [
        { ...baseOccurrence, id: pid(21), finding_id: pid(22),
          sla_at_start: { ...knownState, owner: "Support Platform", owner_recorded_at: discovered, sla_state: "within_sla", disposition: "active", disposition_recorded_at: discovered },
          sla_at_end: { ...knownState, owner: "Billing Platform", owner_recorded_at: reassigned, sla_state: "overdue", disposition: "accepted_exception", disposition_recorded_at: approved, exception_expires_at: expires },
          owner_history: [{ finding_id: pid(22), recorded_at: reassigned, owner_state: "assigned", owner: "Billing Platform" }],
        },
        { ...baseOccurrence, id: pid(24), finding_id: pid(25), sla_at_start: unknownState, sla_at_end: unknownState, owner_history: [] },
      ],
      sla_by_owner: [
        { ...counts, cutoff: "start", owner_state: "assigned", owner: "Support Platform", within_sla: 1 },
        { ...counts, cutoff: "start", owner_state: "unknown", unknown: 1 },
        { ...counts, cutoff: "end", owner_state: "assigned", owner: "Billing Platform", overdue: 1, scoped_exceptions: 1 },
        { ...counts, cutoff: "end", owner_state: "unknown", unknown: 1 },
      ],
      control_review: { framework: "soc2_security", control_id: "soc2_security-findings", label: "Finding review", evidence_scope: "assessment_coverage_for_finding_review", as_of: "2026-01-31T00:00:00+00:00" },
      remediation_reliability: {
        draft_links: 1, draft_link_latency_seconds_p95: 120, delivery_claims: 2, delivery_reclaims: 1, attempts_with_delivery_claim: 1,
        deployment_observations: 4, mixed_rollout_observations: 2, verified_occurrences: 1, reopened_occurrences: 1,
        time_to_verify_seconds_p95: 4860, time_to_verify_samples: 1, deployment_targets_with_evidence: 1,
        stale_deployment_targets: 0, stale_deployment_age_seconds_p95: null, fresh_mixed_deployment_targets: 1, mixed_observation_age_seconds_p95: 300,
        completed_github_assessments: 2, unattributed_github_assessments: 1, github_assessment_turnaround_seconds_p95: 180, assessed_applications: 1,
        check_publication_samples: 0, check_publication_latency_seconds_p95: null, required_failure_checks: 0,
        weekly_rollout_activity: [{ week_start: "2026-01-19T00:00:00+00:00", active_routing_owners: 1, verified: 1, verified_with_owner: 1 }],
        unmeasured: { pr_merges: "qualified_merge_receipt_unavailable", check_latency_p95: "qualified_check_sample_unavailable",
          false_blocks: "independent_block_labels_unavailable", cost_per_assessed_application: "attributed_cost_unavailable" },
      },
    });
  });
  render(<CodeCloudPeriodExport client={createAPIClient({ fetch })} boundary={boundary} />);
  fireEvent.change(screen.getByLabelText("Start date"), { target: { value: start.slice(0, 10) } });
  fireEvent.change(screen.getByLabelText("End date"), { target: { value: end.slice(0, 10) } });
  await act(async () => { fireEvent.click(screen.getByRole("button", { name: "Capture evidence snapshot" })); });
  const sla = screen.getByRole("region", { name: "SLA by routing owner" });
  expect(within(sla).getByRole("row", { name: /Start Support Platform/ })).toBeVisible();
  expect(within(sla).getByRole("row", { name: /End Billing Platform/ })).toBeVisible();
  expect(within(sla).getByRole("row", { name: /End Historical owner unknown/ })).toBeVisible();
  fireEvent.click(within(sla).getByText("Occurrence clocks and owner history"));
  const occurrence = within(sla).getByRole("row", { name: new RegExp(pid(21)) });
  expect(occurrence.querySelector(`time[datetime="${due}"]`)).toBeVisible();
  expect(occurrence.querySelector(`time[datetime="${reassigned}"]`)).toBeVisible();
  expect(occurrence.querySelector(`time[datetime="${expires}"]`)).toBeVisible();
  expect(within(occurrence).getByText("Overdue · Billing Platform")).toBeVisible();
  const control = screen.getByRole("region", { name: "SOC 2 control evidence and gaps" });
  expect(within(control).getByRole("row", { name: /Unassessed shared image.*Coverage gap.*No dated assessment evidence/ })).toBeVisible();
  expect(within(control).getByRole("row", { name: /Support API.*Assessed/ }).querySelector(`time[datetime="${approved}"]`)).toBeVisible();
  const reliability = screen.getByRole("region", { name: "Remediation reliability" });
  expect(within(reliability).getByText("2 claims across 1 attempt · 1 reclaim")).toBeVisible();
  expect(within(reliability).getByText("1 verified occurrence transition · 1 reopened")).toBeVisible();
  expect(within(reliability).getByText("Unmeasured · No qualified check samples")).toBeVisible();
  expect(within(reliability).getByText("Unmeasured · No attributed service costs")).toBeVisible();
  expect(within(reliability).getByText("1 · 1 GitHub assessment without a dated application link")).toBeVisible();
  expect(within(within(reliability).getByRole("table")).getAllByRole("row")).toHaveLength(2);
});
