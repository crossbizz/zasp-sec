import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { decodeFinding } from "../../../apps/web/api/decoders";
import type { Finding, FindingVerificationReceipt, FindingVerificationStatus } from "../../../apps/web/api/generated";
import { FindingVerification } from "./FindingVerification";

const id = (n: number) => `pid_20000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const observed = "2026-12-02T00:00:00Z";
const recorded = "2026-12-02T00:01:00Z";
const receipt: FindingVerificationReceipt = { id: "sha256:" + "a".repeat(64), digest: "sha256:" + "b".repeat(64), assessment_evidence_id: id(10),
  deployment_evidence_id: id(11), disposition: "verified", observed_at: observed, recorded_at: recorded };
const reopenedReceipt: FindingVerificationReceipt = { id: "sha256:" + "c".repeat(64), digest: "sha256:" + "d".repeat(64), disposition: "reopened",
  deployment_evidence_id: id(14), observed_at: "2026-12-02T16:00:00-08:00", recorded_at: "2026-12-02T16:01:00-08:00" };
const status: FindingVerificationStatus = { change_progress: "merged", coverage: "partial", coverage_reason: "rollout_incomplete", disposition: "open",
  currently_verified: false, eligible: 3, on_replacement: 2, observed_at: observed };
const occurrence = { id: id(12), surface: "runtime", location: "production/support-api", first_seen: observed, last_seen: observed,
  severity: "high", disposition: "active", evidence_ids: [id(11)] } as const;
const finding = { id: id(16), source: "code_cloud", title: "Dependency update", severity: "high", status: "open", evidence_ids: [id(11)], risk_factors: [],
  version: 1, created_at: observed, updated_at: observed, occurrences: [occurrence], production_verification: [{ occurrence_id: occurrence.id, status, history: [] }] } as const;

function withVerification(state: FindingVerificationStatus, history: readonly FindingVerificationReceipt[] = []): Finding {
  return decodeFinding({ ...finding, production_verification: [{ occurrence_id: occurrence.id, status: state, history }] });
}

describe("T-F13 shared production verification history", () => {
  it("distinguishes merged, partial, complete, stale and reopened production evidence", () => {
    const view = render(<FindingVerification finding={withVerification(status)} />);
    expect(screen.getByText("Merged")).toBeVisible();
    expect(screen.getByText("2 of 3 eligible replicas on the replacement")).toBeVisible();
    expect(screen.getByText("Verification pending")).toBeVisible();
    const verified = { ...status, coverage: "current", coverage_reason: undefined, on_replacement: 3, disposition: "verified", currently_verified: true,
      last_verification: receipt } as const;
    view.rerender(<FindingVerification finding={withVerification(verified, [receipt])} />);
    const current = screen.getByRole("region", { name: occurrence.location });
    expect(within(current).getByText("Verified", { selector: "dd" })).toBeVisible();
    expect(within(current).getByText("3 of 3 eligible replicas on the replacement")).toBeVisible();
    expect(within(current).getByText(receipt.id, { selector: "p code" })).toBeVisible();
    view.rerender(<FindingVerification finding={withVerification({ ...verified, coverage: "unknown", coverage_reason: "deployment_evidence_stale", currently_verified: false }, [receipt])} />);
    expect(screen.getByText("Verification pending")).toBeVisible();
    expect(screen.getByText(/Production evidence is stale/)).toBeVisible();
    expect(screen.getByText(receipt.id, { selector: "p code" })).toBeVisible();
    view.rerender(<FindingVerification finding={withVerification({ ...status, disposition: "reopened", on_replacement: 0, last_verification: receipt }, [reopenedReceipt, receipt])} />);
    expect(screen.getByText("Reopened", { selector: "dd" })).toBeVisible();
    expect(screen.getByText(receipt.id, { selector: "p code" })).toBeVisible();
  });

  it("keeps a closed ticket and an approved plan pending", () => {
    const view = render(<FindingVerification finding={withVerification({ ...status, change_progress: "ticket_closed" })} />);
    expect(screen.getByText("Ticket closed")).toBeVisible();
    expect(screen.getByText("Verification pending")).toBeVisible();
    view.rerender(<FindingVerification finding={withVerification({ ...status, change_progress: "plan_approved" })} />);
    expect(screen.getByText("Cloud plan approved")).toBeVisible();
    expect(screen.getByText("Verification pending")).toBeVisible();
  });

  it("T-E02 shows scoped ticket closure evidence with production still pending", () => {
    const request = { delivery_id: id(54), closed_at: "2026-12-02T00:01:00+00:00", requested_at: observed };
    expect(() => decodeFinding({ ...finding, ticket_verification_request: request })).toThrow("schema mismatch");
    const ticketFinding = { ...finding, current_ticket_id: "SEC-123", production_verification: [] };
    expect(() => decodeFinding({ ...ticketFinding, ticket_verification_request: { ...request, closed_at: "2026-12-02T00:01:01Z" } })).toThrow("schema mismatch");
    render(<FindingVerification finding={decodeFinding({ ...ticketFinding, ticket_verification_request: request })} />);
    expect(screen.getByRole("heading", { name: "Ticket SEC-123 closed" })).toBeVisible();
    expect(screen.getByText(/Production verification requested/)).toBeVisible();
    expect(screen.getByText("Independent production evidence is pending.")).toBeVisible();
  });

  it("rejects histories bound to another occurrence or incomplete current verification", () => {
    expect(() => decodeFinding({ ...finding, production_verification: [{ occurrence_id: id(50), status, history: [] }] })).toThrow("schema mismatch");
    expect(() => withVerification({ ...status, currently_verified: true })).toThrow("schema mismatch");
    expect(() => withVerification(status, [{ ...receipt, assessment_evidence_id: undefined }])).toThrow("schema mismatch");
  });

  it("retains the replacement assessment evidence when an affected digest reopens verification", () => {
    const affectedReceipt = { ...reopenedReceipt, assessment_evidence_id: id(51) };
    const reopened = { ...status, coverage: "current", coverage_reason: undefined, on_replacement: 3, advisory_impact: "affected",
      disposition: "reopened", last_verification: receipt } as const;
    render(<FindingVerification finding={withVerification(reopened, [affectedReceipt, receipt])} />);
    expect(screen.getByText("Reopened", { selector: "dd" })).toBeVisible();
    expect(screen.getByText("Affected", { selector: "dd" })).toBeVisible();
    fireEvent.click(screen.getByText("Verification history"));
    const receiptRow = screen.getByText(affectedReceipt.id).closest("li")!;
    expect(within(receiptRow).getByText(affectedReceipt.assessment_evidence_id)).toBeVisible();
  });
});
