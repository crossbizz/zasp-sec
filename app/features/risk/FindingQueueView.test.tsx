import { useEffect, type ReactNode } from "react";
import { act, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { createAPIClient } from "../../../apps/web/api/client";
import type { FindingBucket, FindingOccurrence, GroupedFinding } from "../../../apps/web/api/finding-queue";
import { APIProvider, useAPI } from "../../api/APIProvider";
import { ProductionRiskView } from "./ProductionRiskView";
import { fixLocation } from "./fix-links";

const id = (n: number) => `pid_10000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const scope = { organizationID: id(101), workspaceID: id(102), environmentID: id(103) };
const old = "2026-11-09T00:00:00Z";
const recent = "2026-12-02T00:00:00Z";
const windowStart = "2026-11-27T00:00:00Z";
const windowEnd = "2026-12-04T00:00:00Z";
const marker = "fixture-secret-handled-by-evidence-redaction";

function group(n: number, bucket: FindingBucket, firstSeen: string, count: number, owner: string): GroupedFinding {
  const application = owner === "Support Platform" ? "Support Assistant" : "Billing Worker";
  const evidenceID = id(300 + n);
  return {
    id: id(n), source: "posture", title: `Advisory ${n}`, version: 1, ...(n === 1 && { rule: "ZADV-026" }),
    severity: "high", status: bucket === "verified" ? "resolved" : "open",
    evidence_ids: [evidenceID], risk_factors: [], priority: "high", owner, application,
    first_seen: firstSeen, updated_at: recent, created_at: firstSeen, sla_due: windowEnd,
    finding_type: owner === "Support Platform" ? "dependencies" : "code",
    ...(bucket === "verified" && { verified_at: recent }),
    refinement: {
      bucket,
      reason: bucket === "prioritized" ? "A current workload reports the matching dependency." : "Review the source evidence.",
      rule_version: "code-cloud-v1", confidence: "high", coverage: "production",
    },
    occurrences: Array.from({ length: count }, (_, index) => ({
      id: id(1000 + n * 10 + index), surface: index === 0 ? "repository" : "runtime",
      location: n === 1 ? `support-api/package-lock.json#${marker}` : `repo-${n}/location-${index}`,
      first_seen: firstSeen, last_seen: recent, severity: "high", evidence_ids: [evidenceID],
      revision: "b".repeat(40),
      disposition: bucket === "fully_suppressed" ? "auto_ignored" : bucket === "verified" ? "verified" : "active",
    }) satisfies FindingOccurrence),
  };
}

const groups = [
  group(1, "prioritized", recent, 3, "Support Platform"),
  group(2, "prioritized", recent, 2, "Billing"),
  group(3, "prioritized", recent, 2, "Billing"),
  group(4, "prioritized", old, 2, "Support Platform"),
  group(5, "prioritized", old, 2, "Support Platform"),
  group(6, "awaiting_context", recent, 1, "Support Platform"),
  group(7, "fully_suppressed", recent, 1, "Billing"),
  group(8, "verified", old, 1, "Billing"),
] as const;

function QueryScope({ children }: { children: ReactNode }) {
  const { setQueryScope } = useAPI();
  useEffect(() => setQueryScope("finding-queue-test-scope"), [setQueryScope]);
  return children;
}

function fixture(scopeRows: readonly GroupedFinding[] = groups, onNavigate = vi.fn(), selectedID?: string, authorized = () => true, canWrite = false) {
  const reviewReason = "Platform maintains this job.";
  const sourceSuggestion = { kind: "suggestion", workload_id: id(452), repository_id: id(453), repository_name: "northstar-labs/batch-export",
    basis: "workload_repository_name_match", basis_digest: `sha256:${"b".repeat(64)}`, version: 1 };
  let sourceLink: object = sourceSuggestion;
  let firstReviewKey: string | null = null;
  const fetch = vi.fn(async (request: Request) => {
    const url = new URL(request.url);
    const query = url.searchParams;
    if (url.pathname === "/api/v1/agents") return json({ items: [], page_info: { has_more: false, next_cursor: null } });
    if (!authorized()) return json({
      code: "authorization_rejected", message: "Authorization rejected", correlation_id: id(201), retryable: false,
    }, { status: 403 });
    if (url.pathname === `/api/v1/advisory-impact/${id(452)}/source-links/${id(453)}/review`) {
      expect(request.method).toBe("POST");
      expect(request.headers.get("If-Match")).toBe('"1"');
      expect(request.headers.get("X-CSRF-Token")).toBe("source-review-csrf");
      const body = await request.json();
      expect(body).toEqual({ basis_digest: sourceSuggestion.basis_digest, reason: reviewReason });
      const key = request.headers.get("Idempotency-Key");
      expect(key).toBeTruthy();
      sourceLink = { ...sourceSuggestion, kind: "human_source_association", version: 2, receipt_id: id(454),
        reason: reviewReason, reviewer_id: id(455), reviewed_at: recent };
      if (firstReviewKey === null) {
        firstReviewKey = key;
        throw new TypeError("Response lost before acknowledgement");
      }
      expect(key).toBe(firstReviewKey);
      return json(sourceLink, { headers: { ETag: '"2"' } });
    }
    if (url.pathname === "/api/v1/advisory-impact") {
      expect(query.get("advisory")).toBe("ZADV-026");
      const evidence = { finding_id: groups[0].id, occurrence_id: groups[0].occurrences![1].id, container_name: "api",
        digest: `sha256:${"a".repeat(64)}`, deployment_observed_at: recent, assessment_observed_at: recent, fresh_until: new Date(Date.now() + 60_000).toISOString() };
      return json({ advisory: "ZADV-026", items: [
        { workload_id: id(450), workload_kind: "runtime", workload_name: "Support Assistant", impact: "affected", evidence: { ...evidence, impact: "affected" } },
        { workload_id: id(451), workload_kind: "asset", workload_name: "Billing Worker", impact: "unknown", evidence: { ...evidence, impact: "assessed_without_match" } },
        { workload_id: id(452), workload_kind: "runtime", workload_name: "batch-export", impact: "unknown", source_link: sourceLink },
      ], page_info: { has_more: false, next_cursor: null } });
    }
    if (url.pathname.startsWith("/api/v1/findings/")) {
      const result = scopeRows.find(finding => url.pathname === `/api/v1/findings/${finding.id}`);
      return result ? json(result, { headers: { ETag: '"1"' } }) : json({
        code: "not_found", message: "Resource not found", correlation_id: id(201), retryable: false,
      }, { status: 404 });
    }
    expect(url.pathname).toBe("/api/v1/findings");
    const scoped = scopeRows.filter(finding =>
      (!query.has("q") || finding.title.toLowerCase().includes((query.get("q") ?? "").toLowerCase())) &&
      (!query.has("advisory") || finding.finding_type === "dependencies" && finding.rule === query.get("advisory")) &&
      (!query.has("team") || finding.owner === query.get("team")) &&
      (!query.has("application") || finding.application === query.get("application")) &&
      (!query.has("type") || finding.finding_type === query.get("type")));
    const count = (predicate: (finding: GroupedFinding) => boolean) => scoped.filter(predicate).length;
    const open = (finding: GroupedFinding) => ["prioritized", "awaiting_context"].includes(finding.refinement.bucket);
    const ignored = (finding: GroupedFinding) => finding.occurrences?.some(occurrence => occurrence.disposition === "auto_ignored");
    const discovered = (finding: GroupedFinding) => finding.first_seen >= windowStart && finding.first_seen < windowEnd;
    const verified = (finding: GroupedFinding) => finding.verified_at === recent;
    const selectedQueue = query.get("queue");
    const items = scoped.filter(finding =>
      (query.get("view") === "all" || finding.refinement.bucket === "prioritized") &&
      (query.get("recent") !== "true" || discovered(finding)) &&
      (query.get("verified_recent") !== "true" || verified(finding)) &&
      (!selectedQueue || selectedQueue === finding.refinement.bucket ||
        selectedQueue === "open" && open(finding) || selectedQueue === "auto_ignored" && ignored(finding)));
    return json({
      items,
      page_info: { has_more: false, next_cursor: null },
      summary: {
        total_groups: scoped.length, prioritized_groups: count(finding => finding.refinement.bucket === "prioritized"),
        awaiting_context_groups: count(finding => finding.refinement.bucket === "awaiting_context"),
        fully_suppressed_groups: count(finding => finding.refinement.bucket === "fully_suppressed"),
        verified_groups: count(finding => finding.refinement.bucket === "verified"),
        open_groups: count(open), auto_ignored_groups: count(finding => Boolean(ignored(finding))), new_groups: count(discovered),
        recently_verified_groups: count(verified), filtered_groups: items.length,
        filtered_occurrences: items.reduce((total, finding) => total + (finding.occurrences?.length ?? 0), 0),
        window_start: windowStart, window_end: windowEnd, timezone: "UTC",
      },
    });
  });
  const client = createAPIClient({ fetch, generateCorrelationID: () => id(201), getCSRFToken: () => "source-review-csrf" });
  render(<APIProvider client={client}><QueryScope>
    <ProductionRiskView path="/violations" canWrite={canWrite} onNavigate={onNavigate} selectedID={selectedID} activityScope={scope} />
  </QueryScope></APIProvider>);
  return fetch;
}

function json(value: unknown, init?: ResponseInit) {
  return new Response(JSON.stringify(value), {
    ...init, headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...init?.headers },
  });
}

describe("production findings queue", () => {
  it("leads with collection guidance when the unfiltered environment has no findings", async () => {
    fixture([]);
    expect(await screen.findByRole("heading", { name: "Start collecting finding evidence" })).toBeVisible();
    expect(screen.queryByRole("searchbox", { name: "Filter findings" })).not.toBeInTheDocument();
  });
  it("T-F04 counts both table units and reconciles the refinement breakdown", async () => {
    const user = userEvent.setup();
    fixture();
    expect(await screen.findByText("5 groups · 11 occurrences")).toBeVisible();
    expect(screen.getByRole("button", { name: "Zasp refined" })).toHaveAttribute("aria-pressed", "true");
    const table = screen.getByRole("table");
    expect(within(table).getAllByRole("row")).toHaveLength(6);
    await user.click(screen.getByRole("button", { name: "Occurrences" }));
    expect(table).toBeVisible();
    expect(within(table).getAllByRole("row")).toHaveLength(12);
    await user.click(screen.getByRole("button", { name: "Grouped" }));

    const why = screen.getByRole("button", { name: "Why refined?" });
    await user.click(why);
    const explanation = screen.getByRole("dialog", { name: "Why refined?" });
    for (const name of ["All finding groups · 8", "Prioritized · 5", "Awaiting context · 1", "Fully suppressed · 1", "Verified · 1"]) {
      expect(within(explanation).getByRole("button", { name })).toBeVisible();
    }
    await user.keyboard("{Escape}");
    expect(why).toHaveFocus();
  }, 20_000);

  it("T-F04 changes lens and discovery filters independently", async () => {
    const user = userEvent.setup();
    fixture();
    expect(await screen.findByText("5 groups · 11 occurrences")).toBeVisible();

    await user.click(screen.getByRole("button", { name: "Recently discovered" }));
    expect(await screen.findByText("3 groups · 7 occurrences")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "All findings" }));
    expect(await screen.findByText("5 groups · 9 occurrences")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Remove Recently discovered filter" }));
    expect(await screen.findByText("8 groups · 14 occurrences")).toBeVisible();
  }, 20_000);

  it("T-F04 retains type, team and search while switching lens and removing discovery date", async () => {
    const user = userEvent.setup();
    fixture();
    await screen.findByText("5 groups · 11 occurrences");
    await user.click(screen.getByRole("button", { name: "All findings" }));
    await user.click(screen.getByRole("button", { name: "Filters" }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Finding type" }), "dependencies");
    await user.click(screen.getByRole("textbox", { name: "Team" }));
    await user.paste("Support Platform");
    await user.click(screen.getByRole("searchbox", { name: "Filter findings" }));
    await user.paste("Advisory");
    await user.click(screen.getByRole("button", { name: "Recently discovered" }));
    expect(await screen.findByText("2 groups · 4 occurrences")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Zasp refined" }));
    expect(await screen.findByText("1 group · 3 occurrences")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Remove Recently discovered filter" }));
    expect(await screen.findByText("3 groups · 7 occurrences")).toBeVisible();
    expect(screen.getByRole("combobox", { name: "Finding type" })).toHaveValue("dependencies");
    expect(screen.getByRole("textbox", { name: "Team" })).toHaveValue("Support Platform");
    expect(screen.getByRole("searchbox", { name: "Filter findings" })).toHaveValue("Advisory");
  }, 25_000);

  it("keeps long finding titles and locations available in a compact default queue", async () => {
    const user = userEvent.setup();
    const finding = groups[0];
    const title = "The production support workload uses an image with an outdated dependency across its regional deployments";
    const shortDigest = "sha256:0123456789ab…abcdef";
    const digest = "sha256:" + "0123456789abcdef".repeat(4);
    const location = `registry.example.com/platform/support-api@${digest}`;
    fixture([{ ...finding, title, occurrences: [{ ...finding.occurrences![0], location }] }]);
    const opener = await screen.findByRole("button", { name: `Open ${title}` });
    const table = screen.getByRole("table");
    expect(opener).toHaveAttribute("title", title);
    expect(within(table).getByTitle(location)).toHaveTextContent(shortDigest);
    expect(within(table).getAllByRole("columnheader").map(header => header.textContent)).toEqual(["Finding", "Priority", "Status", "Owner"]);
    expect(screen.queryByRole("combobox", { name: "Finding type" })).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Columns" }));
    expect(within(table).getByRole("columnheader", { name: "First discovered" })).toBeVisible();
    await user.click(opener);
    const drawer = await screen.findByRole("dialog", { name: title });
    await user.click(within(drawer).getByRole("tab", { name: "Evidence" }));
    await user.click(within(drawer).getByTitle(location));
    await user.click(within(drawer).getByText("Full location", { selector: "summary" }));
    expect(within(drawer).getByText(location, { selector: "code" })).toBeVisible();
  });

  it("T-F04 offers to clear filters when the current scope has no matches", async () => {
    const user = userEvent.setup();
    fixture();
    await screen.findByText("5 groups · 11 occurrences");
    await user.click(screen.getByRole("searchbox", { name: "Filter findings" }));
    await user.paste("missing");
    expect(await screen.findByText("No findings match these filters.")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Clear filters" }));
    expect(await screen.findByText("5 groups · 11 occurrences")).toBeVisible();
  }, 15_000);

  it("T-F03 drills summary cards into the exact counted group sets", async () => {
    const user = userEvent.setup();
    fixture();
    await user.click(await screen.findByRole("button", { name: /^Open groups\s*6/ }));
    expect(await screen.findByText("6 groups · 12 occurrences")).toBeVisible();
    expect(screen.getByRole("button", { name: "Remove Queue filter" })).toHaveTextContent("Open groups");
    await user.click(screen.getByRole("button", { name: /^Auto-ignored\s*1/ }));
    expect(await screen.findByRole("button", { name: "Open Advisory 7" })).toBeVisible();
    expect(screen.queryByRole("button", { name: "Open Advisory 1" })).toBeNull();
    await user.click(screen.getByRole("button", { name: /^New groups\s*5/ }));
    expect(await screen.findByText("5 groups · 9 occurrences")).toBeVisible();
    expect(screen.getByRole("button", { name: "Remove Recently discovered filter" })).toBeVisible();
    await user.click(screen.getByRole("button", { name: /^Verified\s*1/ }));
    expect(await screen.findByRole("button", { name: "Open Advisory 8" })).toBeVisible();
    expect(screen.getByText("1 group · 1 occurrence")).toBeVisible();
  }, 15_000);

  it("T-F05/F08 loads scoped group evidence, restores focus and copies a handoff without raw location evidence", async () => {
    const user = userEvent.setup();
    const navigate = vi.fn();
    const writeText = vi.spyOn(navigator.clipboard, "writeText").mockRejectedValueOnce(new Error("blocked"));
    const fetch = fixture(groups, navigate);
    const opener = await screen.findByRole("button", { name: "Open Advisory 1" });
    await user.click(opener);
    const drawer = await screen.findByRole("dialog", { name: "Advisory 1" });
    expect(within(drawer).getByText(/current workload reports the matching dependency/)).toBeVisible();
    await user.click(within(drawer).getByText("Decision details", { selector: "summary" }));
    expect(within(drawer).getByText("code-cloud-v1")).toBeVisible();
    await user.click(within(drawer).getByRole("tab", { name: "Fix & verify" }));
    await user.click(within(drawer).getByRole("button", { name: "Preview fix instructions" }));
    const handoff = within(drawer).getByRole("textbox", { name: "Fix instructions" }) as HTMLTextAreaElement;
    expect(handoff.value).toContain(groups[0].id);
    expect(handoff.value).toContain(scope.environmentID);
    expect(handoff.value).toContain("Support Platform");
    expect(handoff.value).toContain("b".repeat(40));
    expect(handoff.value).toContain("Verification\n");
    expect(handoff.value).not.toContain(marker);
    await user.click(within(drawer).getByRole("button", { name: "Copy fix instructions" }));
    expect(writeText).toHaveBeenCalledWith(handoff.value);
    expect(await within(drawer).findByText(/copy them manually/)).toBeVisible();
    await user.click(within(drawer).getByRole("button", { name: "Open in Fix" }));
    expect(navigate).toHaveBeenCalledWith(fixLocation(groups[0].id, scope));
    expect(fetch.mock.calls.every(([request]) => request.method === "GET")).toBe(true);
    await user.keyboard("{Escape}");
    expect(opener).toHaveFocus();
  });

  it("T-F09 requests a direct group by ID and shows no finding data after it is denied", async () => {
    const fetch = fixture(groups.filter(finding => finding.owner === "Support Platform"), vi.fn(), groups[1].id);
    expect(await screen.findByRole("alert")).toHaveTextContent("Resource not found");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText("Billing Worker")).toBeNull();
    expect(fetch.mock.calls.some(([request]) => new URL(request.url).pathname === "/api/v1/findings")).toBe(false);
    expect(fetch.mock.calls.every(([request]) => request.method === "GET")).toBe(true);
  });

  it("T-F09 clears displayed rows and counts when the current queue read reports revoked access", async () => {
    const user = userEvent.setup();
    let allowed = true;
    fixture(groups, vi.fn(), undefined, () => allowed);
    expect(await screen.findByText("5 groups · 11 occurrences")).toBeVisible();
    allowed = false;
    await user.click(screen.getByRole("button", { name: "Recently discovered" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("You don’t have access to findings in this environment.");
    expect(screen.queryByText("5 groups · 11 occurrences")).toBeNull();
    expect(screen.queryByRole("button", { name: "Open Advisory 1" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Open groups/ })).toBeNull();
  });

  it("T-G08 preserves the exact advisory filter when the queue lens changes", async () => {
    const fetch = fixture();
    await screen.findByText("5 groups · 11 occurrences");
    fireEvent.click(screen.getByRole("button", { name: "Filters" }));
    await act(async () => {
      fireEvent.change(screen.getByRole("textbox", { name: "Advisory ID" }), { target: { value: "ZADV-026" } });
    });
    expect(screen.getByText("1 group · 3 occurrences")).toBeVisible();
    await act(async () => {
      fireEvent.click(screen.getByRole("button", { name: "All findings" }));
    });
    expect(screen.getByRole("button", { name: "Open Advisory 1" })).toBeVisible();
    expect(screen.getByRole("textbox", { name: "Advisory ID" })).toHaveValue("ZADV-026");
    const url = new URL(fetch.mock.calls.filter(([request]) => new URL(request.url).pathname === "/api/v1/findings").at(-1)![0].url);
    expect(url.searchParams.get("advisory")).toBe("ZADV-026");
    expect(url.searchParams.get("view")).toBe("all");
    fireEvent.click(screen.getByRole("button", { name: "Check workload impact" }));
    const workloads = await screen.findByRole("table", { name: "Workload impact for ZADV-026" });
    expect(within(workloads).getByRole("row", { name: /Support Assistant Affected/ })).toBeVisible();
    expect(within(workloads).getByRole("row", { name: /Billing Worker Unknown No match in assessed container/ })).toBeVisible();
    const unassessed = within(workloads).getByRole("row", { name: /batch-export Unknown/ });
    expect(unassessed).toBeVisible();
    expect(within(unassessed).queryByRole("button", { name: "Open finding" })).toBeNull();
    expect(within(unassessed).getByText("Suggested repository · name match")).toBeVisible();
    expect(within(unassessed).queryByText("Review source association")).toBeNull();
  });

  it("T-G08-b retains a human source association and keeps workload exposure unknown", async () => {
    const fetch = fixture(groups, vi.fn(), undefined, () => true, true);
    await screen.findByText("5 groups · 11 occurrences");
    fireEvent.click(screen.getByRole("button", { name: "Filters" }));
    await act(async () => {
      fireEvent.change(screen.getByRole("textbox", { name: "Advisory ID" }), { target: { value: "ZADV-026" } });
    });
    fireEvent.click(screen.getByRole("button", { name: "Check workload impact" }));
    const workloads = await screen.findByRole("table", { name: "Workload impact for ZADV-026" });
    const row = within(workloads).getByRole("row", { name: /batch-export Unknown/ });
    expect(within(row).getByText("northstar-labs/batch-export")).toBeVisible();
    fireEvent.click(within(row).getByText("Review source association"));
    fireEvent.change(within(row).getByRole("textbox", { name: "Reason" }), { target: { value: "Platform maintains this job." } });
    fireEvent.click(within(row).getByRole("button", { name: "Confirm source association" }));
    fireEvent.click(await within(row).findByRole("button", { name: "Retry source association review" }));
    expect(await within(row).findByText("Human-confirmed association")).toBeVisible();
    expect(within(row).getByText("Unknown")).toBeVisible();
    expect(within(row).getByText("Current evidence unavailable")).toBeVisible();
    expect(within(row).getByText("Platform maintains this job.")).toBeVisible();
    expect(within(row).getByText(id(455))).toBeVisible();
    expect(within(row).getByText(id(454))).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Refresh workload evidence" }));
    expect(await screen.findByRole("row", { name: /batch-export Unknown.*Human-confirmed association/ })).toBeVisible();
    expect(fetch.mock.calls.filter(([request]) => request.method === "POST")).toHaveLength(2);
  });
});
