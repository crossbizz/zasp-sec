import type { CodeCloudPeriodExport } from "./generated";

const ownerStates = ["unknown", "unassigned", "assigned"] as const;
const slaStates = ["not_observed", "unknown", "overdue", "within_sla", "verified_on_time", "verified_late"] as const;
const dispositions = ["active", "auto_ignored", "accepted_exception", "verified"] as const;
const counters = ["overdue", "within_sla", "verified_on_time", "verified_late", "unknown", "scoped_exceptions"] as const;
const reliabilityCounts = ["draft_links", "delivery_claims", "delivery_reclaims", "attempts_with_delivery_claim", "deployment_observations",
  "mixed_rollout_observations", "verified_occurrences", "reopened_occurrences", "time_to_verify_samples", "deployment_targets_with_evidence",
  "stale_deployment_targets", "fresh_mixed_deployment_targets", "completed_github_assessments", "unattributed_github_assessments", "assessed_applications", "check_publication_samples",
  "required_failure_checks"] as const;
const reliabilityDurations = ["draft_link_latency_seconds_p95", "time_to_verify_seconds_p95", "stale_deployment_age_seconds_p95",
  "mixed_observation_age_seconds_p95", "github_assessment_turnaround_seconds_p95", "check_publication_latency_seconds_p95"] as const;
const productID = /^pid_[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

type Owner = { readonly owner_state: typeof ownerStates[number]; readonly owner?: string };
type SLAState = Owner & {
  readonly sla_state: typeof slaStates[number]; readonly finding_id?: string; readonly owner_recorded_at?: string;
  readonly disposition?: typeof dispositions[number]; readonly disposition_recorded_at?: string; readonly evidence_id?: string;
  readonly exception_expires_at?: string;
};
type OwnerTotal = Owner & { readonly cutoff: "start" | "end"; readonly occurrences: number } & Readonly<Record<typeof counters[number], number>>;
type OwnerEvent = Omit<Owner, "owner_state"> & { readonly owner_state: "unassigned" | "assigned"; readonly finding_id: string; readonly recorded_at: string };
type Occurrence = CodeCloudPeriodExport["occurrences"][number] & {
  readonly sla_at_start: SLAState; readonly sla_at_end: SLAState; readonly owner_history: readonly OwnerEvent[];
};
export type RemediationReliability = Readonly<Record<typeof reliabilityCounts[number], number>> &
  Readonly<Record<typeof reliabilityDurations[number], number | null>> & {
    readonly weekly_rollout_activity: readonly { readonly week_start: string; readonly active_routing_owners: number;
      readonly verified: number; readonly verified_with_owner: number }[];
    readonly unmeasured: {
      readonly pr_merges: "qualified_merge_receipt_unavailable";
      readonly check_latency_p95?: "qualified_check_sample_unavailable";
      readonly false_blocks: "independent_block_labels_unavailable";
      readonly cost_per_assessed_application: "attributed_cost_unavailable";
    };
  };
export type CodeCloudPeriodReport = Omit<CodeCloudPeriodExport, "occurrences"> & {
  readonly occurrences: readonly Occurrence[];
  readonly sla_by_owner: readonly OwnerTotal[];
  readonly control_review: {
    readonly framework: "soc2_security"; readonly control_id: "soc2_security-findings"; readonly label: string;
    readonly evidence_scope: "assessment_coverage_for_finding_review"; readonly as_of: string;
  };
  readonly remediation_reliability?: RemediationReliability;
};

function fail(): never { throw new Error("Invalid period evidence report"); }
function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail();
  return value as Record<string, unknown>;
}
function list(value: unknown, bound: number): readonly unknown[] {
  if (!Array.isArray(value) || value.length > bound) fail();
  return value;
}
function id(value: unknown): void { if (typeof value !== "string" || !productID.test(value)) fail(); }
function time(value: unknown): number {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(value)) fail();
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) fail();
  return parsed;
}
function owner(row: Record<string, unknown>): void {
  if (!(ownerStates as readonly unknown[]).includes(row.owner_state)) fail();
  if (row.owner_state === "assigned") {
    if (typeof row.owner !== "string" || row.owner.length < 1 || row.owner.length > 128) fail();
  } else if (row.owner !== undefined) fail();
}

function count(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) fail();
  return value;
}

function checkReliability(input: unknown): void {
  const metric = object(input);
  reliabilityCounts.forEach(key => count(metric[key]));
  const sampleCounts = ["draft_links", "time_to_verify_samples", "stale_deployment_targets", "fresh_mixed_deployment_targets",
    "completed_github_assessments", "check_publication_samples"] as const;
  reliabilityDurations.forEach((key, index) => {
    if (count(metric[sampleCounts[index]]) === 0) {
      if (metric[key] !== null) fail();
    } else count(metric[key]);
  });
  if (count(metric.attempts_with_delivery_claim) > count(metric.delivery_claims) || count(metric.delivery_reclaims) > count(metric.delivery_claims) ||
      count(metric.mixed_rollout_observations) > count(metric.deployment_observations) || count(metric.time_to_verify_samples) > count(metric.verified_occurrences) ||
      count(metric.stale_deployment_targets) + count(metric.fresh_mixed_deployment_targets) > count(metric.deployment_targets_with_evidence) ||
      count(metric.unattributed_github_assessments) > count(metric.completed_github_assessments) ||
      count(metric.required_failure_checks) > count(metric.check_publication_samples)) fail();
  let previous = -Infinity;
  let verified = 0;
  for (const input of list(metric.weekly_rollout_activity, 54)) {
    const week = object(input);
    const at = time(week.week_start);
    if (at <= previous || count(week.verified_with_owner) > count(week.verified) ||
        (count(week.verified_with_owner) > 0 && count(week.active_routing_owners) === 0)) fail();
    previous = at;
    verified += count(week.verified);
  }
  if (verified !== metric.verified_occurrences) fail();
  const missing = object(metric.unmeasured);
  if (missing.pr_merges !== "qualified_merge_receipt_unavailable" || missing.false_blocks !== "independent_block_labels_unavailable" ||
      missing.cost_per_assessed_application !== "attributed_cost_unavailable" ||
      missing.check_latency_p95 !== (metric.check_publication_samples === 0 ? "qualified_check_sample_unavailable" : undefined)) fail();
}

function checkState(input: unknown, cutoff: number): void {
  const state = object(input);
  owner(state);
  if (!(slaStates as readonly unknown[]).includes(state.sla_state)) fail();
  if (state.finding_id !== undefined) id(state.finding_id);
  if (state.owner_state !== "unknown" && (state.finding_id === undefined || time(state.owner_recorded_at) > cutoff)) fail();
  if (state.sla_state === "unknown" || state.sla_state === "not_observed") {
    if (state.disposition !== undefined || state.disposition_recorded_at !== undefined || state.evidence_id !== undefined) fail();
  } else {
    if (!(dispositions as readonly unknown[]).includes(state.disposition) || time(state.disposition_recorded_at) > cutoff) fail();
    id(state.evidence_id);
  }
  if (state.disposition === "accepted_exception") {
    if (time(state.exception_expires_at) < cutoff) fail();
  } else if (state.exception_expires_at !== undefined) fail();
}

export function readCodeCloudPeriodReport(snapshot: CodeCloudPeriodExport): CodeCloudPeriodReport | undefined {
  const raw = object(snapshot);
  if (raw.sla_by_owner === undefined && raw.control_review === undefined && raw.remediation_reliability === undefined) return;
  const start = time(snapshot.period_start);
  const end = time(snapshot.period_end);
  if (start >= end) fail();
  const control = object(raw.control_review);
  if (control.framework !== "soc2_security" || control.control_id !== "soc2_security-findings" ||
      control.evidence_scope !== "assessment_coverage_for_finding_review" || typeof control.label !== "string" || time(control.as_of) !== end) fail();
  const countByCutoff = { start: 0, end: 0 };
  for (const input of list(raw.sla_by_owner, 4000)) {
    const total = object(input);
    owner(total);
    if (total.cutoff !== "start" && total.cutoff !== "end" || !Number.isInteger(total.occurrences) ||
        (total.occurrences as number) < 1 || (total.occurrences as number) > 2000 || counters.some(key =>
          !Number.isInteger(total[key]) || (total[key] as number) < 0 || (total[key] as number) > (total.occurrences as number)) ||
        counters.slice(0, -1).reduce((sum, key) => sum + Number(total[key]), 0) !== total.occurrences) fail();
    countByCutoff[total.cutoff] += total.occurrences as number;
  }
  const occurrences = list(raw.occurrences, 2000);
  let startObserved = 0;
  for (const input of occurrences) {
    const row = object(input);
    id(row.id); id(row.finding_id); id(row.evidence_id);
    const first = time(row.first_seen);
    if (first >= end || time(row.sla_due) < first) fail();
    if (first < start) startObserved++;
    checkState(row.sla_at_start, start);
    checkState(row.sla_at_end, end);
    let last = start;
    for (const input of list(row.owner_history, 50)) {
      const event = object(input);
      id(event.finding_id); owner(event);
      const at = time(event.recorded_at);
      if (at < last || at > end || event.owner_state === "unknown") fail();
      last = at;
    }
  }
  if (countByCutoff.start !== startObserved || countByCutoff.end !== occurrences.length) fail();
  if (raw.remediation_reliability !== undefined) checkReliability(raw.remediation_reliability);
  for (const input of list(raw.assets, 1000)) {
    const asset = object(input);
    id(asset.id);
    if (typeof asset.name !== "string" || !["complete", "partial", "unknown"].includes(String(asset.assessment_status))) fail();
    if (asset.assessment_id !== undefined || asset.assessed_at !== undefined || asset.assessment_status === "complete") {
      id(asset.assessment_id);
      const observed = time(asset.assessed_at);
      if (observed < start || observed > end) fail();
    }
  }
  return snapshot as CodeCloudPeriodReport;
}
