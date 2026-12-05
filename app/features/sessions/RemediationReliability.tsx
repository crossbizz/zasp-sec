import type { RemediationReliability as Metrics } from "../../../apps/web/api/code-cloud-period";
import { Time } from "../../components/time";

function sample(seconds: number | null) {
  if (seconds === null) return "No samples";
  return `${seconds.toLocaleString()} s`;
}
function quantity(value: number, label: string) { return `${value} ${label}${value === 1 ? "" : "s"}`; }

export function RemediationReliability({ metrics }: { metrics: Metrics }) {
  return <section aria-label="Remediation reliability">
    <h3>Remediation reliability</h3>
    <dl className="detail-facts">
      <div><dt>Draft PR links</dt><dd>{metrics.draft_links} · p95 {sample(metrics.draft_link_latency_seconds_p95)} from request to link</dd></div>
      <div><dt>Provider delivery</dt><dd>{quantity(metrics.delivery_claims, "claim")} across {quantity(metrics.attempts_with_delivery_claim, "attempt")} · {quantity(metrics.delivery_reclaims, "reclaim")}</dd></div>
      <div><dt>Deployment reads</dt><dd>{metrics.deployment_observations} accepted · {metrics.mixed_rollout_observations} observed both digests</dd></div>
      <div><dt>Verification</dt><dd>{quantity(metrics.verified_occurrences, "verified occurrence transition")} · {metrics.reopened_occurrences} reopened</dd></div>
      <div><dt>Time from discovery to verification</dt><dd>p95 {sample(metrics.time_to_verify_seconds_p95)} · {metrics.time_to_verify_samples} samples</dd></div>
      <div><dt>Deployment evidence at period end</dt><dd>{metrics.deployment_targets_with_evidence} targets with a read · {metrics.stale_deployment_targets} stale · p95 {sample(metrics.stale_deployment_age_seconds_p95)} past freshness</dd></div>
      <div><dt>Fresh mixed rollouts at period end</dt><dd>{metrics.fresh_mixed_deployment_targets} targets · p95 {sample(metrics.mixed_observation_age_seconds_p95)} since last mixed read</dd></div>
      <div><dt>GitHub assessment turnaround</dt><dd>{metrics.completed_github_assessments} completed · p95 {sample(metrics.github_assessment_turnaround_seconds_p95)} from request to completion</dd></div>
      <div><dt>Assessed applications with scoped evidence</dt><dd>{metrics.assessed_applications} · {quantity(metrics.unattributed_github_assessments, "GitHub assessment")} without a dated application link</dd></div>
      <div><dt>PR check publication</dt><dd>{metrics.check_publication_samples ? `${metrics.check_publication_samples} accepted heads · p95 ${sample(metrics.check_publication_latency_seconds_p95)}` : "Unmeasured · No qualified check samples"}</dd></div>
      <div><dt>Emitted failing required checks</dt><dd>{metrics.required_failure_checks}</dd></div>
      <div><dt>Confirmed PR merges</dt><dd>Unmeasured · No qualified merge receipts</dd></div>
      <div><dt>False blocks</dt><dd>Unmeasured · No independent block labels</dd></div>
      <div><dt>Service cost per assessed application</dt><dd>Unmeasured · No attributed service costs</dd></div>
    </dl>
    {metrics.weekly_rollout_activity.length > 0 && <div className="table-scroll">
      <table className="data-table" aria-label="Weekly rollout activity">
        <thead><tr><th scope="col">Week beginning</th><th scope="col">Active routing owners</th><th scope="col">Verified with an owner</th><th scope="col">Verified per active owner</th><th scope="col">All verified occurrence transitions</th></tr></thead>
        <tbody>{metrics.weekly_rollout_activity.map(week => <tr key={week.week_start}>
          <td><Time value={week.week_start} /></td><td>{week.active_routing_owners}</td><td>{week.verified_with_owner}</td>
          <td>{week.active_routing_owners > 0 ? (week.verified_with_owner / week.active_routing_owners).toLocaleString(undefined, { maximumFractionDigits: 2 }) : "Unknown"}</td><td>{week.verified}</td>
        </tr>)}</tbody>
      </table>
    </div>}
  </section>;
}
