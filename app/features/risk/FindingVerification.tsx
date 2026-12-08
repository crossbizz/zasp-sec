import type { Finding, FindingVerificationReceipt } from "../../../apps/web/api/generated";
import { Time } from "../../components/time";
import { FindingTicketReference } from "./FindingTicketReference";

const changeLabels = {
  open: "Open", pr_linked: "PR linked", merged: "Merged", ticket_closed: "Ticket closed", plan_approved: "Cloud plan approved",
} as const;

const coverageReasons = {
  deployment_evidence_missing: "Awaiting an independent production read.",
  deployment_evidence_stale: "Production evidence is stale. Refresh the workload read.",
  deployment_read_incomplete: "The production reader did not return a complete snapshot.",
  no_eligible_replicas: "The reader observed no eligible replicas.",
  running_digest_unknown: "A running digest could not be confirmed.",
  rollout_incomplete: "The replacement has not reached every eligible replica.",
  assessment_evidence_missing: "Awaiting an assessment of the replacement digest.",
  assessment_evidence_stale: "The replacement digest assessment is stale.",
  assessment_incomplete: "The replacement digest assessment is incomplete.",
  replacement_version_unconfirmed: "The assessment did not confirm the expected replacement version.",
} as const;
const impactLabels = { affected: "Affected", assessed_without_match: "No match in the current assessment", unknown: "Unknown" } as const;

export function FindingVerification({ finding, compact = false }: { finding: Finding; compact?: boolean }) {
  const entries = finding.production_verification ?? [];
  const ticketRequest = finding.ticket_verification_request;
  return <section aria-label="Production verification">
    <h3>Production verification</h3>
    {ticketRequest && <section aria-label="Ticket verification request">
      <h4>Ticket {finding.current_ticket_id && <FindingTicketReference id={finding.current_ticket_id} />} closed</h4>
      <p>Ticket closed <Time value={ticketRequest.closed_at} />. Production verification requested <Time value={ticketRequest.requested_at} />.</p>
    </section>}
    {entries.length === 0 ? <p>Independent production evidence is pending.</p> : entries.map(({ occurrence_id, status, history, repository_association }) => {
      const occurrence = finding.occurrences?.find(value => value.id === occurrence_id);
      const location = occurrence?.location ?? "Runtime occurrence";
      const disposition = status.currently_verified ? "Verified" : status.disposition === "reopened" ? "Reopened" : "Verification pending";
      const details = <>
        <dl className="detail-facts">
          <div><dt>Change progress</dt><dd>{changeLabels[status.change_progress]}</dd></div>
          <div><dt>Production coverage</dt><dd>{status.coverage === "current" ? "Current" : status.coverage === "partial" ? "Partial" : "Unknown"}</dd></div>
          <div><dt>Disposition</dt><dd>{disposition}</dd></div>
          {status.advisory_impact && <div><dt>Advisory impact</dt><dd>{impactLabels[status.advisory_impact]}</dd></div>}
          {status.eligible > 0 && <div><dt>Rollout</dt><dd>{status.on_replacement} of {status.eligible} eligible replicas on the replacement</dd></div>}
          {!!status.on_affected && <div><dt>Previously affected digest</dt><dd>{status.on_affected} eligible replicas remain on this digest</dd></div>}
          {status.observed_at && <div><dt>Observed</dt><dd><Time value={status.observed_at} /></dd></div>}
          {repository_association && <div><dt>Configured repository association</dt><dd><code>{repository_association.repository_id}</code></dd></div>}
        </dl>
        {status.coverage_reason && <p>{coverageReasons[status.coverage_reason]}</p>}
        {status.last_verification && <p>Last verified <Time value={status.last_verification.recorded_at} /> · Receipt <code>{status.last_verification.id}</code></p>}
        {history.length > 0 && <details><summary>Verification history</summary><ul>{history.map(receipt =>
          <VerificationReceipt key={receipt.id} receipt={receipt} />)}</ul></details>}
      </>;
      return compact ? <details key={occurrence_id} className="risk-detail-disclosure">
        <summary>{location}<small>{disposition}</small></summary>
        {details}
      </details> : <section key={occurrence_id} aria-label={location}>
        <h4>{location}</h4>
        {details}
      </section>;
    })}
  </section>;
}

function VerificationReceipt({ receipt }: { receipt: FindingVerificationReceipt }) {
  return <li>
    <strong>{receipt.disposition === "verified" ? "Verified" : "Reopened"}</strong> <Time value={receipt.recorded_at} />
    <dl className="detail-facts">
      <div><dt>Receipt</dt><dd><code>{receipt.id}</code></dd></div>
      <div><dt>Image digest</dt><dd><code>{receipt.digest}</code></dd></div>
      <div><dt>Deployment evidence</dt><dd><code>{receipt.deployment_evidence_id}</code></dd></div>
      {receipt.assessment_evidence_id && <div><dt>Assessment evidence</dt><dd><code>{receipt.assessment_evidence_id}</code></dd></div>}
    </dl>
  </li>;
}
