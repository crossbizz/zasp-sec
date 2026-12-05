import type { CodeCloudPeriodReport as Report } from "../../../apps/web/api/code-cloud-period";
import { PagedTable } from "../../components/table-tools";
import { Time } from "../../components/time";
import { RemediationReliability } from "./RemediationReliability";

const slaLabels = {
  not_observed: "Not yet observed", unknown: "Historical state unknown", overdue: "Overdue", within_sla: "Within SLA",
  verified_on_time: "Verified on time", verified_late: "Verified after due date",
} as const;
function ownerLabel(row: { owner_state: "unknown" | "unassigned" | "assigned"; owner?: string }) {
  return row.owner ?? (row.owner_state === "unassigned" ? "Unassigned" : "Historical owner unknown");
}
function asOf(state: Report["occurrences"][number]["sla_at_end"]) {
  return <>
    <p>{slaLabels[state.sla_state]} · {ownerLabel(state)}</p>
    {state.exception_expires_at && <p>Approved exception through <Time value={state.exception_expires_at} /></p>}
    {state.disposition_recorded_at && <p>State recorded <Time value={state.disposition_recorded_at} /></p>}
    {state.evidence_id && <p>Evidence <code>{state.evidence_id}</code></p>}
  </>;
}

export function CodeCloudPeriodReport({ report }: { report: Report }) {
  return <>
    <section aria-label="SLA by routing owner">
      <h3>SLA by routing owner</h3>
      <p>Compare the recorded ownership and original occurrence clocks at the beginning and end of the period.</p>
      <p>Start <Time value={report.period_start} /> · End <Time value={report.period_end} /> (exclusive)</p>
      <PagedTable items={report.sla_by_owner} text={ownerLabel} label="SLA by routing owner" placeholder="Routing owner"
        head={<tr><th scope="col">Cutoff</th><th scope="col">Routing owner</th><th scope="col">Occurrences</th><th scope="col">Within SLA</th><th scope="col">Overdue</th><th scope="col">Verified on time</th><th scope="col">Verified late</th><th scope="col">Historical state unknown</th><th scope="col">Active exceptions</th></tr>}
        row={row => <tr key={`${row.cutoff}/${row.owner_state}/${row.owner ?? ""}`}><td>{row.cutoff === "start" ? "Start" : "End"}</td><td>{ownerLabel(row)}</td>
          <td>{row.occurrences}</td><td>{row.within_sla}</td><td>{row.overdue}</td><td>{row.verified_on_time}</td><td>{row.verified_late}</td><td>{row.unknown}</td><td>{row.scoped_exceptions}</td></tr>} />
      <details>
        <summary>Occurrence clocks and owner history</summary>
        <PagedTable items={report.occurrences} text={row => `${row.id} ${ownerLabel(row.sla_at_start)} ${ownerLabel(row.sla_at_end)}`}
          label="occurrence clocks" placeholder="Occurrence or owner"
          head={<tr><th scope="col">Occurrence</th><th scope="col">Original due date</th><th scope="col">At start</th><th scope="col">At end</th><th scope="col">Recorded assignments during period</th></tr>}
          row={row => <tr key={row.id}><td><code>{row.id}</code></td><td><Time value={row.sla_due} /></td><td>{asOf(row.sla_at_start)}</td><td>{asOf(row.sla_at_end)}</td>
            <td>{row.owner_history.length ? <ul>{row.owner_history.map((event, index) => <li key={`${event.recorded_at}/${index}`}>
              {ownerLabel(event)} · <Time value={event.recorded_at} />
            </li>)}</ul> : "No recorded assignments during period"}</td></tr>} />
      </details>
    </section>
    <section aria-label="SOC 2 control evidence and gaps">
      <h3>SOC 2 Security · {report.control_review.label}</h3>
      <p>Assessment evidence for control-owner review through <Time value={report.control_review.as_of} /> (exclusive).</p>
      <p>Environment <code>{report.environment_id}</code></p>
      <PagedTable items={report.assets} text={asset => `${asset.name} ${asset.kind} ${asset.assessment_status}`} label="control evidence assets" placeholder="Asset, kind or coverage"
        head={<tr><th scope="col">Scoped asset</th><th scope="col">Coverage</th><th scope="col">Dated evidence</th></tr>}
        row={asset => <tr key={asset.id}><td>{asset.name}<p>{asset.kind} · <code>{asset.id}</code></p></td>
          <td>{asset.assessment_status === "complete" ? "Assessed" : asset.assessment_status === "partial" ? "Coverage gap · Partial assessment" : asset.assessed_at ? "Coverage gap · Inconclusive assessment" : "Coverage gap · No assessment in period"}</td>
          <td>{asset.assessed_at ? <><Time value={asset.assessed_at} /><p>Assessment <code>{asset.assessment_id}</code></p></> : "No dated assessment evidence"}</td></tr>} />
    </section>
    {report.remediation_reliability && <RemediationReliability metrics={report.remediation_reliability} />}
  </>;
}
