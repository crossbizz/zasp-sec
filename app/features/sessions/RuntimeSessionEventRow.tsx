import type { RuntimeSessionEvent } from "../../../apps/web/api/generated";
import { OutcomeBadge } from "./SessionIntent";
import { RuntimeConfidence } from "./RuntimeConfidence";

const labels: Record<RuntimeSessionEvent["class"], Partial<Record<RuntimeSessionEvent["action"], string>>> = {
  tool: { invoke: "Tool invocation" }, runtime: { exec: "Process execution", exit: "Process exit" },
  network: { connect: "Network connection", accept: "Network acceptance" }, file: { read: "File read", write: "File write" },
  credential: { use: "Credential use observation" }, policy: { allow: "Policy allow observation", monitor: "Policy monitor observation", block: "Policy block observation" },
};

export function RuntimeSessionEventRow({ event, onEvidence }: { event: RuntimeSessionEvent; onEvidence?: (event: RuntimeSessionEvent) => void }) {
  return <li className="runtime-timeline-event" data-runtime-event-id={event.id} data-runtime-evidence-id={event.evidence_id} data-runtime-event-class={event.class}>
    <div className="runtime-timeline-event__heading">
      <strong>{labels[event.class][event.action]}</strong>
      <time dateTime={event.at} data-runtime-event-time={event.at}>{event.at}</time>
    </div>
    <p className="runtime-timeline-event__label" title={event.label}>{event.label}</p>
    <div className="runtime-timeline-event__attribution">
      <RuntimeConfidence confidence={event.confidence} />
      {event.outcome && <OutcomeBadge outcome={event.outcome} />}
      <span>Source: {event.source}</span>
      <span className="runtime-timeline-event__sandbox" title={event.sandbox_id}>Sandbox: {event.sandbox_id ?? "Unknown (not recorded)"}</span>
      {event.sandbox_source_sensor_id && <span>Sandbox source sensor: {event.sandbox_source_sensor_id}</span>}
    </div>
    {onEvidence ? <a className="runtime-timeline-event__evidence" href={`#runtime-evidence-${event.id}`}
      aria-label={`Open evidence ${event.evidence_id}`} aria-haspopup="dialog" onClick={click => { click.preventDefault(); onEvidence(event); }}>View evidence</a>
      : <p className="runtime-session-note">Evidence: <code>{event.evidence_id}</code> · Event: <code>{event.id}</code></p>}
  </li>;
}
