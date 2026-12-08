"use client";

import { useEffect, useMemo, useState } from "react";
import { APITransportError, requireAPIData, type APIClient } from "../../../apps/web/api/client";
import type { RuntimeSessionEvent } from "../../../apps/web/api/generated";
import { decodeRuntimeSessionEvent } from "../../../apps/web/api/runtime-session-decoders";
import { Button, LoadingState } from "../../components/ui";
import { OutcomeBadge } from "./SessionIntent";
import { RuntimeConfidence } from "./RuntimeConfidence";
import { Time } from "../../components/time";

export type RuntimeEvidenceTarget = { investigationID: string; eventID: string; evidenceID: string };
export interface RuntimeSessionEvidenceAPI {
  get(target: RuntimeEvidenceTarget, signal: AbortSignal): Promise<RuntimeSessionEvent>;
}
const productID = /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function validTarget(target: RuntimeEvidenceTarget) {
  if ((target.investigationID !== "unattributed" && !productID.test(target.investigationID)) || !productID.test(target.eventID) || !productID.test(target.evidenceID)) throw new APITransportError("invalid_response", "Invalid evidence target");
}
function targetEvent(value: unknown, target: RuntimeEvidenceTarget): RuntimeSessionEvent {
  validTarget(target);
  const event = decodeRuntimeSessionEvent(value);
  if (event.id !== target.eventID || event.evidence_id !== target.evidenceID || event.session_id !== (target.investigationID === "unattributed" ? null : target.investigationID)) throw new APITransportError("invalid_response", "Evidence target mismatch");
  return event;
}
export function createRuntimeSessionEvidenceAPI(client: APIClient): RuntimeSessionEvidenceAPI {
  return { async get(target, signal) {
    validTarget(target);
    return targetEvent(requireAPIData(await client.GET("/api/v1/sessions/{id}/events/{eventId}", { params: { path: { id: target.investigationID, eventId: target.eventID } }, signal })), target);
  } };
}

export function RuntimeSessionEvidence({ target, api }: { target: RuntimeEvidenceTarget; api: RuntimeSessionEvidenceAPI }) {
  const [attempt, setAttempt] = useState(0);
  const { investigationID, eventID, evidenceID } = target;
  const query = useMemo(() => ({ target: { investigationID, eventID, evidenceID }, api, attempt }), [investigationID, eventID, evidenceID, api, attempt]);
  const [load, setLoad] = useState<{ query: typeof query; event?: RuntimeSessionEvent; error?: boolean } | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    queueMicrotask(() => {
      if (controller.signal.aborted) return;
      void (async () => {
        validTarget(query.target);
        const event = targetEvent(await query.api.get(query.target, controller.signal), query.target);
        if (!controller.signal.aborted) setLoad({ query, event });
      })().catch(() => { if (!controller.signal.aborted) setLoad({ query, error: true }); });
    });
    return () => controller.abort();
  }, [query]);
  const current = load?.query === query ? load : null;
  if (!current) return <LoadingState label="Loading evidence metadata…" />;
  if (current.error || !current.event) return <div className="runtime-evidence-error" role="alert"><p>Evidence metadata could not be loaded. It may be unavailable or outside your current authorization.</p><Button onClick={() => setAttempt(value => value + 1)}>Retry evidence metadata</Button></div>;
  const event = current.event;
  return <section className="runtime-evidence-detail" id={`runtime-evidence-${event.id}`} aria-label="Canonical evidence metadata">
    <h3 className="runtime-evidence-detail__label">{event.label}</h3>
    <dl className="detail-facts runtime-evidence-detail__facts">
      <div><dt>Evidence reference</dt><dd><code>{event.evidence_id}</code></dd></div>
      <div><dt>Canonical event</dt><dd><code>{event.id}</code></dd></div>
      <div><dt>Event type</dt><dd>{event.class} / {event.action}</dd></div>
      <div><dt>Source</dt><dd>{event.source}</dd></div>
      {event.outcome && <div><dt>Observed outcome</dt><dd><OutcomeBadge outcome={event.outcome} /></dd></div>}
      <div><dt>Correlation confidence</dt><dd><RuntimeConfidence confidence={event.confidence} /></dd></div>
      <div><dt>Agent</dt><dd>{event.agent_id ? <code>{event.agent_id}</code> : "Unknown"}</dd></div>
      <div><dt>Session</dt><dd>{event.session_id ? <code>{event.session_id}</code> : "Unattributed collection"}</dd></div>
      <div className={event.sandbox_id && event.sandbox_id.length > 48 ? "runtime-evidence-detail__wide-value" : undefined}><dt>Sandbox</dt><dd>{event.sandbox_id ? <code>{event.sandbox_id}</code> : "Unknown (not recorded)"}</dd></div>
      {event.sandbox_source_sensor_id && <div><dt>Sandbox source sensor</dt><dd><code>{event.sandbox_source_sensor_id}</code></dd></div>}
      <div><dt>Canonical event time</dt><dd><time dateTime={event.at}>{event.at}</time></dd></div>
      <div><dt>Projection time</dt><dd><Time value={event.projected_at} /></dd></div>
    </dl>
    <p className="runtime-session-note">Raw archive content is not included in this view.</p>
    {(event.class === "credential" || (event.class === "policy" && event.source !== "gateway")) && <p className="runtime-session-note">This is a source observation, not proof of credential ownership or policy enforcement.</p>}
  </section>;
}
