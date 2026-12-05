"use client";

import { useState } from "react";

import { APITransportError, requireAPIData } from "../../../apps/web/api/client";
import { decodeFindingOccurrenceAction } from "../../../apps/web/api/decoders";
import type { FindingOccurrence } from "../../../apps/web/api/finding-queue";
import type { Finding, FindingOccurrenceActionInput, FindingOccurrenceActionReceipt } from "../../../apps/web/api/generated";
import { useAPI } from "../../api/APIProvider";
import { Time } from "../../components/time";
import { Button, Field } from "../../components/ui";
import { useRetainedWorkflowMutation } from "../workflows/useRetainedWorkflowMutation";

const actions = {
  restore: "Restore occurrence",
  request_exception: "Request risk exception",
  assign_owner: "Assign owner",
  approve_exception: "Approve exception",
  decline_exception: "Decline exception",
} as const;
type Action = keyof typeof actions;
type Intent = { body: FindingOccurrenceActionInput; version: number };

export type OccurrenceControls = Readonly<{
  canWrite: boolean;
  canReview: boolean;
  actorID?: string;
  onChanged(receiptID: string): void;
}>;

export function FindingOccurrenceActions({ finding, occurrence, controls }: {
  finding: Finding;
  occurrence: FindingOccurrence;
  controls: OccurrenceControls;
}) {
  const { client } = useAPI();
  const [action, setAction] = useState<Action>();
  const [reason, setReason] = useState("");
  const [expiry, setExpiry] = useState("");
  const [owner, setOwner] = useState("");
  const [error, setError] = useState("");
  const mutation = useRetainedWorkflowMutation<Intent>(`finding:occurrence:${finding.id}/${occurrence.id}`, controls.canWrite || controls.canReview);
  const exception = occurrence.exception_request;
  const mayReview = controls.canReview && controls.actorID && exception?.state === "pending" && exception.requester_id !== controls.actorID;
  const mayRequest = controls.canWrite && occurrence.disposition === "active" && (!exception || exception.state === "declined" || exception.state === "expired");
  const mayRestore = controls.canWrite && occurrence.disposition === "auto_ignored";
  const mayAssign = controls.canWrite && occurrence.disposition !== "verified";
  const choose = (value: Action) => { setAction(value); setReason(""); setExpiry(""); setOwner(""); setError(""); };
  const submit = async () => {
    const allowed = action === "restore" ? mayRestore : action === "request_exception" ? mayRequest
      : action === "assign_owner" ? mayAssign : mayReview;
    if (!action || !allowed || !reason.trim() || action === "request_exception" && !Number.isFinite(Date.parse(expiry))) return;
    setError("");
    const body: FindingOccurrenceActionInput = { action, reason: reason.trim(),
      ...(action === "request_exception" ? { expires_at: new Date(expiry).toISOString() } : {}),
      ...(action === "assign_owner" && owner ? { owner } : {}),
      ...(action === "approve_exception" || action === "decline_exception" ? { request_id: exception?.id } : {}),
    };
    try {
      const receipt = await mutation.execute({ body, version: finding.version }, async (intent, attempt) => {
        const params = { path: { id: finding.id, occurrenceId: occurrence.id },
          header: { "If-Match": `"${intent.version}"`, "Idempotency-Key": attempt.idempotencyKey, "X-CSRF-Token": "" } };
        const response = intent.body.action === "approve_exception" || intent.body.action === "decline_exception"
          ? await client.POST("/api/v1/findings/{id}/occurrences/{occurrenceId}/disposition/review", { params, body: intent.body })
          : await client.POST("/api/v1/findings/{id}/occurrences/{occurrenceId}/disposition", { params, body: intent.body });
        const receipt = requireAPIData(response, value => decodeFindingOccurrenceAction(value, finding.id, occurrence.id, intent.version));
        if (response.response.headers.get("ETag") !== `"${receipt.version}"`) {
          throw new APITransportError("invalid_response", "Occurrence action response did not bind the committed version");
        }
        return receipt;
      });
      controls.onChanged(receipt.receipt_id);
    } catch { setError("The occurrence change could not be confirmed. Review current evidence before trying another change."); }
  };
  const retry = async () => {
    setError("");
    try {
      const receipt = await mutation.retry<FindingOccurrenceActionReceipt>();
      controls.onChanged(receipt.receipt_id);
    } catch { setError("The retained occurrence change could not be confirmed."); }
  };
  return <>
    {exception && <section aria-label="Risk exception">
      <h4>Risk exception</h4>
      <p>{exception.state === "pending" ? "Pending independent review" : exception.state}</p>
      <p>{exception.reason} · Expires <Time value={exception.expires_at} /></p>
      {exception.review_reason && <p>{exception.review_reason}</p>}
    </section>}
    <div className="button-row">
      {mayRestore && <Button type="button" disabled={mutation.isUnresolved} onClick={() => choose("restore")}>{actions.restore}</Button>}
      {mayRequest && <Button type="button" disabled={mutation.isUnresolved} onClick={() => choose("request_exception")}>{actions.request_exception}</Button>}
      {mayAssign && <Button type="button" disabled={mutation.isUnresolved} onClick={() => choose("assign_owner")}>{actions.assign_owner}</Button>}
      {mayReview && <>
        <Button type="button" disabled={mutation.isUnresolved} onClick={() => choose("approve_exception")}>{actions.approve_exception}</Button>
        <Button type="button" disabled={mutation.isUnresolved} onClick={() => choose("decline_exception")}>{actions.decline_exception}</Button>
      </>}
    </div>
    {action && <form aria-label={actions[action]} className="form-stack" onSubmit={event => { event.preventDefault(); void submit(); }}>
      <Field multiline label="Reason" value={reason} required maxLength={512} disabled={mutation.isUnresolved} onChange={event => setReason(event.target.value)} />
      {action === "request_exception" && <Field label="Expires in local time" type="datetime-local" required value={expiry} disabled={mutation.isUnresolved} onChange={event => setExpiry(event.target.value)} />}
      {action === "assign_owner" && <Field label="Owner principal ID" hint="Leave blank to retain an unassigned occurrence."
        value={owner} maxLength={40} disabled={mutation.isUnresolved} onChange={event => setOwner(event.target.value)} />}
      <div className="button-row">
        <Button type="submit" variant="primary" disabled={!reason.trim() || mutation.isUnresolved ||
          action === "request_exception" && !Number.isFinite(Date.parse(expiry)) ||
          action === "assign_owner" && Boolean(owner && !/^pid_[a-f0-9-]{36}$/.test(owner))}>Submit {actions[action].toLowerCase()}</Button>
        <Button type="button" disabled={mutation.isUnresolved} onClick={() => setAction(undefined)}>Cancel</Button>
      </div>
    </form>}
    {error && <p role="alert">{error}</p>}
    {mutation.canRetry && <Button type="button" onClick={() => void retry()}>Retry retained occurrence change</Button>}
  </>;
}
