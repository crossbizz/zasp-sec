"use client";

import { useState } from "react";
import type { Finding, FindingFixAttempt, FindingFixProposal, FindingFixReview, FindingFixSubmission, FindingFixWork } from "../../../apps/web/api/generated";
import { Button, Field, Select } from "../../components/ui";
import { Time } from "../../components/time";
import { useRetainedWorkflowMutation } from "../workflows/useRetainedWorkflowMutation";
import type { FindingFixAPI } from "./fix-api";

type Submission = Readonly<{ version: number; body: FindingFixSubmission }>;
type Review = Readonly<{ version: number; body: FindingFixReview }>;

const reviewActions = { request_changes: "Request changes", resubmit: "Resubmit review", approve: "Approve plan" } as const;
const draftReceipt = /^https:\/\/github\.com\/[A-Za-z0-9-]{1,39}\/[A-Za-z0-9_.-]{1,100}\/pull\/[1-9][0-9]{0,18}$/;
const stateLabels = {
  queued: "Queued",
  awaiting_owner: "Waiting for independent owner review",
  changes_requested: "Changes requested",
  approved: "Approved plan",
  draft_opened: "Draft pull request opened",
  failed: "Delivery failed",
} as const;

export function FindingFixProposals({ work, finding, api, mayWrite, reload }: {
  work: FindingFixWork;
  finding: Finding;
  api: FindingFixAPI;
  mayWrite: boolean;
  reload(): Promise<void>;
}) {
  const [selectedID, setSelectedID] = useState(work.items[0]?.id ?? "");
  const active = work.items.find((item) => item.id === selectedID) ?? work.items[0];
  return <section aria-label="Fix proposals">
    <h3>Proposed changes</h3>
    {work.items.length > 1 && <Select label="Fix proposal" value={active?.id} onChange={(event) => setSelectedID(event.target.value)}>
      {work.items.map((item) => <option key={item.id} value={item.id}>{item.reason}</option>)}
    </Select>}
    {active && <ProposalReview key={`${active.id}/${active.version}`} proposal={active} finding={finding} attempts={work.attempts} writable={mayWrite && work.writable_proposal_ids.includes(active.id)} api={api} reload={reload} />}
    {work.attempts.length > 0 && <section aria-label="Fix attempt history">
      <h3>Fix history</h3>
      {work.attempts.map((attempt) => <AttemptReview key={`${attempt.id}/${attempt.version}`} attempt={attempt} locations={attempt.selection.occurrence_ids.map((id) => finding.occurrences?.find((occurrence) => occurrence.id === id)?.location ?? id)} api={api} mayWrite={mayWrite} reload={reload} />)}
    </section>}
  </section>;
}

function recordedCodeDraft(proposal: FindingFixProposal, attempts: FindingFixWork["attempts"]) {
  if (proposal.category !== "code" || !proposal.source) return;
  const revision = proposal.source.source.revision;
  const recorded = attempts.filter((attempt) => attempt.finding_id === proposal.finding_id && attempt.proposal_id === proposal.id &&
    (attempt.state === "draft_opened" || attempt.state === "queued"));
  const url = recorded[0]?.external_receipt;
  if (!url || !draftReceipt.test(url) || recorded.some((attempt) =>
    attempt.state !== "draft_opened" || attempt.external_receipt !== url || attempt.revision !== revision ||
    attempt.proposal_version !== proposal.version || attempt.selection.candidate_id)) return;
  return { url, occurrenceIDs: new Set(recorded.flatMap((attempt) => attempt.selection.occurrence_ids)) };
}

function ProposalReview({ proposal, finding, attempts, writable, api, reload }: {
  proposal: FindingFixProposal;
  finding: Finding;
  attempts: FindingFixWork["attempts"];
  writable: boolean;
  api: FindingFixAPI;
  reload(): Promise<void>;
}) {
  const [selectedIDs, setSelectedIDs] = useState<readonly string[]>([]);
  const [candidateID, setCandidate] = useState(proposal.container?.candidates[0]?.id ?? "");
  const [showPreview, setShowPreview] = useState(false);
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  const [copyState, setCopyState] = useState("");
  const revision = proposal.source?.source.revision ?? proposal.cloud?.revision ?? "";
  const mutation = useRetainedWorkflowMutation<Submission>(`finding:fix:submit:${proposal.id}`, writable);
  const targets = proposal.source?.targets ?? (proposal.cloud ? [{ occurrence_id: proposal.cloud.occurrence_id, edits: [] }] : []);
  const eligible = new Map((finding.occurrences ?? [])
    .filter((item) => item.disposition === "active" && item.revision === revision)
    .map((item) => [item.id, item]));
  const recordedDraft = writable ? recordedCodeDraft(proposal, attempts) : undefined;
  const draft = recordedDraft && [...recordedDraft.occurrenceIDs].every((id) => eligible.has(id) && targets.some((target) => target.occurrence_id === id))
    ? recordedDraft : undefined;
  const selectable = targets.filter((target) => eligible.has(target.occurrence_id) && !draft?.occurrenceIDs.has(target.occurrence_id));
  const selected = selectable.filter((target) =>
    (proposal.category !== "code" || selectedIDs.includes(target.occurrence_id)));
  const candidate = proposal.container?.candidates.find((choice) => choice.id === candidateID);
  const workloads = proposal.container ? finding.occurrences?.filter((item) => item.surface === "runtime") ?? [] : [];
  const edits = candidate ? [candidate.edit] : selected.flatMap((target) => target.edits);
  const ready = selected.length > 0 && (!proposal.container || Boolean(candidate));
  const disabled = busy || mutation.isUnresolved;

  async function submit(retry: boolean) {
    if (!writable || busy || (retry ? !mutation.canRetry : disabled || !ready || !showPreview)) return;
    setBusy(true);
    setError(false);
    try {
      if (retry) await mutation.retry<FindingFixAttempt>();
      else await mutation.execute({
        version: proposal.version,
        body: {
          proposal_id: proposal.id,
          revision,
          occurrence_ids: selected.map((target) => target.occurrence_id),
          ...(candidate ? { candidate_id: candidate.id } : {}),
        },
      }, (intent, attempt) => api.submit(finding.id, intent.version, intent.body, attempt));
      await reload();
    } catch { setError(true); }
    finally { setBusy(false); }
  }

  async function copyInstructions() {
    try {
      await navigator.clipboard.writeText([
        `Finding ${finding.id}`, `Proposal ${proposal.id}`, `Revision ${revision}`,
        ...edits.map((edit) => `${edit.path}:${edit.start_line}`),
        ...selected.map((target) => `Occurrence ${target.occurrence_id}`),
        ...(proposal.container && candidate ? [
          `Current base digest ${proposal.container.current_digest}`,
          `Replacement base digest ${candidate.replacement_digest}`,
          "Build the workload image, assess the new workload image digest, then confirm the affected production workload runs that exact image.",
        ] : []),
      ].join("\n"));
      setCopyState("Instructions copied.");
    } catch {
      setCopyState("Copy the reviewed locations from the preview.");
    }
  }

  return <div className="fix-review">
    <p>{proposal.reason}</p>
    <dl className="detail-facts">
      <div><dt>Confidence</dt><dd>{proposal.confidence.replaceAll("_", " ")}</dd></div>
      <div><dt>Reviewed revision</dt><dd>{revision}</dd></div>
      {proposal.dependency && <>
        <div><dt>Package</dt><dd>{proposal.dependency.package}</dd></div>
        <div><dt>Advisory</dt><dd>{proposal.dependency.advisory}</dd></div>
        <div><dt>Update</dt><dd>{proposal.dependency.current} → {proposal.dependency.replacement}</dd></div>
        <div><dt>Transitive changes</dt><dd>{proposal.dependency.transitive_changes.join(", ") || "None"}</dd></div>
      </>}
      {proposal.container && <>
        <div><dt>Current base image</dt><dd><code>{proposal.container.current_digest}</code></dd></div>
        <div><dt>Repository ID</dt><dd><code>{proposal.source?.source.repository_id}</code></dd></div>
        {candidate && <div><dt>Dockerfile location</dt><dd>{candidate.edit.path}:{candidate.edit.start_line}</dd></div>}
        <div><dt>Workload evidence</dt><dd>{workloads.length ? <ul>{workloads.map((workload) =>
          <li key={workload.id}>{workload.location}</li>)}</ul> : "No linked workload evidence."}</dd></div>
      </>}
      {proposal.cloud && <>
        <div><dt>AWS account</dt><dd>{proposal.cloud.account_id}</dd></div>
        <div><dt>Resource</dt><dd>{proposal.cloud.resource_id}</dd></div>
        <div><dt>Current state</dt><dd>{proposal.cloud.current_state}</dd></div>
        <div><dt>Desired state</dt><dd>{proposal.cloud.desired_state}</dd></div>
        <div><dt>Rollback</dt><dd>{proposal.cloud.rollback}</dd></div>
        <div><dt>Required read-back</dt><dd>{proposal.cloud.read_back}</dd></div>
      </>}
      {proposal.source && <div><dt>Validation</dt><dd>{proposal.source.validation}</dd></div>}
    </dl>
    {proposal.category === "code" && <>
      {draft && <p><a href={draft.url}>Recorded draft pull request</a>. {selectable.length > 0 ? "Select additional locations for review." : "All eligible locations are included in the recorded draft."}</p>}
      <fieldset disabled={disabled}>
        <legend>{draft ? "Remaining eligible locations" : "Eligible locations"}</legend>
        {targets.map((target) => {
          const location = eligible.get(target.occurrence_id)?.location ?? target.edits.map((edit) => `${edit.path}:${edit.start_line}`).join(", ");
          if (draft?.occurrenceIDs.has(target.occurrence_id)) return <p key={target.occurrence_id}>{location} · Included in the recorded draft</p>;
          return <label key={target.occurrence_id}>
            <input type="checkbox" checked={selectedIDs.includes(target.occurrence_id)} disabled={!eligible.has(target.occurrence_id)}
              onChange={(event) => {
                const checked = event.target.checked;
                setSelectedIDs((ids) => checked ? [...ids, target.occurrence_id] : ids.filter((id) => id !== target.occurrence_id));
                setShowPreview(false);
                setCopyState("");
              }} />
            {location}
          </label>;
        })}
      </fieldset>
    </>}
    {proposal.container && <Select label="Replacement image" disabled={disabled} value={candidateID} onChange={(event) => {
      setCandidate(event.target.value);
      setShowPreview(false);
      setCopyState("");
    }}>
      {proposal.container.candidates.map((choice) => <option key={choice.id} value={choice.id}>{choice.label}</option>)}
    </Select>}
    {candidate && <p>{candidate.fixed} fixed · {candidate.remaining} remaining · {candidate.introduced} introduced. {candidate.compatibility} <code>{candidate.replacement_digest}</code></p>}
    {proposal.container && !ready && <p>Reload the finding and confirm the Dockerfile revision and build evidence for the current occurrence before reviewing this change.</p>}
    {proposal.container && ready && !writable && <p>Draft submission is unavailable. Ask the repository owner to confirm the Dockerfile and draft permissions for this revision, or share the selected change.</p>}
    <Button variant={showPreview ? "secondary" : "primary"} disabled={!ready || disabled} onClick={() => setShowPreview(true)}>
      {draft ? "Review additional changes" : proposal.source ? "Review exact diff" : "Review planned scope"}
    </Button>
    {showPreview && ready && <section aria-label="Selected fix preview" className="fix-review__handoff">
      <h4>Selected fix preview</h4>
      <p>{selected.length} {selected.length === 1 ? "location" : "locations"} selected</p>
      {edits.map((edit) => <pre key={`${edit.path}/${edit.start_line}`}>{[
        `${edit.path}:${edit.start_line}`,
        ...edit.before.map((line) => `- ${line}`),
        ...edit.after.map((line) => `+ ${line}`),
      ].join("\n")}</pre>)}
      {draft && <p>Zasp checks that the recorded draft still matches the proposal before adding the selected changes.</p>}
      {writable && <Button variant="primary" disabled={disabled} onClick={() => void submit(false)}>
        {draft ? "Add selected changes to draft" : proposal.source ? "Request draft pull request" : "Request owner review"}
      </Button>}
      {!writable && <>
        <Button variant="primary" onClick={() => void copyInstructions()}>Copy instructions</Button>
        {copyState && <p role="status">{copyState}</p>}
      </>}
    </section>}
    {mutation.canRetry && <Button disabled={busy} onClick={() => void submit(true)}>Retry original fix submission</Button>}
    {error && <p role="alert">{mutation.canRetry ? "The response was lost. Retry uses the original reviewed selection." : "Fix access or scope changed. Reload the finding before retrying."}</p>}
  </div>;
}

function AttemptReview({ attempt, locations, api, mayWrite, reload }: { attempt: FindingFixAttempt; locations: readonly string[]; api: FindingFixAPI; mayWrite: boolean; reload(): Promise<void> }) {
  const plan = attempt.cloud_plan;
  const [reason, setReason] = useState("");
  const [rollback, setRollback] = useState(plan?.rollback ?? "");
  const [readBack, setReadBack] = useState(plan?.read_back ?? "");
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  const mutation = useRetainedWorkflowMutation<Review>(`finding:fix:review:${attempt.id}`, mayWrite);
  const disabled = busy || mutation.isUnresolved;
  const canAmend = mayWrite && !!plan && attempt.available_actions.includes("resubmit");
  const amended = !!plan && !!rollback.trim() && !!readBack.trim() && (rollback.trim() !== plan.rollback || readBack.trim() !== plan.read_back);
  async function review(decision?: FindingFixReview["decision"]) {
    if (!mayWrite || busy || (decision ? disabled || !reason.trim() || decision === "resubmit" && canAmend && !amended : !mutation.canRetry)) return;
    setBusy(true);
    setError(false);
    try {
      if (decision) {
        const amendment = decision === "resubmit" && canAmend ? { rollback: rollback.trim(), read_back: readBack.trim() } : undefined;
        const reviewed = decision === "approve" && plan ? { reviewed_plan_version: attempt.version } : {};
        await mutation.execute({ version: attempt.version, body: { attempt_id: attempt.id, decision, reason: reason.trim(), ...reviewed, ...(amendment ? { amendment } : {}) } },
          (intent, key) => api.review(attempt.finding_id, intent.version, intent.body, key));
      } else await mutation.retry<FindingFixAttempt>();
      setReason("");
      await reload();
    } catch { setError(true); }
    finally { setBusy(false); }
  }
  return <article>
    <p>{stateLabels[attempt.state]} · <Time value={attempt.updated_at} /></p>
    <p>Attempt <code>{attempt.id}</code> · Production verification pending</p>
    <dl className="detail-facts">
      <div><dt>Proposal</dt><dd><code>{attempt.proposal_id}</code></dd></div>
      <div><dt>Requested by</dt><dd><code>{attempt.actor_id}</code></dd></div>
      <div><dt>Selected locations</dt><dd>{locations.join(", ")}</dd></div>
    </dl>
    {plan && <section aria-label="Current Cloud review plan">
      <dl className="detail-facts">
        <div><dt>AWS account</dt><dd>{plan.account_id}</dd></div>
        <div><dt>Resource</dt><dd>{plan.resource_id}</dd></div>
        <div><dt>Observed state</dt><dd>{plan.current_state}</dd></div>
        <div><dt>Desired state</dt><dd>{plan.desired_state}</dd></div>
        <div><dt>Rollback</dt><dd>{plan.rollback}</dd></div>
        <div><dt>Required read-back</dt><dd>{plan.read_back}</dd></div>
      </dl>
    </section>}
    {attempt.state === "draft_opened" && attempt.external_receipt && draftReceipt.test(attempt.external_receipt) && <a href={attempt.external_receipt}>Open draft pull request</a>}
    {attempt.review_feedback && <p>Reviewer feedback {attempt.review_feedback}</p>}
    {mayWrite && attempt.available_actions.length > 0 && <>
      <Field label="Review reason" value={reason} disabled={disabled} maxLength={512} onChange={(event) => setReason(event.target.value)} />
      {canAmend && <>
        <Field label="Revise rollback" value={rollback} disabled={disabled} maxLength={512} onChange={(event) => setRollback(event.target.value)} />
        <Field label="Revise required read-back" value={readBack} disabled={disabled} maxLength={512} onChange={(event) => setReadBack(event.target.value)} />
      </>}
      <div className="button-row">{attempt.available_actions.map((action) =>
        <Button key={action} disabled={disabled || !reason.trim() || action === "resubmit" && canAmend && !amended} onClick={() => void review(action)}>{reviewActions[action]}</Button>)}</div>
    </>}
    {mutation.canRetry && <Button disabled={busy} onClick={() => void review()}>Retry original fix review</Button>}
    {error && <p role="alert">{mutation.canRetry ? "The response was lost. Retry retains the original review." : "The review changed or access was withdrawn. Reload its current state."}</p>}
  </article>;
}
