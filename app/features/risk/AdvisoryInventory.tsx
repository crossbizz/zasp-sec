"use client";

import { useCallback, useEffect, useId, useState } from "react";
import type { AdvisoryInventoryReader, AdvisorySourceLinkReview, AdvisorySourceLinkReviewer } from "../../../apps/web/api/advisory-inventory";
import type { AdvisorySourceLink, AdvisorySourceLinkReceipt } from "../../../apps/web/api/generated";
import { useRetainedWorkflowMutation } from "../workflows/useRetainedWorkflowMutation";
import { useAPIQuery } from "../../api/query";
import { Time } from "../../components/time";
import { Button } from "../../components/ui";

const labels = { affected: "Affected", unknown: "Unknown" } as const;

export function AdvisoryInventory({ advisory, list, openFinding, review }: {
  advisory: string;
  list: AdvisoryInventoryReader;
  review?: AdvisorySourceLinkReviewer;
  openFinding(findingID: string, occurrenceID: string): void;
}) {
  const [open, setOpen] = useState(false);
  const [now, setNow] = useState(Date.now);
  const [history, setHistory] = useState<readonly (string | undefined)[]>([undefined]);
  const cursor = history.at(-1);
  const panel = useId();
  const read = useCallback((signal?: AbortSignal) => list(advisory, cursor, signal), [advisory, cursor, list]);
  const request = useAPIQuery(`risk:advisory-inventory:${advisory}:${cursor ?? ""}`, read, open, { clearOnReload: true });
  const page = request.data;
  const next = page?.page_info.next_cursor;
  useEffect(() => {
    const expiry = page?.items.reduce((nearest, row) => {
      const time = Date.parse(row.evidence?.fresh_until ?? "");
      return time > now ? Math.min(nearest, time) : nearest;
    }, Number.POSITIVE_INFINITY);
    if (expiry === undefined || !Number.isFinite(expiry)) return;
    const timer = window.setTimeout(() => setNow(Date.now()), Math.max(1, expiry - Date.now()));
    return () => window.clearTimeout(timer);
  }, [now, page]);
  return <section className="finding-queue__message">
    <Button type="button" aria-controls={panel} aria-expanded={open} onClick={() => { setNow(Date.now()); setOpen(!open); }}>Check workload impact</Button>
    <div id={panel} hidden={!open}>
      {open && <>
        <h3>Workload impact in this environment</h3>
        {(request.status === "loading" || request.status === "idle") && <p role="status">Loading authorized workloads…</p>}
        {request.status === "forbidden" && <p role="alert">Workload impact is unavailable in this scope.</p>}
        {request.status === "error" && <div role="alert"><p>Workload impact is unavailable.</p><Button type="button" onClick={() => void request.retry()}>Retry</Button></div>}
        {page && (page.items.length === 0 ? <p>No eligible Kubernetes workloads are visible.</p> : <div className="table-scroll"><table className="data-table" aria-label={`Workload impact for ${advisory}`}>
          <thead><tr><th>Workload</th><th>Workload impact</th><th>Evidence scope</th><th>Repository association</th></tr></thead>
          <tbody>{page.items.map(row => {
            const evidence = row.evidence && Date.parse(row.evidence.fresh_until) > now ? row.evidence : undefined;
            return <tr key={row.workload_id}>
              <td>{row.workload_name}</td><td>{labels[evidence ? row.impact : "unknown"]}</td>
              <td>{evidence ? <>{evidence.impact === "assessed_without_match" && <div>No match in assessed container</div>}
                <button type="button" className="row-title" onClick={() => openFinding(evidence.finding_id, evidence.occurrence_id)}>Open finding</button>
                <div>{evidence.container_name} · <code>{evidence.digest}</code></div>
                <div>Observed <Time value={evidence.deployment_observed_at} /> · Fresh until <Time value={evidence.fresh_until} /></div></> : "Current evidence unavailable"}</td>
              <td>{row.source_link ? <SourceLink key={row.source_link.basis_digest} link={row.source_link} review={review} /> : "No repository association"}</td>
            </tr>;
          })}</tbody>
        </table></div>)}
        {page && <div className="button-row">
          {history.length > 1 && <Button type="button" onClick={() => setHistory(history.slice(0, -1))}>Previous workload page</Button>}
          {next && <Button type="button" onClick={() => setHistory([...history, next])}>Next workload page</Button>}
          <Button type="button" onClick={() => void request.retry()}>Refresh workload evidence</Button>
        </div>}
      </>}
    </div>
  </section>;
}

function SourceLink({ link, review }: { link: AdvisorySourceLink; review?: AdvisorySourceLinkReviewer }) {
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string>();
  const [receipt, setReceipt] = useState<AdvisorySourceLinkReceipt>();
  const mutation = useRetainedWorkflowMutation<AdvisorySourceLinkReview>(`advisory-source-link:${link.workload_id}`, Boolean(review));
  const shown = receipt ?? link;
  const confirmed = shown.kind === "human_source_association";
  const finish = async (result: Promise<AdvisorySourceLinkReceipt>) => {
    setError(undefined);
    try {
      setReceipt(await result);
    } catch {
      setError("The review could not be confirmed. Refresh the workload evidence to check the current association.");
    }
  };

  return <div>
    <div>{confirmed ? "Human-confirmed association" : "Suggested repository · name match"}</div>
    <div>{shown.repository_name}</div>
    {confirmed ? <dl>
      <dt>Workload ID</dt><dd><code>{shown.workload_id}</code></dd>
      <dt>Repository ID</dt><dd><code>{shown.repository_id}</code></dd>
      <dt>Reason</dt><dd>{shown.reason}</dd>
      <dt>Reviewer</dt><dd><code>{shown.reviewer_id}</code></dd>
      <dt>Reviewed</dt><dd><Time value={shown.reviewed_at} /></dd>
      <dt>Receipt</dt><dd><code>{shown.receipt_id}</code></dd>
    </dl> : review && link.kind === "suggestion" && <details>
      <summary>Review source association</summary>
      <p>Confirm this repository for routing. Package exposure and build origin require separate evidence.</p>
      <form onSubmit={event => {
        event.preventDefault();
        void finish(mutation.execute({ link, reason: reason.trim() }, (intent, attempt) => review(intent, attempt.idempotencyKey)));
      }}>
        <label>Reason <input value={reason} onChange={event => setReason(event.target.value)} maxLength={512} required disabled={mutation.isUnresolved} /></label>
        <Button type="submit" disabled={!reason.trim() || mutation.isUnresolved}>Confirm source association</Button>
      </form>
    </details>}
    {error && <p role="alert">{error}</p>}
    {mutation.canRetry && <Button type="button" onClick={() => void finish(mutation.retry<AdvisorySourceLinkReceipt>())}>Retry source association review</Button>}
  </div>;
}
