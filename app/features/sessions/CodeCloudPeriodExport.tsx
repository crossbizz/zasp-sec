"use client";

import { useEffect, useRef, useState, type FormEvent } from "react";
import { requireAPIData, type APIClient } from "../../../apps/web/api/client";
import type { CodeCloudPeriodExport as PeriodSnapshot } from "../../../apps/web/api/generated";
import { readCodeCloudPeriodReport, type CodeCloudPeriodReport as PeriodReport } from "../../../apps/web/api/code-cloud-period";
import { Button, Card, Field } from "../../components/ui";
import type { ComplianceBoundary } from "./ComplianceEvidenceView";
import { CodeCloudPeriodReport } from "./CodeCloudPeriodReport";

const productID = /^pid_[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

export function CodeCloudPeriodExport({ client, boundary }: { client: APIClient; boundary: ComplianceBoundary }) {
  const today = new Date().toISOString().slice(0, 10);
  const [start, setStart] = useState("");
  const [end, setEnd] = useState(today);
  const [id, setID] = useState("");
  const [error, setError] = useState("");
  const [snapshot, setSnapshot] = useState<{ result: PeriodSnapshot; report?: PeriodReport }>();
  const [busy, setBusy] = useState(false);
  const retry = useRef<{ key: string; period_start: string; period_end: string } | null>(null);
  const active = useRef<AbortController | null>(null);

  useEffect(() => () => active.current?.abort(), []);

  async function request(load: (signal: AbortSignal) => Promise<PeriodSnapshot>, onSuccess: (result: PeriodSnapshot) => void) {
    if (active.current || !boundary.isCurrent()) return;
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    try {
      const result = await load(controller.signal);
      if (controller.signal.aborted || !boundary.isCurrent()) return;
      if (result.schema !== "code-cloud-period.v1" || !productID.test(result.id) ||
          result.organization_id !== boundary.organizationID || result.workspace_id !== boundary.workspaceID ||
          result.environment_id !== boundary.environmentID || result.export_actor !== boundary.principalID ||
          result.eligible_assets !== result.assets.length || result.assessed_assets + result.unknown_assets !== result.eligible_assets) {
        throw new Error("The period receipt did not match this export scope");
      }
      const report = readCodeCloudPeriodReport(result);
      onSuccess(result);
      setSnapshot({ result, report });
    } catch {
      if (!controller.signal.aborted && boundary.isCurrent()) {
        setSnapshot(undefined);
        setError("The period export is unavailable. Check the selected dates, scope and export permissions.");
      }
    } finally {
      active.current = null;
      if (!controller.signal.aborted && boundary.isCurrent()) setBusy(false);
    }
  }

  function capture(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!start || !end || start >= end || end > today || !boundary.fresh || active.current) return;
    const period = { period_start: `${start}T00:00:00Z`, period_end: `${end}T00:00:00Z` };
    if (retry.current?.period_start !== period.period_start || retry.current.period_end !== period.period_end) {
      retry.current = { key: `period_${crypto.randomUUID()}`, ...period };
    }
    const key = retry.current.key;
    void request(async signal => requireAPIData<PeriodSnapshot>(await client.POST("/api/v1/code-cloud/evidence-exports", {
      params: { header: { "X-CSRF-Token": "", "Idempotency-Key": key } }, body: period, signal,
    })), result => {
      if (Date.parse(result.period_start) !== Date.parse(period.period_start) || Date.parse(result.period_end) !== Date.parse(period.period_end)) {
        throw new Error("The export did not match the selected period");
      }
      setID(result.id);
    });
  }

  function download() {
    const selected = id.trim();
    if (!productID.test(selected)) return;
    void request(async signal => requireAPIData<PeriodSnapshot>(await client.GET("/api/v1/code-cloud/evidence-exports/{id}", {
      params: { path: { id: selected } }, signal,
    })), result => {
      if (result.id !== selected) throw new Error("The export did not match the requested snapshot");
      const url = URL.createObjectURL(new Blob([JSON.stringify(result, null, 2)], { type: "application/json" }));
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `code-cloud-evidence-${result.id}.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1_000);
    });
  }

  return <Card title={<h2>Code-to-cloud period evidence</h2>}>
    <form onSubmit={capture}>
      <p>Choose the start date and the first date outside the period. Dates use UTC.</p>
      <div className="identity-form-grid">
        <Field label="Start date" type="date" value={start} max={end || today} required disabled={busy} onChange={event => setStart(event.target.value)} />
        <Field label="End date" type="date" value={end} max={today} required disabled={busy} onChange={event => setEnd(event.target.value)} />
      </div>
      <Button type="submit" variant="primary" disabled={busy || !boundary.fresh || !start || !end || start >= end}>Capture evidence snapshot</Button>
    </form>
    {snapshot && <>
      <p role="status">{snapshot.result.assessed_assets} of {snapshot.result.eligible_assets} eligible assets assessed. {snapshot.result.unknown_assets} without complete coverage. {snapshot.result.scoped_exceptions} scoped exceptions at capture.</p>
      {snapshot.report ? <CodeCloudPeriodReport key={snapshot.result.id} report={snapshot.report} />
        : <p>This snapshot predates recorded SLA and control-coverage history.</p>}
    </>}
    <Field label="Evidence snapshot ID" value={id} disabled={busy} onChange={event => setID(event.target.value)} />
    <Button disabled={busy || !productID.test(id.trim())} onClick={download}>Download evidence JSON</Button>
    {error && <p role="alert">{error}</p>}
  </Card>;
}
