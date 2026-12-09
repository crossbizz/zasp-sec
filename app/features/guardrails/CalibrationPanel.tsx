"use client";

import { lazy, Suspense, useCallback, useMemo, useRef, useState } from "react";
import type { AnalystFeedback, CalibrationMetrics, RuleSuppressionMode } from "../../../apps/web/api/generated";
import { useAPI } from "../../api/APIProvider";
import { useAPIQuery } from "../../api/query";
import { useOptionalSession } from "../../auth/SessionProvider";
import { SectionTabs } from "../../components/section-tabs";
import { Badge, Button, Card, LoadingState, MetricGrid, Select } from "../../components/ui";
import { Time } from "../../components/time";
import { workflowIdempotencyKey } from "../workflows/api";
import { CalibrationExports } from "./CalibrationExports";
import { createCalibrationAPI } from "./calibration-api";
import "./calibration-panel.css";

const Chart = lazy(() => import("./CalibrationChart"));
const percent = (v: number | null) => v === null ? "No labels" : Math.round(v * 1000) / 10 + "%";
type API = ReturnType<typeof createCalibrationAPI>;

function useCalibrationWrite(refresh: () => Promise<void>) {
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ message: string; error: boolean } | null>(null);
  const attempt = useRef<{ value: string; key: string } | null>(null);
  const active = useRef(false);
  async function write(value: string, save: (key: string) => Promise<unknown>, confirmation: string) {
    if (active.current) return;
    active.current = true;
    if (attempt.current?.value !== value) attempt.current = { value, key: workflowIdempotencyKey() };
    setBusy(true); setFeedback(null);
    try {
      await save(attempt.current.key);
      attempt.current = null;
      await refresh();
      setFeedback({ message: confirmation, error: false });
    } catch { setFeedback({ message: "Could not confirm the change. Refresh to check the current record, or retry.", error: true }); }
    finally { setBusy(false); active.current = false; }
  }
  return { busy, feedback, write };
}

function SuppressionSettings({ api, ruleID, canWrite }: { api: API; ruleID: string; canWrite: boolean }) {
  const query = useAPIQuery("suppression:"+ruleID, useCallback((signal?: AbortSignal) => api.rule(ruleID, signal), [api, ruleID]));
  const rule = query.data;
  const save = useCalibrationWrite(query.retry);
  if (!rule) return query.status === "error" || query.status === "forbidden" ? <div className="calibration__status">
    <p role="alert">Rule settings could not be loaded.</p><Button onClick={() => void query.retry()}>Retry</Button>
  </div> : <LoadingState label="Loading rule settings…" />;
  const change = (mode: RuleSuppressionMode["mode"]) => void save.write(JSON.stringify([rule.rule_id, rule.version, mode]), key => api.setMode(rule, mode, key), "Suppression mode saved.");
  return <div className="calibration__rule">
    <div className="calibration__mode"><strong>Suppression mode</strong><Badge tone={rule.mode === "active" ? "brand" : "neutral"}>{rule.mode === "off" ? "Off" : rule.mode === "shadow" ? "Shadow review" : "Active"}</Badge></div>
    {rule.rule_class === "hard" ? <p>Hard rules follow the mode selected in Rules and cannot be suppressed.</p> : <>
      <p>Shadow review measures what suppression would skip while the current rule still runs.</p>
      <dl className="detail-facts calibration__rule-evidence">
        <div><dt>Shadow labels</dt><dd>{rule.shadow_labels}</dd></div>
        <div><dt>False alerts avoided</dt><dd>{rule.false_alerts_avoided}</dd></div>
        <div><dt>Serious detections missed</dt><dd>{rule.serious_missed}</dd></div>
      </dl>
      {rule.mode === "shadow" && !rule.eligible && <p>This rule is still collecting evidence for a suppression decision.</p>}
      {canWrite && <div className="row-actions calibration__actions">
        {rule.mode !== "off" && <Button disabled={save.busy} onClick={() => change("off")}>Turn suppression off</Button>}
        {rule.mode !== "shadow" && <Button variant="primary" disabled={save.busy} onClick={() => change("shadow")}>{rule.mode === "active" ? "Return to shadow review" : "Start shadow review"}</Button>}
        {rule.mode === "shadow" && rule.eligible && <Button variant="primary" disabled={save.busy} onClick={() => change("active")}>Activate suppression</Button>}
      </div>}
    </>}
    {save.busy && <p role="status">Saving suppression mode…</p>}
    {save.feedback && <p role={save.feedback.error ? "alert" : "status"}>{save.feedback.message}</p>}
  </div>;
}

function Metrics({ data, showChart, onReview }: { data: CalibrationMetrics; showChart: boolean; onReview?: () => void }) {
  return <>
    <MetricGrid metrics={[{ label: "Evaluations", value: data.evaluated }, { label: "Labels collected", value: data.labelled },
      { label: "Calibration error", value: percent(data.ece) }, { label: "Brier score", value: data.brier?.toFixed(3) ?? "No labels" }]} />
    <Card title="Detection reliability">{data.labelled === 0 ? <>
      <p>No labeled evaluations in the past 30 days.</p>
      {onReview && <Button variant="primary" onClick={onReview}>Review decisions</Button>}
    </> : <>
      {showChart && <Suspense fallback={<LoadingState label="Loading chart…" />}><Chart metrics={data} /></Suspense>}
      <details className="calibration__disclosure"><summary>Confidence bins</summary><div className="table-scroll"><table aria-label="Confidence bins" className="data-table"><thead><tr><th>Predicted range</th><th>Labels</th><th>Observed rate</th></tr></thead>
        <tbody>{data.bins.map(b => <tr key={b.lower}><td>{percent(b.lower)}–{percent(b.upper)}</td><td>{b.count}</td><td>{percent(b.observed_rate)}</td></tr>)}</tbody></table></div></details>
      <details className="calibration__disclosure"><summary>Threshold results table</summary><div className="table-scroll"><table aria-label="Threshold results" className="data-table"><thead><tr>{["Threshold","True positives","False positives","True negatives","False negatives","Serious detections retained","Serious detections missed"].map(t => <th key={t}>{t}</th>)}</tr></thead>
        <tbody>{data.thresholds.map(t => <tr key={t.threshold}>{[percent(t.threshold), t.tp, t.fp, t.tn, t.fn, t.serious_tp ?? "Unavailable", t.serious_fn ?? "Unavailable"].map((v, i) => <td key={i}>{v}</td>)}</tr>)}</tbody></table></div></details>
    </>}</Card>
    <Card title={<h2>Deployed-agent discovery</h2>}>{data.discovery.precision === null && data.discovery.recall === null ? <p>No labelled deployments in this period.</p>
      : <p>Precision <strong>{percent(data.discovery.precision)}</strong> · Recall <strong>{percent(data.discovery.recall)}</strong></p>}</Card>
  </>;
}

export function CalibrationPanel({ ruleIDs, canWrite }: { ruleIDs: readonly string[]; canWrite: boolean }) {
  const { client } = useAPI();
  const session = useOptionalSession();
  const canExport = session?.status === "authenticated" && session.hasCapability("compliance.read");
  const [section, setSection] = useState(() => typeof window !== "undefined" && window.location.hash === "#calibration-exports" ? "exports" : "metrics");
  const active = section === "exports" && !canExport ? "metrics" : section;
  const [visited, setVisited] = useState(() => new Set([active]));
  function open(id: string) {
    setSection(id);
    setVisited(values => values.has(id) ? values : new Set([...values, id]));
  }
  const api = useMemo(() => createCalibrationAPI(client), [client]);
  const query = useAPIQuery("calibration:metrics", useCallback((signal?: AbortSignal) => api.metrics(signal), [api]));
  const save = useCalibrationWrite(query.retry);
  const [picked, setPicked] = useState("");
  const ruleID = ruleIDs.includes(picked) ? picked : ruleIDs[0];
  const data = query.data;
  const feedback = (decision: CalibrationMetrics["recent"][number], label: AnalystFeedback["label"]) => {
    const body = { decision_id: decision.decision_id, rule_id: decision.rule_id, label };
    void save.write(JSON.stringify(body), key => api.feedback(body, key), "Decision label saved.");
  };
  const loading = query.status === "loading" || query.status === "idle";
  const fetchStatus = loading ? <LoadingState label="Loading calibration results…" /> : <div className="calibration__status">
    <p role="alert">Calibration data could not be loaded.</p><Button variant="primary" onClick={() => void query.retry()}>Retry</Button>
  </div>;
  return <div className="calibration">
    <SectionTabs active={active} onChange={open} sections={[
      { id: "metrics", label: "Metrics", content: (active === "metrics" || visited.has("metrics")) && <div className="calibration__stack">
        {data ? <>
          <div className="calibration__toolbar"><span>Past 30 days</span><Button disabled={loading} onClick={() => void query.retry()}>Refresh metrics</Button></div>
          {query.status === "stale" && <p role="alert">Couldn’t refresh calibration. Showing previous results.</p>}
          <Metrics data={data} showChart={active === "metrics"} onReview={data.recent.length > 0 ? () => open("feedback") : undefined} />
        </> : <Card title="Calibration metrics">{fetchStatus}</Card>}
      </div> },
      { id: "feedback", label: "Analyst feedback", content: <Card title="Label sampled decisions">
        {data ? <>
          {query.status === "stale" && <p role="alert">Couldn’t refresh decisions. Showing previous results. <Button onClick={() => void query.retry()}>Retry</Button></p>}
          {!data.recent.length ? <p>No decisions are available for review.</p> : <>
            <p>{canWrite ? "Confirm a match or mark it as a false positive." : "Review the labels recorded by analysts."}</p>
            <table className="data-table calibration__feedback" aria-label="Sampled guardrail decisions">
              <thead><tr><th scope="col">Rule</th><th scope="col">Decision time</th><th scope="col">Label</th>{canWrite && <th scope="col">Review</th>}</tr></thead>
              <tbody>{data.recent.map(r => <tr key={r.decision_id + r.rule_id}>
                <th scope="row"><code>{r.rule_id}</code></th>
                <td data-label="Decision time"><Time value={r.occurred_at} /></td>
                <td data-label="Label"><Badge tone={r.label === "confirm_tp" ? "success" : r.label === "mark_fp" ? "warning" : "neutral"}>{r.label === "confirm_tp" ? "True positive" : r.label === "mark_fp" ? "False positive" : "Unlabeled"}</Badge></td>
                {canWrite && <td><div className="row-actions calibration__actions">
                  <Button disabled={save.busy || r.label === "confirm_tp"} onClick={() => feedback(r, "confirm_tp")}>Confirm match</Button>
                  <Button disabled={save.busy || r.label === "mark_fp"} onClick={() => feedback(r, "mark_fp")}>Mark false positive</Button>
                </div></td>}
              </tr>)}</tbody>
            </table>
          </>}
          {save.busy && <p role="status">Saving label…</p>}
          {save.feedback && <p role={save.feedback.error ? "alert" : "status"}>{save.feedback.message}</p>}
        </> : fetchStatus}
      </Card> },
      { id: "suppression", label: "Suppression", content: (active === "suppression" || visited.has("suppression")) && <Card title="Rule suppression">
        {ruleID ? <>
          <Select label="Guardrail rule" value={ruleID} onChange={e => setPicked(e.target.value)}>{ruleIDs.map(id => <option key={id}>{id}</option>)}</Select>
          <SuppressionSettings key={ruleID} api={api} ruleID={ruleID} canWrite={canWrite} />
        </> : <p>Rule settings are unavailable. Open Rules to check the policy.</p>}
      </Card> },
      canExport && { id: "exports", label: "Exports", content: (active === "exports" || visited.has("exports")) && <CalibrationExports /> },
    ]} />
  </div>;
}
