"use client";

import { useState } from "react";

import { findingBuckets, findingPriorities, findingSurfaces, type GroupedFinding } from "../../../apps/web/api/finding-queue";
import { TablePagination, usePagedRows } from "../../components/table-tools";
import { Time } from "../../components/time";
import { Button, Field } from "../../components/ui";
import { activityLink, type ActivityScope } from "../../domain/activity-links";
import { FindingOccurrenceActions, type OccurrenceControls } from "./FindingOccurrenceActions";
import { compactFindingLocation } from "./finding-location";

const dispositions = { active: "Active", auto_ignored: "Auto-ignored", accepted_exception: "Accepted exception", verified: "Verified" } as const;

export function FindingRefinement({ finding }: { finding: GroupedFinding }) {
  const decision = finding.refinement;
  return <section className="risk-detail-section" aria-label="Refinement decision">
    <h3>Refinement decision</h3>
    <p><strong>{findingBuckets[decision.bucket]}</strong> · {decision.reason}</p>
    <dl className="detail-facts">
      <div><dt>Priority</dt><dd>{findingPriorities[finding.priority]}</dd></div>
      <div><dt>Owner</dt><dd>{finding.owner || "No owner assigned"}</dd></div>
      {finding.application && <div><dt>Application</dt><dd>{finding.application}</dd></div>}
      {finding.sla_due && <div><dt>SLA due</dt><dd><Time value={finding.sla_due} /></dd></div>}
    </dl>
    <details className="risk-detail-disclosure">
      <summary>Decision details</summary>
      <dl className="detail-facts">
        <div><dt>Confidence</dt><dd>{decision.confidence}</dd></div>
        <div><dt>Evidence coverage</dt><dd>{decision.coverage}</dd></div>
        <div><dt>First discovered</dt><dd><Time value={finding.first_seen} /></dd></div>
        <div><dt>Rule version</dt><dd>{decision.rule_version}</dd></div>
      </dl>
    </details>
  </section>;
}

export function FindingGroupEvidence({ finding, selectedOccurrence, controls }: { finding: GroupedFinding; selectedOccurrence?: string; controls?: OccurrenceControls }) {
  const occurrences = finding.occurrences ?? [];
  const selected = occurrences.find(occurrence => occurrence.id === selectedOccurrence);
  const ordered = selected ? [selected, ...occurrences.filter(occurrence => occurrence.id !== selected.id)] : occurrences;
  const paged = usePagedRows(ordered, occurrence => occurrence.location, 6);
  return <section className="risk-detail-section" aria-label="Occurrences">
    <h3>Occurrences</h3>
    {ordered.length === 0 ? <p>No individual observations were recorded for this finding.</p> : ordered.map(occurrence => {
      const location = compactFindingLocation(occurrence.location);
      return <details key={occurrence.id} className="risk-detail-disclosure" hidden={!paged.rows.includes(occurrence)} open={occurrence.id === selectedOccurrence ? true : undefined}>
        <summary title={occurrence.location}><span>{location}</span><small>{findingSurfaces[occurrence.surface]} · {dispositions[occurrence.disposition]}</small></summary>
        {location !== occurrence.location && <details className="risk-detail-full-location">
          <summary>Full location</summary><code>{occurrence.location}</code>
        </details>}
        <dl className="detail-facts">
          <div><dt>Occurrence ID</dt><dd><code>{occurrence.id}</code></dd></div>
          <div><dt>Original severity</dt><dd>{occurrence.original_severity ?? findingPriorities[occurrence.severity]}</dd></div>
          <div><dt>First seen</dt><dd><Time value={occurrence.first_seen} /></dd></div>
          <div><dt>Last seen</dt><dd><Time value={occurrence.last_seen} /></dd></div>
          {occurrence.revision && <div><dt>Revision</dt><dd><code>{occurrence.revision}</code></dd></div>}
          {occurrence.rule_version && <div><dt>Rule version</dt><dd>{occurrence.rule_version}</dd></div>}
          {occurrence.expires_at && <div><dt>Decision expires</dt><dd><Time value={occurrence.expires_at} /></dd></div>}
          {occurrence.verified_at && <div><dt>Verified at</dt><dd><Time value={occurrence.verified_at} /></dd></div>}
        </dl>
        {occurrence.evidence_ids.length > 0 && <ul aria-label="Observation evidence IDs">
          {occurrence.evidence_ids.map(id => <li key={id}><code>{id}</code></li>)}
        </ul>}
        {controls && <FindingOccurrenceActions finding={finding} occurrence={occurrence} controls={controls} />}
      </details>;
    })}
    <TablePagination paged={paged} label="Occurrences" />
  </section>;
}

export function FindingHandoff({ finding, scope, guidance }: {
  finding: GroupedFinding;
  scope: ActivityScope;
  guidance: { fix: string; verify: string };
}) {
  const [preview, setPreview] = useState(false);
  const [copy, setCopy] = useState<"idle" | "copied" | "manual">("idle");
  const observations = (finding.occurrences ?? []).map(occurrence => {
    const revision = occurrence.revision && /^(?:[a-f0-9]{40}|sha256:[a-f0-9]{64})$/.test(occurrence.revision) ? occurrence.revision : undefined;
    return `${findingSurfaces[occurrence.surface]} ${occurrence.id}${revision ? ` at ${revision}` : ""}`;
  });
  const path = activityLink({ kind: "finding", id: finding.id }, scope);
  const text = [
    `Finding ${finding.id}`,
    typeof window === "undefined" ? path : new URL(path, window.location.origin).href,
    `Owner\n${finding.owner || "Unassigned"}`,
    `Scope\n${observations.join(", ") || "See finding evidence"}`,
    `Evidence references\n${finding.evidence_ids.join(", ")}`,
    `Proposed action\n${guidance.fix}`,
    "Test\nRerun the corresponding source check on the reviewed change.",
    `Verification\n${guidance.verify}`,
  ].join("\n\n");
  return <section className="risk-detail-section" aria-label="Developer handoff">
    <h3>Developer handoff</h3>
    <Button type="button" variant="secondary" aria-expanded={preview} onClick={() => setPreview(!preview)}>{preview ? "Hide fix instructions" : "Preview fix instructions"}</Button>
    {preview && <>
      <Field multiline label="Fix instructions" value={text} rows={8} readOnly />
      <Button type="button" onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setCopy("copied");
        } catch {
          setCopy("manual");
        }
      }}>Copy fix instructions</Button>
      {copy === "copied" && <p role="status">Fix instructions copied.</p>}
      {copy === "manual" && <p role="status">Clipboard access is unavailable. Select the instructions to copy them manually.</p>}
    </>}
  </section>;
}
