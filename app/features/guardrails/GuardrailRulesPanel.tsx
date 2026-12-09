"use client";

import { useState, type ReactNode } from "react";
import { APIProductError, APITransportError } from "../../../apps/web/api/client";
import type { GuardrailMode, GuardrailPolicy, GuardrailPolicyRule } from "../../../apps/web/api/decoders";
import { Time } from "../../components/time";
import { Badge, Button, Card, EmptyState, LoadingState, SearchBox, Select } from "../../components/ui";
import "./guardrail-rules.css";

export type GuardrailPolicyLoad = { status: "loading" } | { status: "error"; issue: unknown } | { status: "ready"; policy: GuardrailPolicy };

const ruleNames: Record<GuardrailPolicyRule["id"], string> = {
  "injection.instruction_override": "Instruction override",
  "injection.role_switch": "Role switching",
  "injection.hidden_text": "Hidden text",
  "injection.tool_call": "Tool call injection",
  "pii.email": "Email address",
  "pii.phone": "Phone number",
  "pii.credit_card": "Credit card number",
  "pii.us_ssn": "US Social Security number",
  "secret.aws_access_key_id": "AWS access key ID",
  "secret.private_key": "Private key",
  "secret.bearer_token": "Bearer token",
};
const categoryLabels = { prompt_injection: "Prompt injection", sensitive_data: "Sensitive data" } as const;
const modeLabels = { block: "Block", redact: "Redact", monitor: "Monitor only", off: "Off" } as const;

export function GuardrailRulesPanel({ load, draft, canWrite, busy, feedback, onChange, onDiscard, onSave, onRetry }: {
  load: GuardrailPolicyLoad;
  draft: Readonly<Record<string, GuardrailMode>>;
  canWrite: boolean;
  busy: boolean;
  feedback: ReactNode;
  onChange(id: string, mode: GuardrailMode): void;
  onDiscard(): void;
  onSave(): void;
  onRetry(): void;
}) {
  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("all");
  const policy = load.status === "ready" ? load.policy : null;
  const term = search.trim().toLowerCase();
  const rules = policy?.rules.filter(rule => (category === "all" || rule.category === category) &&
    `${ruleNames[rule.id]} ${rule.id} ${rule.description}`.toLowerCase().includes(term)) ?? [];
  const changes = policy?.rules.filter(rule => draft[rule.id] !== rule.mode).length ?? 0;

  return <div className="guardrail-rules">
    <Card title="Guardrail policy" action={policy && <Badge tone={policy.version ? "brand" : "neutral"}>{policy.version ? `Version ${policy.version}` : "Defaults"}</Badge>}>
      {load.status === "loading" && <LoadingState label="Loading guardrail rules…" />}
      {load.status === "error" && <GuardrailPolicyError issue={load.issue} onRetry={onRetry} />}
      {policy && <>
        <div className="guardrail-rules__toolbar">
          <div className="guardrail-rules__intro">
            <p>{policy.version === 0 ? "Rules use their default modes until a policy is saved." : <>Last saved <Time value={policy.updated_at ?? ""} />.</>}</p>
            <details>
              <summary>What each mode does</summary>
              <dl>
                <div><dt>Block</dt><dd>Stops the interaction.</dd></div>
                <div><dt>Redact</dt><dd>Replaces matched text where the rule supports redaction.</dd></div>
                <div><dt>Monitor only</dt><dd>Records the match without enforcing this rule.</dd></div>
                <div><dt>Off</dt><dd>Skips the rule.</dd></div>
              </dl>
            </details>
          </div>
          <div className="guardrail-rules__filters">
            <SearchBox type="search" aria-label="Search guardrail rules" placeholder="Search rules" value={search} onChange={event => setSearch(event.target.value)} />
            <Select label="Rule category" value={category} onChange={event => setCategory(event.target.value)}>
              <option value="all">All categories</option>
              {Object.entries(categoryLabels).map(([value, name]) => <option key={value} value={value}>{name}</option>)}
            </Select>
          </div>
          {!canWrite && <p>You can view this policy. Changing it needs permission to manage workflows.</p>}
        </div>
        <div className="guardrail-rules__editor">
          {rules.length > 0 ? <>
            {/* eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex -- Read-only users need keyboard access to the scrolling rule list. */}
            <div className="table-scroll guardrail-rules__scroll" role="region" aria-label="Guardrail rule list" tabIndex={0}>
              <table className="data-table guardrail-rules__table" aria-label="Guardrail rules">
                <thead><tr><th scope="col">Rule</th><th scope="col">Category</th><th scope="col">What it matches</th><th scope="col">Mode</th></tr></thead>
                <tbody>{rules.map(rule => {
                  const mode = draft[rule.id] ?? rule.mode;
                  return <tr key={rule.id} data-changed={mode !== rule.mode || undefined}>
                    <th scope="row" className="guardrail-rules__name">
                      <strong>{ruleNames[rule.id]}</strong><small><code>{rule.id}</code></small>
                      {rule.rule_class && <small>{rule.rule_class === "hard" ? "Hard rule" : "Heuristic rule"}</small>}
                    </th>
                    <td className="guardrail-rules__category"><span className="guardrail-rules__mobile-label" aria-hidden="true">Category</span>{categoryLabels[rule.category]}</td>
                    <td className="guardrail-rules__description">{rule.description}</td>
                    <td className="guardrail-rules__mode">
                      <span className="guardrail-rules__mobile-label" aria-hidden="true">Mode</span>
                      <Select label={`Mode of ${rule.id}`} value={mode} disabled={!canWrite || busy} onChange={event => onChange(rule.id, event.target.value as GuardrailMode)}>
                        {Object.entries(modeLabels).filter(([value]) => value !== "redact" || rule.redactable).map(([value, name]) =>
                          <option key={value} value={value}>{name}{value === rule.default_mode ? " (default)" : ""}</option>)}
                      </Select>
                      {mode !== rule.mode && <small className="guardrail-rules__unsaved">Unsaved</small>}
                    </td>
                  </tr>;
                })}</tbody>
              </table>
            </div>
          </> : <EmptyState title="No matching rules" description="Try another rule name or category." action={<Button onClick={() => { setSearch(""); setCategory("all"); }}>Clear filters</Button>} />}
          <div className="guardrail-rules__footer">
            <p aria-live="polite">{rules.length === policy.rules.length ? `${rules.length} rules` : `${rules.length} of ${policy.rules.length} rules`}
              {canWrite && changes > 0 && <> · {changes} {changes === 1 ? "unsaved change" : "unsaved changes"}</>}
            </p>
            {canWrite && <div className="row-actions">
              <Button disabled={!changes || busy} onClick={onDiscard}>Discard changes</Button>
              <Button variant="primary" disabled={!changes || busy} onClick={onSave}>{busy ? "Saving…" : "Save policy"}</Button>
            </div>}
            {feedback}
          </div>
        </div>
      </>}
    </Card>
  </div>;
}

function GuardrailPolicyError({ issue, onRetry }: { issue: unknown; onRetry(): void }) {
  const failure = issue instanceof APIProductError ? issue : undefined;
  const accessDenied = failure?.status === 403;
  const expired = failure?.status === 401;
  const invalid = issue instanceof APITransportError && issue.kind === "invalid_response";
  const accessUnconfirmed = failure && ["scope_stale", "authorization_changed", "authorization_pending", "authorization_unavailable"].includes(failure.product.code);
  return <div className="guardrail-rules__unavailable" role="alert">
    <strong>The guardrail policy is unavailable.</strong>
    <p>{accessDenied ? "Ask an administrator to check your access to this environment."
      : expired ? "Sign in again to view the policy."
      : accessUnconfirmed ? "The server couldn’t verify access to this environment. Retry to check your current access."
      : invalid ? "The server returned settings this page couldn’t verify. Retry before making changes."
      : "Retry to load the current rules before making changes."}</p>
    {failure && failure.status >= 500 && <details><summary>Support reference</summary><code>{failure.correlationID}</code></details>}
    {!accessDenied && !expired && <Button variant="primary" onClick={onRetry}>Retry</Button>}
  </div>;
}
