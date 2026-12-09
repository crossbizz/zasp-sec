"use client";

import { useCallback, useEffect, useState } from "react";
import { CircleAlert, Radio } from "lucide-react";

import { APIProductError, APITransportError } from "../../../apps/web/api/client";
import { GATEWAY_TOOL_RISKS, type GatewayPolicy, type MCPToolRiskClass } from "../../../apps/web/api/gateway-decoders";
import { Badge, Button, Card, Field, LoadingState, Select } from "../../components/ui";
import { organizationPlanMessage } from "../identity/organization-plan-errors";
import { GatewayConflict, type GatewayAPI } from "./gateway-api";
import "./gateway-policy.css";

type PolicyLoad = { status: "loading" } | { status: "error"; issue: unknown } | { status: "ready"; policy: GatewayPolicy };
type PolicyDraft = { unapproved: "allow" | "refuse"; risks: readonly MCPToolRiskClass[]; rate: string };

const riskLabels: Readonly<Record<MCPToolRiskClass, string>> = {
  execute: "Execute (runs code or commands)", write: "Write (changes something)", network: "Network (fetches from an address)", read: "Read", unclassified: "Unclassified",
};

function draftOf(policy: GatewayPolicy): PolicyDraft {
  return { unapproved: policy.unapproved_servers, risks: policy.denied_tool_risks, rate: String(policy.requests_per_minute) };
}

export function GatewayPolicyCard({ api, canWrite, onOpenSetup }: { api: GatewayAPI; canWrite: boolean; onOpenSetup?(): void }) {
  const [load, setLoad] = useState<PolicyLoad>({ status: "loading" });
  const [draft, setDraft] = useState<PolicyDraft>({ unapproved: "allow", risks: [], rate: "600" });
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const reload = useCallback(async (signal?: AbortSignal) => {
    try {
      const policy = await api.getPolicy(signal);
      if (signal?.aborted) return false;
      setLoad({ status: "ready", policy });
      setDraft(draftOf(policy));
      return true;
    } catch (issue) {
      if (!signal?.aborted) setLoad({ status: "error", issue });
      return false;
    }
  }, [api]);
  useEffect(() => {
    const controller = new AbortController();
    queueMicrotask(() => { if (!controller.signal.aborted) void reload(controller.signal); });
    return () => controller.abort();
  }, [reload]);

  const policy = load.status === "ready" ? load.policy : null;
  const rate = /^(0|[1-9][0-9]{0,5})$/.test(draft.rate) ? Number(draft.rate) : Number.NaN;
  const validRate = Number.isInteger(rate) && rate <= 100_000;
  const dirty = policy !== null && (draft.unapproved !== policy.unapproved_servers || draft.rate !== String(policy.requests_per_minute)
    || [...draft.risks].sort().join() !== [...policy.denied_tool_risks].sort().join());

  const save = async () => {
    if (!policy || !dirty || !validRate || busy || !canWrite) return;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const saved = await api.savePolicy({ unapproved_servers: draft.unapproved, denied_tool_risks: GATEWAY_TOOL_RISKS.filter(risk => draft.risks.includes(risk)), requests_per_minute: rate }, policy.version);
      setLoad({ status: "ready", policy: saved });
      setDraft(draftOf(saved));
      setNotice(`Gateway policy saved as version ${saved.version}.`);
    } catch (failure) {
      if (failure instanceof GatewayConflict) {
        const updated = await reload();
        if (updated) setError("The policy was changed by someone else. Review the latest settings before making your changes again.");
      } else if (failure instanceof APIProductError && (failure.status === 401 || authorizationUnconfirmed(failure))) {
        setLoad({ status: "error", issue: failure });
      } else {
        setError(organizationPlanMessage(failure) ?? saveFailure(failure));
      }
    } finally { setBusy(false); }
  };

  function retry() {
    setError("");
    setNotice("");
    setLoad({ status: "loading" });
    void reload();
  }

  return <Card title="Hosted gateway policy" className="gateway-policy" action={policy && <Badge tone={policy.version === 0 ? "neutral" : "brand"}>{policy.version === 0 ? "Defaults" : `Version ${policy.version}`}</Badge>}>
    <div className="gateway-policy__body">
      {load.status === "loading" && <LoadingState label="Loading gateway policy…" />}
      {load.status === "error" && <GatewayPolicyError issue={load.issue} onRetry={retry} />}
      {policy && <>
        <div className="gateway-policy__availability">
          <Radio aria-hidden="true" size={18} />
          <div><strong>{policy.gateway_enabled ? "Gateway available" : "Gateway traffic is off"}</strong>
            <p>{policy.gateway_enabled ? "These settings apply to agents routed through your hosted gateway." : <>You can prepare the policy now. Ask your deployment operator to enable <code>hostedGateway.enabled</code> before routing traffic.</>}</p>
          </div>
          {policy.gateway_enabled && onOpenSetup && <Button type="button" onClick={onOpenSetup}>Set up gateway</Button>}
        </div>
        <form className="gateway-policy__form" onSubmit={event => { event.preventDefault(); void save(); }}>
          <div className="gateway-policy__settings">
            <div>
              <Select label="Unapproved MCP servers" value={draft.unapproved} disabled={!canWrite || busy} onChange={event => setDraft(current => ({ ...current, unapproved: event.target.value === "refuse" ? "refuse" : "allow" }))}>
                <option value="allow">Allow unapproved servers</option>
                <option value="refuse">Require registry approval</option>
              </Select>
              <p>Servers marked as blocked are always refused.</p>
            </div>
            <Field label="Requests per minute per token" aria-label="Requests per minute per token" inputMode="numeric" value={draft.rate} disabled={!canWrite || busy} aria-invalid={!validRate} hint="Use 0 for no limit." error={validRate ? undefined : "Enter a whole number from 0 to 100,000."} onChange={event => setDraft(current => ({ ...current, rate: event.target.value.trim() }))} />
          </div>
          <fieldset className="gateway-policy__risks" disabled={!canWrite || busy}>
            <legend>Block tool risk classes</legend>
            <p>The gateway hides matching tools from discovery and refuses calls to them. You can also restrict tools by name in Gateway servers.</p>
            <div>{GATEWAY_TOOL_RISKS.map(risk => <label key={risk}><input type="checkbox" checked={draft.risks.includes(risk)} onChange={event => setDraft(current => ({ ...current, risks: event.target.checked ? [...current.risks, risk] : current.risks.filter(value => value !== risk) }))} />{riskLabels[risk]}</label>)}</div>
          </fieldset>
          {error && <div className="error-banner" role="alert">{error}</div>}
          {notice && <div className="success-banner" role="status">{notice}</div>}
          {canWrite ? <div className="gateway-policy__footer">
            <p>{dirty ? "Unsaved changes" : "Changes apply to new gateway requests."}</p>
            <div className="row-actions">
              <Button type="button" disabled={!dirty || busy} onClick={() => { setDraft(draftOf(policy)); setError(""); setNotice(""); }}>Discard changes</Button>
              <Button type="submit" variant="primary" disabled={!dirty || !validRate || busy}>{busy ? "Saving…" : "Save gateway policy"}</Button>
            </div>
          </div> : <p className="gateway-policy__read-only">Read only. Managing workflows is required to change this policy.</p>}
        </form>
      </>}
    </div>
  </Card>;
}

function GatewayPolicyError({ issue, onRetry }: { issue: unknown; onRetry(): void }) {
  const failure = issue instanceof APIProductError ? issue : undefined;
  const accessDenied = failure?.status === 403;
  const expired = failure?.status === 401;
  const unavailable = failure?.status === 404;
  const accessUnconfirmed = failure && authorizationUnconfirmed(failure);
  const invalidPolicy = issue instanceof APITransportError && issue.kind === "invalid_response";
  const planMessage = organizationPlanMessage(issue);
  return <div className="gateway-policy__recovery" role="alert">
    <CircleAlert size={20} aria-hidden="true" />
    <div><h3>{accessDenied ? "Gateway policy access unavailable" : "Couldn’t load the gateway policy"}</h3>
      <p>{planMessage ?? (accessDenied ? "Ask an administrator to check your access to this environment."
        : expired ? "Sign in again to restore access to the policy."
        : unavailable ? "The policy endpoint is unavailable for this environment. Ask your deployment operator to check gateway support."
        : accessUnconfirmed ? "The server couldn’t verify access to this environment. Retry to check your current access."
        : invalidPolicy ? "The server returned a policy this console couldn’t read. Retry before making changes."
        : "Retry to load the current settings before making changes.")}</p>
      {failure && failure.status >= 500 && <details><summary>Support reference</summary><code>{failure.correlationID}</code></details>}
    </div>
    {!accessDenied && <Button type="button" variant="primary" onClick={onRetry}>Retry</Button>}
  </div>;
}

function authorizationUnconfirmed(error: APIProductError): boolean {
  return ["scope_stale", "authorization_changed", "authorization_pending", "authorization_unavailable"].includes(error.product.code);
}

function saveFailure(issue: unknown): string {
  if (issue instanceof APIProductError && issue.status === 403) return "Managing workflows is required to save this policy.";
  return "The save couldn’t be confirmed. Your draft is still here.";
}
