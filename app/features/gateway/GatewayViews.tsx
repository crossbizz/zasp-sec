"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ChevronRight, Cpu, Plug, RefreshCw } from "lucide-react";

import { APIProductError } from "../../../apps/web/api/client";
import type { GatewayDecision, GatewayDecisionPage, MCPGatewayServer } from "../../../apps/web/api/gateway-decoders";
import { Badge, Button, Card, Drawer, EmptyState, Field, LoadingState, Select } from "../../components/ui";
import { GatewayConflict, newGatewayServerID, type GatewayActivityFilter, type GatewayAPI } from "./gateway-api";
import { Time } from "../../components/time";
import "./gateway-activity.css";

// The hosted gateway in the product: its policy and its activity on the
// Guardrails page, and the MCP servers registered behind it on the MCP
// servers page. The gateway's traffic itself is sent by agents with an API
// token, never by these views.

const riskTone = { execute: "critical", write: "warning", network: "info", read: "neutral", unclassified: "neutral" } as const;
const approvalTone = { approved: "success", unapproved: "warning", blocked: "critical" } as const;
const approvalLabels = { approved: "Approved", unapproved: "Unapproved", blocked: "Blocked" } as const;
const decisionTone = { allow: "success", redact: "warning", block: "critical" } as const;
const reasonLabels: Readonly<Record<GatewayDecision["reason"], string>> = {
  none: "—", guardrail: "Guardrail rule", server_blocked: "Server blocked in the registry", server_unapproved: "Server not approved", server_disabled: "Server disabled",
  tool_denied: "Tool on the deny list", tool_not_allowed: "Tool not on the allow list", tool_risk_denied: "Tool risk class denied", tools_hidden: "Tools hidden from the list", stream_window_exceeded: "Stream could not be inspected",
};

function baseOrigin(origin?: string): string {
  return origin ?? (typeof window === "undefined" ? "https://<your Zasp address>" : window.location.origin);
}

export { GatewayPolicyCard } from "./GatewayPolicyCard";
export { HostedGatewaySetupCard } from "./HostedGatewaySetupCard";

function subject(decision: GatewayDecision): string {
  if (decision.surface === "mcp") return `${decision.server_name ?? "Removed MCP server"}${decision.tool_name ? ` · ${decision.tool_name}` : ""}`;
  return `${decision.provider ?? "Model provider"}${decision.model ? ` · ${decision.model}` : ""}`;
}

const decisionLabel = { allow: "Allowed", redact: "Redacted", block: "Blocked" } as const;
const directionLabel = { request: "Request", response: "Response" } as const;
const matchedModeLabel = { block: "Block", redact: "Redact", monitor: "Monitor" } as const;
const activityPageSize = 25;

type ActivityFilter = Pick<GatewayActivityFilter, "surface" | "decision">;
type ActivityRequest = { api: GatewayAPI; filter: ActivityFilter; revision: number };
type ActivityRead = { request: ActivityRequest; status: "error" | "restricted" }
  | { request: ActivityRequest; status: "ready"; page: GatewayDecisionPage; older?: "loading" | "error" };

function activityAuthorizationFailure(error: unknown): "restricted" | "error" | undefined {
  if (!(error instanceof APIProductError)) return;
  if (error.status === 401 || error.status === 403) return "restricted";
  const { code } = error.product;
  if (code === "authorization_changed" || code === "scope_stale"
    || code === "authorization_unavailable" || code === "authorization_pending") return "error";
}

export function GatewayActivityCard({ api, onOpenSetup }: { api: GatewayAPI; onOpenSetup?: () => void }) {
  const [filter, setFilter] = useState<ActivityFilter>({});
  const [revision, setRevision] = useState(0);
  const [read, setRead] = useState<ActivityRead | null>(null);
  const [selection, setSelection] = useState<{ request: ActivityRequest; decision: GatewayDecision } | null>(null);
  const olderRequest = useRef<AbortController>(null);
  const request = useMemo(() => ({ api, filter, revision }), [api, filter, revision]);
  const current = read?.request === request ? read : null;
  const results = current?.status === "ready" ? current : null;
  const selected = results && selection?.request === request ? selection.decision : null;
  const filtered = Boolean(filter.surface || filter.decision);
  const refresh = () => setRevision(value => value + 1);
  const clear = () => setFilter({});

  useEffect(() => {
    const controller = new AbortController();
    queueMicrotask(async () => {
      if (controller.signal.aborted) return;
      try {
        const page = await request.api.listActivity({ ...request.filter, limit: activityPageSize }, controller.signal);
        if (!controller.signal.aborted) setRead({ request, status: "ready", page });
      } catch (error) {
        if (!controller.signal.aborted) setRead({ request, status: activityAuthorizationFailure(error) ?? "error" });
      }
    });
    return () => {
      controller.abort();
      olderRequest.current?.abort();
      olderRequest.current = null;
    };
  }, [request]);

  const loadMore = async () => {
    const cursor = results?.page.next_cursor;
    if (!results || !cursor || olderRequest.current) return;
    const controller = new AbortController();
    olderRequest.current = controller;
    setRead({ ...results, older: "loading" });
    try {
      const page = await api.listActivity({ ...filter, limit: activityPageSize, before: cursor }, controller.signal);
      if (controller.signal.aborted) return;
      const existing = new Set(results.page.items.map(decision => decision.id));
      const appended = page.items.filter(decision => !existing.has(decision.id));
      setRead({ request, status: "ready", page: {
        items: [...results.page.items, ...appended],
        next_cursor: page.next_cursor === cursor ? null : page.next_cursor,
      } });
    } catch (error) {
      if (controller.signal.aborted) return;
      const status = activityAuthorizationFailure(error);
      if (status) {
        setSelection(null);
        setRead({ request, status });
      } else {
        setRead({ ...results, older: "error" });
      }
    } finally {
      if (olderRequest.current === controller) olderRequest.current = null;
    }
  };

  return <Card className="gateway-activity" title="Gateway activity"
    action={results && <Button type="button" icon={<RefreshCw size={15} aria-hidden="true" />} onClick={refresh}>Refresh activity</Button>}>
    <div className="gateway-activity__body">
      <p className="gateway-activity__intro">Review decisions for MCP and model traffic through the hosted gateway.</p>
      <div className="gateway-activity__filters" role="group" aria-label="Activity filters">
        <Select label="Traffic" value={filter.surface ?? ""} onChange={(event) => {
          const surface = event.target.value;
          setFilter(value => ({ ...value, surface: surface === "mcp" || surface === "llm" ? surface : undefined }));
        }}>
          <option value="">All traffic</option><option value="mcp">MCP</option><option value="llm">Models</option>
        </Select>
        <Select label="Decision" value={filter.decision ?? ""} onChange={(event) => {
          const decision = event.target.value;
          setFilter(value => ({ ...value, decision: decision === "allow" || decision === "redact" || decision === "block" ? decision : undefined }));
        }}>
          <option value="">All decisions</option><option value="block">Blocked</option><option value="redact">Redacted</option><option value="allow">Allowed</option>
        </Select>
        {filtered && results?.page.items.length !== 0 && <Button type="button" variant="ghost" onClick={clear}>Clear filters</Button>}
        {results && results.page.items.length > 0 && <p className="gateway-activity__count" role="status">
          {results.page.items.length} {results.page.items.length === 1 ? "decision" : "decisions"} shown
        </p>}
      </div>
      {!current && <div className="gateway-activity__state" role="status"><LoadingState label="Loading gateway activity…" /></div>}
      {current?.status === "error" && <div className="gateway-activity__state gateway-activity__error" role="alert">
        <strong>Couldn’t load gateway activity</strong><Button type="button" onClick={refresh}>Retry activity</Button>
      </div>}
      {current?.status === "restricted" && <div className="gateway-activity__state gateway-activity__error" role="alert">
        <strong>Gateway activity is restricted</strong><p>You don’t have access to these decisions in this environment.</p>
      </div>}
      {results?.page.items.length === 0 && <div className="gateway-activity__state" role="status">
        {filtered
          ? <EmptyState title="No matching decisions" description="Try a different traffic or decision filter." action={<Button type="button" onClick={clear}>Clear filters</Button>} />
          : <EmptyState title="No gateway activity yet" description="Decisions appear here after an agent sends traffic through the hosted gateway."
            action={onOpenSetup && <Button type="button" variant="primary" onClick={onOpenSetup}>View gateway setup</Button>} />}
      </div>}
      {results && results.page.items.length > 0 &&
        <GatewayDecisionTable items={results.page.items} onSelect={decision => setSelection({ request, decision })} />}
      {results?.older === "error" && <p className="gateway-activity__paging-error" role="alert">Couldn’t load older decisions. The current results are still shown.</p>}
      {results?.page.next_cursor && <div className="gateway-activity__pagination">
        <Button type="button" disabled={results.older === "loading"} onClick={() => void loadMore()}>
          {results.older === "loading" ? "Loading older decisions…" : results.older === "error" ? "Retry older decisions" : "Load older decisions"}
        </Button>
      </div>}
      {selected && <GatewayDecisionDetails decision={selected} onClose={() => setSelection(null)} />}
    </div>
  </Card>;
}

function GatewayDecisionTable({ items, onSelect }: { items: readonly GatewayDecision[]; onSelect(decision: GatewayDecision): void }) {
  return <div className="gateway-activity__table-frame">
    <table className="data-table gateway-activity__table" aria-label="Gateway activity" role="table">
      <thead><tr role="row">
        <th scope="col" role="columnheader">Target</th><th scope="col" role="columnheader">Decision</th>
        <th scope="col" role="columnheader">Operation</th><th scope="col" role="columnheader">Time</th>
      </tr></thead>
      <tbody>{items.map(decision => {
        const target = subject(decision);
        const Icon = decision.surface === "mcp" ? Plug : Cpu;
        return <tr key={decision.id} role="row">
          <td className="gateway-activity__target">
            <button type="button" className="gateway-activity__inspect" aria-label={`View decision for ${target}`} aria-haspopup="dialog" onClick={() => onSelect(decision)}>
              <span className="gateway-activity__target-icon"><Icon size={16} aria-hidden="true" /></span>
              <span className="gateway-activity__target-copy"><strong>{target}</strong><small>{decision.surface === "mcp" ? "MCP" : "Model"}</small></span>
              <ChevronRight size={14} aria-hidden="true" className="gateway-activity__chevron" />
            </button>
          </td>
          <td className="gateway-activity__decision">
            <Badge tone={decisionTone[decision.decision]}>{decisionLabel[decision.decision]}</Badge>
            {decision.reason !== "none" && <small>{reasonLabels[decision.reason]}</small>}
          </td>
          <td className="gateway-activity__operation"><code>{decision.operation}</code><small>{directionLabel[decision.direction]}</small></td>
          <td className="gateway-activity__time"><Time value={decision.created_at} /></td>
        </tr>;
      })}</tbody>
    </table>
  </div>;
}

function GatewayDecisionDetails({ decision, onClose }: { decision: GatewayDecision; onClose(): void }) {
  return <Drawer open title="Gateway decision" width="medium" onClose={onClose} headerMeta={<Badge tone={decisionTone[decision.decision]}>{decisionLabel[decision.decision]}</Badge>}>
    <div className="gateway-decision">
      <header className="gateway-decision__heading">
        <h3>{subject(decision)}</h3>
        <p>{decision.surface === "mcp" ? "MCP" : "Model"} · <Time value={decision.created_at} /></p>
      </header>
      <dl className="gateway-decision__facts">
        <div><dt>Operation</dt><dd><code>{decision.operation}</code></dd></div>
        <div><dt>Direction</dt><dd>{directionLabel[decision.direction]}</dd></div>
        {decision.reason !== "none" && <div><dt>Reason</dt><dd>{reasonLabels[decision.reason]}</dd></div>}
        <div><dt>Body size</dt><dd>{decision.bytes} {decision.bytes === 1 ? "byte" : "bytes"}</dd></div>
        {decision.agent_id && <div><dt>Agent</dt><dd><code>{decision.agent_id}</code></dd></div>}
      </dl>
      {decision.rules.length > 0 && <details className="gateway-decision__rules" open={decision.rules.length <= 3}>
        <summary>Matched rules ({decision.rules.length})</summary>
        <ul className="gateway-decision__rule-list">
          {decision.rules.map(rule => <li key={rule.id}>
            <code>{rule.id}</code><span>{rule.count} {rule.count === 1 ? "match" : "matches"} · {matchedModeLabel[rule.mode]}</span>
          </li>)}
        </ul>
      </details>}
      <details className="gateway-decision__metadata">
        <summary>Record metadata</summary>
        <p>Gateway decisions store metadata only.</p>
        <dl className="gateway-decision__facts">
          <div><dt>Decision ID</dt><dd><code>{decision.id}</code></dd></div>
          {decision.server_id && <div><dt>Gateway server ID</dt><dd><code>{decision.server_id}</code></dd></div>}
          <div><dt>Principal ID</dt><dd><code>{decision.principal_id}</code></dd></div>
          <div className="gateway-decision__digest"><dt>Body SHA-256 digest</dt><dd><code>{decision.content_digest}</code></dd></div>
        </dl>
      </details>
    </div>
  </Drawer>;
}

function toolNames(value: string): readonly string[] | null {
  const names = value.split(/[\s,]+/).filter((name) => name !== "");
  if (names.length > 128 || names.some((name) => !/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/.test(name)) || new Set(names).size !== names.length) return null;
  return names;
}

function validUpstream(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === "https:" && url.username === "" && url.password === "" && url.search === "" && url.hash === "" && (url.port === "" || url.port === "443") && url.hostname.includes(".") && !value.includes("?") && !value.includes("#");
  } catch { return false; }
}

type ServerForm = { id: string | null; version: number; name: string; url: string; enabled: boolean; allowed: string; denied: string };
const emptyForm: ServerForm = { id: null, version: 0, name: "", url: "", enabled: true, allowed: "", denied: "" };

// The MCP servers registered behind the hosted gateway. Registering one
// gives the address to put in the agent's MCP configuration in place of the
// server's own. No credential of a server is asked for or stored.
export function GatewayServersPanel({ api, canWrite, origin }: { api: GatewayAPI; canWrite: boolean; origin?: string }) {
  const [servers, setServers] = useState<readonly MCPGatewayServer[] | null>(null);
  const [enabled, setEnabled] = useState(true);
  const [failed, setFailed] = useState(false);
  const [form, setForm] = useState<ServerForm | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const reload = useCallback(async (signal?: AbortSignal) => {
    try {
      const list = await api.listServers(signal);
      if (signal?.aborted) return;
      setServers(list.items); setEnabled(list.gateway_enabled); setFailed(false);
    } catch { if (!signal?.aborted) setFailed(true); }
  }, [api]);
  useEffect(() => {
    const controller = new AbortController();
    queueMicrotask(() => void reload(controller.signal));
    return () => controller.abort();
  }, [reload]);
  const base = baseOrigin(origin);
  const allowed = form ? toolNames(form.allowed) : [];
  const denied = form ? toolNames(form.denied) : [];
  const formError = !form ? "" : form.name.trim() === "" || form.name.trim().length > 128 ? "Enter a name of at most 128 characters."
    : !validUpstream(form.url) ? "Enter the server's https address, without credentials, a query or a port other than 443. The server's token is not entered here."
      : allowed === null || denied === null ? "Tool names are letters, digits and . _ : / - separated by commas or spaces."
        : allowed.some((name) => denied.includes(name)) ? "A tool cannot be on both lists." : "";
  const submit = async () => {
    if (!form || formError !== "" || busy || !canWrite || allowed === null || denied === null) return;
    setBusy(true); setError(""); setNotice("");
    try {
      const saved = await api.saveServer(form.id ?? newGatewayServerID(), { name: form.name.trim(), upstream_url: form.url, enabled: form.enabled, allowed_tools: [...allowed].sort(), denied_tools: [...denied].sort() }, form.version);
      setForm(null);
      setNotice(form.id === null ? `${saved.name} is registered. Put ${base}${saved.gateway_path} in the agent's MCP configuration in place of the server's own address.` : `${saved.name} was saved.`);
      await reload();
    } catch (failure) {
      if (failure instanceof GatewayConflict) { await reload(); setForm(null); setError("The server was changed elsewhere, or its name is taken. The current servers are shown."); }
      else setError("The server was not saved. Check the address and your permission to manage workflows.");
    } finally { setBusy(false); }
  };
  const remove = async (server: MCPGatewayServer) => {
    if (busy || !canWrite) return;
    setBusy(true); setError(""); setNotice("");
    try { await api.removeServer(server.id, server.version); setNotice(`${server.name} was removed from the gateway. Its decision records are kept.`); await reload(); }
    catch (failure) { if (failure instanceof GatewayConflict) await reload(); setError("The server was not removed."); }
    finally { setBusy(false); }
  };
  const firstServer = servers?.length === 0 && !failed && form === null;
  return <Card title="MCP servers behind the hosted gateway" action={canWrite && servers !== null && !failed && form === null ? <Button variant="primary" disabled={busy} onClick={() => { setForm(emptyForm); setError(""); setNotice(""); }}>Register a server</Button> : undefined}>
    {firstServer ? <>
      <h3>Connect your first gateway server</h3>
      <p>{canWrite ? "Register the HTTPS address of an MCP server your agent uses." : "Ask an administrator to register the HTTPS address of an MCP server your agent uses."}</p>
      {enabled && <p>Use the returned gateway address in the agent’s MCP configuration. After the agent requests tools, check Last activity here to confirm traffic reached the gateway.</p>}
    </> : <p>The hosted gateway records MCP traffic and applies your tool and guardrail rules to requests.</p>}
    {!enabled && <p role="note"><strong>This deployment does not host the gateway&apos;s traffic routes yet.</strong> Servers can be registered now; the gateway addresses answer once an operator turns the gateway on.</p>}
    {error && <p role="alert" className="form-error">{error}</p>}
    {notice && <p role="status">{notice}</p>}
    {form && <div role="group" aria-label={form.id === null ? "Register an MCP server" : "Change the MCP server"}>
      <div className="identity-form-grid">
        <Field label="Name" value={form.name} disabled={busy} onChange={(event) => setForm({ ...form, name: event.target.value })} />
        <Field label="Server address (https)" placeholder="https://mcp.example.org/mcp" value={form.url} disabled={busy} onChange={(event) => setForm({ ...form, url: event.target.value.trim() })} />
        <Field label="Only these tools may be called (empty: every tool)" value={form.allowed} disabled={busy} onChange={(event) => setForm({ ...form, allowed: event.target.value })} />
        <Field label="These tools may never be called" value={form.denied} disabled={busy} onChange={(event) => setForm({ ...form, denied: event.target.value })} />
      </div>
      <label><input type="checkbox" checked={form.enabled} disabled={busy} onChange={(event) => setForm({ ...form, enabled: event.target.checked })} /> Enabled (a disabled server is refused at the gateway)</label>
      {formError && <p className="form-error">{formError}</p>}
      <div className="row-actions"><Button variant="primary" disabled={busy || formError !== ""} onClick={() => void submit()}>{busy ? "Saving…" : form.id === null ? "Register" : "Save server"}</Button><Button disabled={busy} onClick={() => setForm(null)}>Cancel</Button></div>
    </div>}
    {failed && <p role="alert">The gateway&apos;s servers are unavailable. <Button onClick={() => void reload()}>Retry</Button></p>}
    {!failed && servers === null && <p role="status">Loading gateway servers…</p>}
    {servers !== null && servers.length > 0 &&
      <div className="table-scroll"><table className="data-table" aria-label="Gateway MCP servers"><thead><tr><th scope="col">Server</th><th scope="col">Gateway address for the agent</th><th scope="col">Registry</th><th scope="col">State</th><th scope="col">Tools seen through the gateway</th><th scope="col">Allow and deny lists</th><th scope="col">Last activity</th>{canWrite && <th scope="col">Change</th>}</tr></thead><tbody>
        {servers.map((server) => <tr key={server.id}>
          <td><strong>{server.name}</strong><br /><code>{server.upstream_url}</code></td>
          <td><code>{base}{server.gateway_path}</code></td>
          <td><Badge tone={approvalTone[server.approval]}>{approvalLabels[server.approval]}</Badge><br /><code>{server.identity}</code></td>
          <td>{server.enabled ? "Enabled" : "Disabled"}</td>
          <td>{server.tool_count === 0 ? "None listed yet" : <>{server.tools.map((tool) => <span key={tool.name}><Badge tone={riskTone[tool.risk]}>{tool.name} · {tool.risk}</Badge> </span>)}{server.tool_count > server.tools.length && <span>and {server.tool_count - server.tools.length} more</span>}</>}</td>
          <td>{server.allowed_tools.length === 0 && server.denied_tools.length === 0 ? "Every tool" : <>{server.allowed_tools.length > 0 && <span>Only: {server.allowed_tools.join(", ")}<br /></span>}{server.denied_tools.length > 0 && <span>Never: {server.denied_tools.join(", ")}</span>}</>}</td>
          <td>{server.last_activity_at ?? "None"}</td>
          {canWrite && <td><div className="page-actions">
            <Button disabled={busy} aria-label={`Change ${server.name}`} onClick={() => { setForm({ id: server.id, version: server.version, name: server.name, url: server.upstream_url, enabled: server.enabled, allowed: server.allowed_tools.join(", "), denied: server.denied_tools.join(", ") }); setError(""); setNotice(""); }}>Change</Button>
            <Button disabled={busy} variant="danger" aria-label={`Remove ${server.name}`} onClick={() => void remove(server)}>Remove</Button>
          </div></td>}
        </tr>)}
      </tbody></table></div>}
  </Card>;
}
