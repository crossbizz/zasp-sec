"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { APIProductError } from "../../../apps/web/api/client";
import { mcpAdapterLabels, type EndpointMCPAPI, type MCPUsageFilter } from "../../../apps/web/api/endpoint-mcp";
import type { EndpointMcpAdapter, EndpointMcpDevicePolicy, EndpointMcpPolicyIntentUpdate, EndpointMcpUsageItem } from "../../../apps/web/api/generated";
import { useAPIQuery } from "../../api/query";
import { Time } from "../../components/time";
import { Button, Card, Field, Modal, Select } from "../../components/ui";
import "./endpoint-mcp-usage.css";

type Access = { canManage: boolean; fresh: boolean; canViewDevices: boolean; onReauthenticate(): void };
const defaultUsageDays = 30;

function usePages() {
  const [history, setHistory] = useState<string[]>([]);
  return { after: history.at(-1), previous: history.length > 0, back: () => setHistory(entries => entries.slice(0, -1)),
    next: (cursor: string) => setHistory(entries => [...entries, cursor]), reset: () => setHistory([]) };
}

function PageButtons({ pages, next }: { pages: ReturnType<typeof usePages>; next: string | null }) {
  return <div className="page-actions">
    {pages.previous && <Button onClick={pages.back}>Previous page</Button>}
    {next && <Button onClick={() => pages.next(next)}>Next page</Button>}
  </div>;
}

function DeviceReference({ id }: { id: string }) {
  return <a href={`/integrations/sensors?device=${encodeURIComponent(id)}`}>{id}</a>;
}

export function EndpointMCPUsage({ api, ...access }: { api: EndpointMCPAPI } & Access) {
  const pages = usePages();
  const [cohort, setCohort] = useState("");
  const [adapter, setAdapter] = useState("");
  const [days, setDays] = useState(defaultUsageDays);
  const [filter, setFilter] = useState<MCPUsageFilter>({});
  const [kind, setKind] = useState("all");
  const [selected, setSelected] = useState<EndpointMcpUsageItem>();
  const { after } = pages;
  const load = useCallback((signal?: AbortSignal) => api.listUsage(after, signal, filter), [api, after, filter]);
  const query = useAPIQuery(`endpoint-mcp:usage:${filter.cohort ?? ""}:${filter.adapter ?? ""}:${filter.days ?? ""}:${after ?? ""}`, load);
  const data = query.data;
  const rows = data?.items.filter(row => kind === "all" || (kind === "configured" ? row.configured > 0 : kind === "used" ? row.used > 0 : row.attempts > 0)) ?? [];
  const filtered = Boolean(filter.cohort || filter.adapter || (filter.days ?? defaultUsageDays) !== defaultUsageDays || kind !== "all");
  const incompleteCoverage = data && (data.coverage.stale > 0 || data.coverage.client_pending > 0 || data.coverage.unsupported > 0 ||
    data.coverage.degraded > 0 || data.coverage.dropped_receipts > 0);
  return <Card title="Endpoint usage" action={<Button type="button" onClick={() => void query.retry()}>Refresh usage</Button>}>
    <p>Signed client reports show MCP calls and local policy decisions. Effects on destination services are unknown.</p>
    <form className="endpoint-usage__filters" aria-label="Filter endpoint usage" onSubmit={event => {
      event.preventDefault();
      if (cohort && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(cohort)) return;
      pages.reset();
      setFilter({ cohort: cohort || undefined, adapter: adapter ? adapter as EndpointMcpAdapter : undefined, days });
    }}>
      <Field label="Exact cohort name" value={cohort} placeholder="All cohorts" maxLength={64} pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,63}" onChange={event => setCohort(event.target.value.trim())} />
      <Select className="endpoint-usage__adapter" label="Client adapter" value={adapter} onChange={event => setAdapter(event.target.value)}>
        <option value="">All client adapters</option>
        {Object.entries(mcpAdapterLabels).map(([value, label]) => <option value={value} key={value}>{label}</option>)}
      </Select>
      <Select className="endpoint-usage__window" label="Activity window" value={days} onChange={event => setDays(Number(event.target.value))}>
        <option value={7}>Last 7 days</option><option value={defaultUsageDays}>Last 30 days</option><option value={90}>Last 90 days</option>
      </Select>
      <Button type="submit" variant="primary">Apply filters</Button>
    </form>
    {(query.status === "idle" || query.status === "loading") && <p role="status">Loading endpoint MCP usage…</p>}
    {query.status === "forbidden" && <p role="alert">Endpoint usage is unavailable for your permissions in this Environment.</p>}
    {query.status === "error" && <p role="alert">Endpoint usage could not be loaded. Refresh usage to try again.</p>}
    {query.status === "stale" && <p role="alert">Showing the last retrieved usage. Refresh usage to resume policy review.</p>}
    {data && <>
      <details className="endpoint-usage__coverage">
        <summary><strong>Device coverage</strong> <span>{data.coverage.active} reporting {data.coverage.active === 1 ? "client" : "clients"} · {data.coverage.expected} known {data.coverage.expected === 1 ? "device" : "devices"}</span></summary>
        <div>
          <p>{data.coverage.online} online · {data.coverage.stale} stale · {data.coverage.client_pending} awaiting client · {data.coverage.unsupported} unsupported · {data.coverage.degraded} degraded</p>
          <p>{data.coverage.queued_events} queued events · {data.coverage.dropped_receipts} dropped events</p>
        </div>
      </details>
      {incompleteCoverage &&
        <p role="status">Usage evidence may be incomplete. Review device coverage for details.</p>}
      <div className="endpoint-usage__evidence">
        <Select label="Evidence on this page" value={kind} onChange={event => setKind(event.target.value)}>
          <option value="all">All evidence</option><option value="used">Used</option><option value="configured">Configured reports</option><option value="attempted">Attempted</option>
        </Select>
      </div>
      {kind === "configured" && <p>Configured tool listings are unavailable from the current Claude Code hooks. Review discovered server configurations in the <strong>MCP servers</strong> tab.</p>}
      {rows.length === 0 && <div className="endpoint-usage__empty" role="status">
        <strong>{kind === "configured" ? "No configured tool reports in this view." : filtered ?
          "No endpoint MCP evidence matches these filters." : `No managed endpoint MCP calls in the last ${defaultUsageDays} days.`}</strong>
        {kind !== "configured" && <p>{filtered ? "Change the filters or choose a longer activity window." :
          "Check device coverage for reporting status."}</p>}
      </div>}
      {rows.length > 0 && <div className="table-scroll endpoint-usage__table"><table className="data-table" aria-label="Endpoint MCP usage">
        <thead><tr><th scope="col">Exact tool name</th><th scope="col">Client adapter</th><th scope="col">Cohort</th><th scope="col" className="numeric">Configured reports</th>
          <th scope="col" className="numeric">Attempts</th><th scope="col" className="numeric">Client-reported use</th><th scope="col" className="numeric">Unknown outcome</th><th scope="col" className="numeric">Would block</th>
          <th scope="col" className="numeric">Local denials</th><th scope="col" className="numeric">Reporting devices</th><th scope="col">Last activity</th></tr></thead>
        <tbody>{rows.map(row => <tr key={row.selector_id}>
          <td><code>{row.tool}</code><Button disabled={query.status === "stale"} onClick={() => setSelected(row)}>Review policy</Button></td>
          <td>{mcpAdapterLabels[row.adapter]}</td><td>{row.cohort}</td>
          <td className="numeric">{row.configured ?? 0}</td><td className="numeric">{row.attempts}</td><td className="numeric">{row.used} ({row.succeeded} succeeded, {row.failed} failed)</td><td className="numeric">{row.unknown}</td>
          <td className="numeric">{row.would_block ?? 0}</td><td className="numeric">{row.denied}</td><td className="numeric">{row.device_count}</td><td><Time value={row.last_observed_at} /></td>
        </tr>)}</tbody>
      </table></div>}
      {(pages.previous || data.next_after) && <PageButtons pages={pages} next={data.next_after} />}
    </>}
    {selected && query.status !== "forbidden" && <PolicyPreview api={api} row={selected} {...access}
      canManage={access.canManage && query.status === "success"} close={() => setSelected(undefined)} />}
  </Card>;
}

function PolicyPreview({ api, row, canManage, fresh, canViewDevices, onReauthenticate, close }: { api: EndpointMCPAPI; row: EndpointMcpUsageItem; close(): void } & Access) {
  const load = useCallback((signal?: AbortSignal) => api.getPolicy(row.cohort, signal), [api, row.cohort]);
  const query = useAPIQuery(`endpoint-mcp:policy:${row.cohort}`, load, true, { clearOnReload: true });
  const policy = query.data;
  const rule = policy?.rules.find(r => r.client === row.client && r.adapter === row.adapter && r.tool === row.tool);
  const [mode, setMode] = useState<"monitor" | "enforce">();
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState("");
  const [error, setError] = useState("");
  const [retryAction, setRetryAction] = useState<EndpointMcpPolicyIntentUpdate["action"]>();
  const selectedMode = mode ?? rule?.mode ?? "monitor";
  const active = useRef<AbortController | null>(null);
  const attempt = useRef<{ body: EndpointMcpPolicyIntentUpdate; key: string } | null>(null);
  useEffect(() => () => active.current?.abort(), []);
  const compatible = policy?.adapter === row.adapter && row.adapter !== "linux_claude_mcp_simulation";
  const eligible = compatible && Boolean(policy?.device_count);

  async function submit(action: EndpointMcpPolicyIntentUpdate["action"]) {
    if (!canManage || !fresh || !policy || !compatible || (action === "block" ? !eligible : !rule) || query.status !== "success" || active.current) return;
    const body: EndpointMcpPolicyIntentUpdate = { expected_revision: policy.revision, coverage_digest: policy.coverage_digest,
      client: row.client, adapter: row.adapter, tool: row.tool, action, ...(action === "block" && { mode: selectedMode }) };
    if (!attempt.current || JSON.stringify(body) !== JSON.stringify(attempt.current.body)) attempt.current = { body, key: `endpoint-mcp-${crypto.randomUUID()}` };
    const request = attempt.current;
    const controller = new AbortController();
    active.current = controller;
    setSaving(true);
    setError("");
    try {
      const result = await api.updatePolicy(row.cohort, request.body, request.key, controller.signal);
      if (controller.signal.aborted) return;
      attempt.current = null;
      setRetryAction(undefined);
      setSaved(`${action === "block" ? "Block" : "Removal"} revision ${result.revision} queued for signing and delivery. Audit ${result.audit_id}.`);
      await query.retry();
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof APIProductError && (failure.status === 409 || failure.status === 412)) {
        attempt.current = null;
        setMode(undefined);
        setRetryAction(undefined);
        setError("Policy or device coverage changed. Review the refreshed scope before publishing.");
        await query.retry();
      } else if (failure instanceof APIProductError && failure.product.code === "policy_size_exceeded") {
        attempt.current = null;
        setRetryAction(undefined);
        setError("This cohort has reached the policy rule limit. Remove an existing rule before adding another.");
      } else {
        setRetryAction(action);
        setError("The policy change could not be confirmed. Retry this intent or close and review the latest revision.");
      }
    } finally {
      if (!controller.signal.aborted) setSaving(false);
      active.current = null;
    }
  }

  return <Modal open title="Review endpoint MCP policy" size="large" onClose={close} closeDisabled={saving}>
    <dl className="managed-device-facts">
      <dt>Exact tool name</dt><dd><code>{row.tool}</code></dd><dt>Client</dt><dd>Claude Code</dd>
      <dt>Adapter</dt><dd>{mcpAdapterLabels[row.adapter]}</dd><dt>Cohort</dt><dd>{row.cohort}</dd>
      {!!row.server_aliases?.length && <><dt>Reported server aliases</dt><dd>{row.server_aliases.join(", ")}</dd></>}
      {!!row.source_classes?.length && <><dt>Reported source</dt><dd>{row.source_classes.map(labelCode).join(", ")}</dd></>}
      {!!row.transports?.length && <><dt>Reported transport</dt><dd>{row.transports.map(labelCode).join(", ")}</dd></>}
    </dl>
    <p>Every origin configured with this exact alias in this client adapter and cohort is in scope. A rule for a single origin is unavailable when origins share this alias.</p>
    {canViewDevices && row.device_ids.length > 0 && <details><summary>Devices that reported this alias ({row.device_count})</summary><ul>
      {row.device_ids.map(id => <li key={id}><DeviceReference id={id} /></li>)}
    </ul>{row.device_count > row.device_ids.length && <p>Showing {row.device_ids.length} devices.</p>}</details>}
    {saved && <p role="status">{saved}</p>}
    {error && <p role="alert">{error}</p>}
    {(query.status === "idle" || query.status === "loading") && <p role="status">Loading cohort policy and device status…</p>}
    {(query.status === "forbidden" || query.status === "error") && <p role="alert">Cohort policy status is unavailable.</p>}
    {policy && <>
      <p>Desired intent revision {policy.revision} · {rule ? `${rule.mode === "enforce" ? "Enforce" : "Monitor"} rule configured` : "No rule for this selector"}</p>
      <p>{eligible ? policy.device_count : 0} eligible · {eligible ? policy.offline_device_count : 0} offline · {policy.unsupported_device_count + (eligible ? 0 : policy.device_count)} outside the supported scope.</p>
      {!eligible && <p>This adapter has no eligible devices in the approved cohort. Codex and unmanaged paths are outside this workflow.</p>}
      {canViewDevices && policy.devices.length > 0 && <><div className="table-scroll"><table className="data-table" aria-label="Cohort policy delivery">
        <thead><tr><th scope="col">Device</th><th scope="col">State</th><th scope="col">Delivery</th><th scope="col">Acknowledgment</th></tr></thead>
        <tbody>{policy.devices.map(device => <tr key={device.device_id}>
          <td><DeviceReference id={device.device_id} /></td><td>{statusLabel(device.state)}{device.last_error_code && <><br />{labelCode(device.last_error_code)}</>}</td>
          <td><Delivery status={device} /></td><td><Acknowledgment status={device} /></td>
        </tr>)}</tbody></table></div>
        {policy.devices.length < policy.device_count && <p>Showing the first {policy.devices.length} device records. Open Sensors to inspect the fleet.</p>}
      </>}
      {canManage && compatible && fresh && !saved && <>
        {eligible && <Select label="Policy mode" value={selectedMode} disabled={saving || !!retryAction} onChange={event => setMode(event.target.value === "enforce" ? "enforce" : "monitor")}>
          <option value="monitor">Monitor · record would-block decisions</option><option value="enforce">Enforce · deny before dispatch</option>
        </Select>}
        <div className="page-actions">
          {eligible && (!rule || rule.mode !== selectedMode) && <Button disabled={saving || (!!retryAction && retryAction !== "block")} onClick={() => void submit("block")}>Publish block</Button>}
          {rule && <Button disabled={saving || (!!retryAction && retryAction !== "remove_block")} onClick={() => void submit("remove_block")}>Remove block</Button>}
        </div>
      </>}
      {canManage && compatible && (eligible || rule) && !fresh && <Button onClick={onReauthenticate}>Confirm your sign-in</Button>}
    </>}
    <Button disabled={saving} onClick={() => { attempt.current = null; setRetryAction(undefined); void query.retry(); }}>Refresh policy status</Button>
  </Modal>;
}

function labelCode(value: string) { return value.replaceAll("_", " "); }

function statusLabel(value: EndpointMcpDevicePolicy["state"]) {
  return value === "client_pending" ? "Enrollment complete · client pending" : labelCode(value);
}

function Delivery({ status }: { status: EndpointMcpDevicePolicy }) {
  return status.delivered_revision > 0 ? <><span>Delivered revision {status.delivered_revision}</span><br /><Time value={status.delivered_at} /></> : <>No delivery recorded</>;
}

function Acknowledgment({ status }: { status: EndpointMcpDevicePolicy }) {
  return status.acknowledged_revision > 0 ? <><span>Acknowledged revision {status.acknowledged_revision}</span><br /><Time value={status.acknowledged_at} /></> : <>No acknowledgment recorded</>;
}

const outcomeLabels = { succeeded: "Completed", failed: "Client error", unknown: "Unknown" } as const;
const verdictLabels = { continue: "Continued", would_block: "Would block", deny: "Denied before dispatch", unknown: "Unknown" } as const;

export function DeviceMCPUsage({ api, deviceID }: { api: EndpointMCPAPI; deviceID: string }) {
  const pages = usePages();
  const { after } = pages;
  const load = useCallback((signal?: AbortSignal) => api.getDeviceUsage(deviceID, after, signal), [api, deviceID, after]);
  const query = useAPIQuery(`endpoint-mcp:device:${deviceID}:${after ?? ""}`, load);
  const data = query.data;
  return <section aria-label="Device MCP usage"><h3>Endpoint MCP usage</h3>
    <Button onClick={() => void query.retry()}>Refresh MCP evidence</Button>
    {(query.status === "idle" || query.status === "loading") && <p role="status">Loading this device’s MCP usage…</p>}
    {query.status === "stale" && <p role="alert">Device MCP evidence could not be refreshed. Showing the last retrieved report.</p>}
    {(query.status === "error" || query.status === "forbidden") && <p role="alert">Device MCP evidence is unavailable.</p>}
    {data && <>
      {data.health ? <p>{mcpAdapterLabels[data.health.adapter]} · {labelCode(data.health.client_status)} · {data.health.queued_events} queued · {data.health.dropped_events} dropped · reported <Time value={data.health.reported_at} /></p> : <p>No managed MCP client health reported.</p>}
      {data.mcp_policy ? <dl className="managed-device-facts">
        <dt>Policy status</dt><dd>{statusLabel(data.mcp_policy.state)}</dd>
        <dt>Desired intent revision</dt><dd>{data.mcp_policy.desired_revision || "Unpublished"}</dd>
        <dt>Signed policy delivery</dt><dd><Delivery status={data.mcp_policy} /></dd>
        <dt>Signed policy acknowledgment</dt><dd><Acknowledgment status={data.mcp_policy} /></dd>
        {data.mcp_policy.expires_at && <><dt>Signed policy expires</dt><dd><Time value={data.mcp_policy.expires_at} /></dd></>}
        {data.mcp_policy.last_attempt_at && <><dt>Last signing attempt</dt><dd><Time value={data.mcp_policy.last_attempt_at} /></dd></>}
        {data.mcp_policy.next_retry_at && <><dt>Next retry</dt><dd><Time value={data.mcp_policy.next_retry_at} /></dd></>}
        {data.mcp_policy.last_error_code && <><dt>Signing status</dt><dd>{labelCode(data.mcp_policy.last_error_code)}</dd></>}
      </dl> : <p>No managed MCP policy has been assigned to this device.</p>}
      {data.items.length === 0 ? <p>No MCP calls recorded for this device.</p> : <div className="table-scroll"><table className="data-table" aria-label="Device MCP calls">
        <thead><tr><th scope="col">Exact tool name</th><th scope="col">Client adapter</th><th scope="col">Attempt recorded</th><th scope="col">Post recorded</th><th scope="col">Local decision</th>
          <th scope="col">Client outcome</th><th scope="col">Destination effect</th><th scope="col">Policy revision</th></tr></thead>
        <tbody>{data.items.map(call => <tr key={`${call.credential_generation}/${call.call_id}`}>
          <td><code>{call.tool}</code>{call.server_alias && <><br />{call.server_alias}</>}</td><td>{mcpAdapterLabels[call.adapter]}</td>
          <td><Time value={call.attempted_at} /></td><td><Time value={call.completed_at} /></td><td>{verdictLabels[call.verdict]}</td><td>{outcomeLabels[call.outcome]}</td>
          <td>Unknown</td><td>{call.policy_revision || "—"}</td>
        </tr>)}</tbody>
      </table></div>}
      <PageButtons pages={pages} next={data.next_after} />
    </>}
  </section>;
}
