"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { APIProductError } from "../../../apps/web/api/client";
import { deploymentCohort, managedDeviceUUID, providerReference, validPublicMaterial, type ManagedEndpointAPI } from "../../../apps/web/api/managed-endpoints";
import type { ManagedEndpointDeployment, ManagedEndpointDeploymentInput, ManagedEndpointRosterInput } from "../../../apps/web/api/generated";
import { useAPIQuery } from "../../api/query";
import { Button, Card, Field, Modal, Select } from "../../components/ui";
import { Time } from "../../components/time";

const rosterLabels = { awaiting: "Awaiting approved roster", fresh: "Fresh", stale: "Stale · enrollment paused" } as const;
const providerLabels = { jamf: "Jamf", intune: "Intune" } as const;

type Access = { canManage: boolean; fresh: boolean; reauthenticate(): void };

export function ManagedDeployments({ api, canManage, fresh, reauthenticate }: { api: ManagedEndpointAPI } & Access) {
  const load = useCallback((signal?: AbortSignal) => api.list(signal), [api]);
  const query = useAPIQuery("managed-endpoint:deployments", load);
  const [edit, setEdit] = useState<"create" | ManagedEndpointDeployment>();
  const [notice, setNotice] = useState("");
  const writable = canManage && (query.status === "empty" || query.status === "success");
  const open = (operation: NonNullable<typeof edit>) => {
    if (fresh) { setNotice(""); setEdit(operation); }
    else reauthenticate();
  };

  async function finish(message: string) {
    setEdit(undefined);
    setNotice(message);
    await query.retry();
  }

  return <Card title={<h2>Managed deployments</h2>} action={<Button onClick={() => void query.retry()}>Refresh deployments</Button>}>
    <p>Assign a signed Zasp package, the managed client hooks and a device certificate profile to an approved Jamf or Intune group.</p>
    {notice && <p role="status">{notice}</p>}
    {(query.status === "idle" || query.status === "loading") && <p role="status">Loading managed deployments…</p>}
    {(query.status === "error" || query.status === "forbidden") && <p role="alert">Managed deployments are unavailable.</p>}
    {query.status === "stale" && <p role="alert">Showing the last retrieved roster status. Refresh deployments to make a change.</p>}
    {query.data?.length === 0 && <p>No managed device groups are assigned in this Environment.</p>}
    {!!query.data?.length && <div className="table-scroll"><table className="data-table" aria-label="Managed endpoint deployments">
      <thead><tr><th scope="col">Deployment</th><th scope="col">Provider group</th><th scope="col">Roster</th><th scope="col">Devices</th>{canManage && <th scope="col">Action</th>}</tr></thead>
      <tbody>{query.data.map(row => <tr key={row.id}>
        <td><strong>{row.cohort}</strong><br /><code>{row.id}</code></td>
        <td>{providerLabels[row.provider]} · {row.provider_group}<br /><span className="muted">{row.provider_tenant}</span></td>
        <td><span>{rosterLabels[row.roster_status]}</span> · revision {row.roster_version}<br /><Time value={row.roster_refreshed_at} /></td>
        <td>{row.assigned_count} assigned · {row.retired_count} retired</td>
        {canManage && <td><Button disabled={!writable} onClick={() => open(row)}>Import approved roster</Button></td>}
      </tr>)}</tbody>
    </table></div>}
    {writable && <Button variant="primary" onClick={() => open("create")}>Create managed deployment</Button>}
    {edit && writable && fresh && <DeploymentEditor api={api} edit={edit} close={() => setEdit(undefined)} finish={finish} />}
  </Card>;
}

const initialDeployment: ManagedEndpointDeploymentInput = {
  cohort: "", provider: "jamf", provider_tenant: "", provider_group: "", sponsor_id: "", certificate_authority: "", revocation_list: "",
  policy_public_key: "", mcp_policy_public_key: "",
};

function compactMaterial(value: string) { return value.replaceAll(/\s/g, ""); }

function DeploymentEditor({ api, edit, close, finish }: {
  api: ManagedEndpointAPI; edit: "create" | ManagedEndpointDeployment; close(): void; finish(message: string): Promise<void>;
}) {
  const [configuration, setConfiguration] = useState(initialDeployment);
  const [roster, setRoster] = useState("");
  const [allowEmpty, setAllowEmpty] = useState(false);
  const [crl, setCRL] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const active = useRef<AbortController | null>(null);
  const attempt = useRef<{ body: string; key: string } | null>(null);
  useEffect(() => () => active.current?.abort(), []);

  function change<K extends keyof ManagedEndpointDeploymentInput>(field: K, value: ManagedEndpointDeploymentInput[K]) {
    setConfiguration(current => ({ ...current, [field]: value }));
  }

  const certificate_authority = compactMaterial(configuration.certificate_authority);
  const revocation_list = compactMaterial(configuration.revocation_list);
  const policy_public_key = compactMaterial(configuration.policy_public_key);
  const mcp_policy_public_key = compactMaterial(configuration.mcp_policy_public_key ?? "");
  const config: ManagedEndpointDeploymentInput = { ...configuration, certificate_authority, revocation_list, policy_public_key, mcp_policy_public_key };
  const device_ids = roster.trim().split(/\s+/).filter(Boolean).map(value => value.toLowerCase());
  const rosterCRL = compactMaterial(crl);
  const rosterInput: ManagedEndpointRosterInput = { device_ids, ...(rosterCRL && { revocation_list: rosterCRL }) };
  const create = edit === "create";
  const emptyRoster = !create && device_ids.length === 0;
  const valid = create ? deploymentCohort.test(config.cohort) && providerReference.test(config.provider_tenant) && providerReference.test(config.provider_group) &&
    /^pid_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(config.sponsor_id) &&
    validPublicMaterial(certificate_authority, 10_924) && validPublicMaterial(revocation_list, 43_692) &&
    policy_public_key !== mcp_policy_public_key && [policy_public_key, mcp_policy_public_key].every(value => /^[A-Za-z0-9+/]{43}=$/.test(value)) :
    (device_ids.length > 0 || allowEmpty) && device_ids.length <= 1000 && new Set(device_ids).size === device_ids.length && device_ids.every(id => managedDeviceUUID.test(id)) &&
    (!rosterCRL || validPublicMaterial(rosterCRL, 43_692));

  async function save() {
    if (!valid || active.current) return;
    const body = JSON.stringify(create ? config : rosterInput);
    if (!attempt.current || attempt.current.body !== body) attempt.current = { body, key: `managed-endpoint-${crypto.randomUUID()}` };
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setError("");
    try {
      const row = create ? await api.create(config, attempt.current.key, controller.signal) : await api.replaceRoster(edit, rosterInput, attempt.current.key, controller.signal);
      if (!controller.signal.aborted) await finish(create ? `Deployment ${row.id} created. Import its approved device roster to enable enrollment.` : `Approved roster revision ${row.roster_version} saved.`);
    } catch (failure) {
      if (controller.signal.aborted) return;
      if (failure instanceof APIProductError && (failure.status === 409 || failure.status === 412)) {
        await finish("The deployment or roster changed. Review the latest revision before replacing it.");
      } else setError("The change could not be confirmed. Check the submitted assignment and retry.");
    } finally {
      if (!controller.signal.aborted) setBusy(false);
      active.current = null;
    }
  }

  return <Modal open title={create ? "Create managed deployment" : "Import approved roster"} size="large" onClose={close} closeDisabled={busy}>
    {create ? <>
      <div className="form-grid">
        <Field label="Cohort" value={configuration.cohort} maxLength={64} disabled={busy} onChange={event => change("cohort", event.target.value.trim())} />
        <Select label="MDM provider" value={configuration.provider} disabled={busy} onChange={event => change("provider", event.target.value === "intune" ? "intune" : "jamf")}>
          <option value="jamf">Jamf</option><option value="intune">Intune</option>
        </Select>
        <Field label="Provider tenant ID" value={configuration.provider_tenant} maxLength={128} disabled={busy} onChange={event => change("provider_tenant", event.target.value.trim())} />
        <Field label="Provider group ID" value={configuration.provider_group} maxLength={128} disabled={busy} onChange={event => change("provider_group", event.target.value.trim())} />
        <Field label="Enrollment authority ID" value={configuration.sponsor_id} maxLength={40} disabled={busy} onChange={event => change("sponsor_id", event.target.value.trim())} />
        <Field label="Endpoint policy public key" value={configuration.policy_public_key} maxLength={52} disabled={busy} onChange={event => change("policy_public_key", event.target.value)} />
        <Field label="MCP policy issuer public key" value={configuration.mcp_policy_public_key} maxLength={52} disabled={busy} onChange={event => change("mcp_policy_public_key", event.target.value)} />
        <Field label="Device certificate authority (base64 DER)" multiline rows={3} value={configuration.certificate_authority} maxLength={12_288} disabled={busy} onChange={event => change("certificate_authority", event.target.value)} />
        <Field label="Certificate revocation list (base64 DER)" multiline rows={3} value={configuration.revocation_list} maxLength={49_152} disabled={busy} onChange={event => change("revocation_list", event.target.value)} />
      </div>
    </> : <>
      <p>{providerLabels[edit.provider]} group {edit.provider_group} · Cohort {edit.cohort} · Roster revision {edit.roster_version} · {edit.assigned_count} currently assigned</p>
      <p>Import the complete approved device group. Omitted devices are retired and lose access to endpoint sync.</p>
      <Field label="Approved device identifiers" hint="One managed device UUID per line" multiline rows={7} maxLength={37_000} value={roster} disabled={busy}
        onChange={event => { setRoster(event.target.value); setAllowEmpty(false); }} />
      {emptyRoster && <label><input type="checkbox" checked={allowEmpty} disabled={busy} onChange={event => setAllowEmpty(event.target.checked)} /> Approve an empty roster and retire every assigned device</label>}
      <Field label="Updated certificate revocation list (optional)" hint="Base64 DER" multiline rows={3} maxLength={49_152} value={crl} disabled={busy}
        onChange={event => { setCRL(event.target.value); setAllowEmpty(false); }} />
      <p>{device_ids.length} device identifiers supplied.</p>
    </>}
    {error && <p role="alert">{error}</p>}
    <Button variant={emptyRoster ? "danger" : "primary"} disabled={!valid || busy} onClick={() => void save()}>
      {create ? "Save deployment" : emptyRoster ? "Retire all assigned devices" : "Replace approved roster"}
    </Button>
  </Modal>;
}
