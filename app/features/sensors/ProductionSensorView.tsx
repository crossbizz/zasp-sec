"use client";

import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import { Copy, RadioTower, RotateCw, Trash2 } from "lucide-react";

import { APIProductError, APITransportError } from "../../../apps/web/api/client";
import type { Sensor, SensorCoverage, SensorEnrollment, SensorInput, SensorMode, SensorUpdateInput } from "../../../apps/web/api/generated";
import { useAPI } from "../../api/APIProvider";
import { useOptionalSession } from "../../auth/SessionProvider";
import { Badge, Button, Card, Field, LoadingState, MetricGrid, Modal, PageHeader, Select } from "../../components/ui";
import { SectionTabs } from "../../components/section-tabs";
import { createFleetAPI } from "../../../apps/web/api/endpoint-fleet";
import { createEndpointMCPAPI } from "../../../apps/web/api/endpoint-mcp";
import { createManagedEndpointAPI } from "../../../apps/web/api/managed-endpoints";
import { TicketCohort } from "./TicketCohort";
import { EndpointPolicyCohort } from "./EndpointPolicyCohort";
import { DeviceFleet } from "./DeviceFleet";
import { ManagedDeployments } from "./ManagedDeployments";
import "../managed-device-layout.css";
import { createSensorMutationAttempt, createSensorsAPI, type SensorVersioned, type SensorsAPI } from "./api";
import { Time } from "../../components/time";
import "../onboarding/getting-started.css";
import "./sensor-enrollment.css";

type Feedback = Readonly<{ role: "status" | "alert"; message: string }> | null;
type SensorTarget = Pick<Sensor, "id" | "name">;
type CredentialReceipt = Readonly<{ operation: "enrollment" | "rotation"; value: SensorEnrollment | null }>;

export { type SensorsAPI } from "./api";

type SensorSurfaceProps = { startEnrollment?: boolean; startDeviceFleet?: boolean; canWrite: boolean; canManagePolicy?: boolean; fresh: boolean; onReauthenticate(): void };

function subscribeToNavigation(notify: () => void) {
  window.addEventListener("popstate", notify);
  return () => window.removeEventListener("popstate", notify);
}

function linkedDeviceFromLocation() {
  const values = new URLSearchParams(window.location.search).getAll("device");
  return values.length === 1 && /^pid_[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(values[0]) ? values[0] : "";
}

export function ProductionSensorSurface(props: SensorSurfaceProps) {
  const linkedDevice = useSyncExternalStore(subscribeToNavigation, linkedDeviceFromLocation, () => "");
  return <SensorSections key={linkedDevice || String(props.startDeviceFleet)} {...props} linkedDevice={linkedDevice} />;
}

function SensorSections({ startEnrollment, startDeviceFleet, canWrite, canManagePolicy = false, fresh, onReauthenticate, linkedDevice }: SensorSurfaceProps & { linkedDevice: string }) {
  const { client, queryScopeKey, queryGeneration } = useAPI();
  const [section, setSection] = useState(linkedDevice || startDeviceFleet ? "devices" : "sensors");
  const session = useOptionalSession();
  const scope = session?.status === "authenticated" ? [session.organizationID, session.workspaceID, session.environmentID].join("/") : undefined;
  const fleet = useMemo(() => createFleetAPI(client), [client]);
  const mcpAPI = useMemo(() => createEndpointMCPAPI(client), [client]);
  const managed = useMemo(() => createManagedEndpointAPI(client), [client]);
  const api = useMemo(() => createSensorsAPI(client), [client]);
  const scopeKey = JSON.stringify([queryScopeKey, queryGeneration]);
  return (
    <SectionTabs
      active={section}
      onChange={setSection}
      sections={[
        {
          id: "sensors",
          label: "Sensors",
          content: <ProductionSensorView key={scopeKey} startEnrollment={startEnrollment} api={api} canWrite={canWrite} fresh={fresh} onReauthenticate={onReauthenticate} />,
        },
        {
          id: "devices",
          label: "Devices",
          content: section === "devices" && (
            <div className="managed-device-space">
              <PageHeader title="Managed devices" />
              {!linkedDevice && session?.status === "authenticated" && session.permissions.includes("view") &&
                <ManagedDeployments key={"deployments" + scopeKey} api={managed} canManage={canManagePolicy} fresh={fresh} reauthenticate={onReauthenticate} />}
              <DeviceFleet key={scopeKey} api={fleet} scope={scope} initialID={linkedDevice}
                mcpAPI={session?.status === "authenticated" && session.permissions.includes("view") ? mcpAPI : undefined}
                canWrite={canManagePolicy} fresh={fresh} onReauthenticate={onReauthenticate} />
              <TicketCohort key={"cohort" + scopeKey} canWrite={canManagePolicy} fresh={fresh}
                onReauthenticate={onReauthenticate} />
              <EndpointPolicyCohort key={"pretool" + scopeKey} client={client} canManage={canManagePolicy}
                fresh={fresh} reauthenticate={onReauthenticate} />
            </div>
          ),
        },
      ]}
    />
  );
}

export function ProductionSensorView({ startEnrollment = false, api, canWrite, fresh, onReauthenticate }: { startEnrollment?: boolean; api: SensorsAPI; canWrite: boolean; fresh: boolean; onReauthenticate(): void }) {
  const [sensors, setSensors] = useState<readonly Sensor[]>([]);
  const [loadState, setLoadState] = useState<"loading" | "success" | "error">("loading");
  const [detailTarget, setDetailTarget] = useState<SensorTarget | null>(null);
  const [selected, setSelected] = useState<SensorVersioned<Sensor> | null>(null);
  const [listedDeletion, setListedDeletion] = useState<SensorVersioned<Sensor> | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [coverage, setCoverage] = useState<SensorCoverage | null>(null);
  const [coverageFailed, setCoverageFailed] = useState(false);
  const detailRequest = useRef<AbortController | null>(null);
  const rotateButton = useRef<HTMLButtonElement>(null);
  const [enrolling, setEnrolling] = useState(startEnrollment && canWrite && fresh);
  const [name, setName] = useState("");
  const [kind, setKind] = useState<SensorInput["kind"]>("tetragon");
  const [runtimeSensorID, setRuntimeSensorID] = useState("");
  const [mode, setMode] = useState<SensorMode>("metadata_only");
  const [editName, setEditName] = useState("");
  const [editMode, setEditMode] = useState<SensorMode>("metadata_only");
  const [receipt, setReceipt] = useState<CredentialReceipt | null>(null);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<Feedback>(null);
  const mayIssueToken = canWrite && fresh;

  const load = useCallback(async (signal?: AbortSignal) => {
    setLoadState("loading");
    try {
      const values = await api.listSensors(signal);
      if (signal?.aborted) return;
      setSensors(values);
      setLoadState("success");
    } catch { if (!signal?.aborted) setLoadState("error"); }
  }, [api]);
  useEffect(() => { const controller = new AbortController(); let active = true; queueMicrotask(() => { if (active) void load(controller.signal); }); return () => { active = false; controller.abort(); }; }, [load]);
  useEffect(() => () => detailRequest.current?.abort(), []);
  useEffect(() => {
    if (mayIssueToken || !receipt?.value) return;
    let active = true;
    queueMicrotask(() => {
      if (active) setReceipt((current) => current === receipt ? { ...receipt, value: null } : current);
    });
    return () => { active = false; };
  }, [mayIssueToken, receipt]);

  const loadCoverage = async (id: string, signal: AbortSignal) => {
    setCoverage(null);
    setCoverageFailed(false);
    try {
      const result = await api.getSensorCoverage(id, signal);
      if (!signal.aborted) setCoverage(result);
    } catch {
      if (!signal.aborted) setCoverageFailed(true);
    }
  };
  const openSensor = async ({ id, name }: SensorTarget) => {
    detailRequest.current?.abort();
    const controller = new AbortController();
    detailRequest.current = controller;
    setDetailTarget({ id, name });
    setSelected(null);
    setListedDeletion(null);
    setDetailError(null);
    setCoverage(null);
    setCoverageFailed(false);
    setFeedback(null);
    setReceipt(null);
    try {
      const detail = await api.getSensor(id, controller.signal);
      if (controller.signal.aborted) return;
      setSelected(detail);
      setEditName(detail.value.name);
      setEditMode(detail.value.mode);
      void loadCoverage(id, controller.signal);
    } catch (error) {
      if (controller.signal.aborted) return;
      setDetailError(sensorDetailFailure(error));
      if (!canWrite || !isRecoverableDetailFailure(error) || !sensors.some(sensor => sensor.id === id && sensor.state === "pending")) return;

      // A fresh authorized directory read can supply the exact precondition
      // for deleting a pending enrollment independently of its detail read.
      try {
        const current = (await api.listSensors(controller.signal)).find(sensor => sensor.id === id && sensor.state === "pending");
        if (!controller.signal.aborted && current) setListedDeletion({ value: current, version: `"${current.version}"` });
      } catch { /* Keep the detail retry available without a deletion precondition. */ }
    }
  };
  const closeEnrollment = () => { setEnrolling(false); setReceipt(null); setFeedback(null); setName(""); setKind("tetragon"); setRuntimeSensorID(""); setMode("metadata_only"); };
  const closeSelected = () => {
    detailRequest.current?.abort();
    detailRequest.current = null;
    setDetailTarget(null);
    setSelected(null);
    setListedDeletion(null);
    setCoverage(null);
    setReceipt(null);
    setFeedback(null);
  };
  const upsert = (value: Sensor) => setSensors((current) => [...current.filter((item) => item.id !== value.id), value].sort((left, right) => left.id.localeCompare(right.id)));
  const run = async (action: () => Promise<void>, failure: string) => { setBusy(true); setFeedback(null); try { await action(); } catch { setFeedback({ role: "alert", message: failure }); } finally { setBusy(false); } };

  const create = () => mayIssueToken && !busy && void run(async () => {
    const result = await api.createSensor({ name, kind, mode, ...(kind === "otlp" && runtimeSensorID ? { runtime_sensor_id: runtimeSensorID } : {}) }, createSensorMutationAttempt());
    setReceipt({ operation: "enrollment", value: result.value });
    upsert(sensorWithoutToken(result.value));
  }, "Enrollment may have succeeded, but its one-time token was not received. Refresh sensors and rotate its token; do not reuse this attempt.");
  const update = () => selected && void run(async () => {
    const value: SensorUpdateInput = { name: editName, mode: editMode }; const result = await api.updateSensor(selected.value.id, selected.version, value, createSensorMutationAttempt());
    setSelected(result); upsert(result.value); setFeedback({ role: "status", message: "Sensor settings saved." });
  }, "Sensor settings were not confirmed. Refresh the current version before retrying.");
  const rotate = () => selected && mayIssueToken && !busy && void run(async () => {
    const result = await api.rotateSensorToken(selected.value.id, selected.version, createSensorMutationAttempt());
    setReceipt({ operation: "rotation", value: result.value });
    const next = { value: sensorWithoutToken(result.value), version: result.version };
    setSelected(next);
    upsert(next.value);
  }, "Token rotation may have succeeded, but its one-time token was not received. Refresh the sensor and rotate again with a new attempt.");
  const completeRotation = () => {
    setReceipt(null);
    window.requestAnimationFrame(() => rotateButton.current?.focus());
  };
  const deletion = selected ?? listedDeletion;
  const remove = async () => {
    if (!deletion || !canWrite || busy) return;
    setBusy(true);
    setFeedback(null);
    try {
      await api.deleteSensor(deletion.value.id, deletion.version, createSensorMutationAttempt());
      setSensors((current) => current.filter((item) => item.id !== deletion.value.id));
      closeSelected();
      setFeedback({ role: "status", message: "Sensor deleted and its active tokens revoked." });
    } catch (error) {
      // Require a fresh read and a fresh confirmation after a failed deletion.
      detailRequest.current?.abort();
      setSelected(null);
      setListedDeletion(null);
      setDetailError(sensorDeletionFailure(error));
    } finally {
      setBusy(false);
    }
  };

  const active = sensors.filter((item) => item.state === "active").length;
  const runtimeAnchors = sensors.filter((item) => item.kind === "tetragon" && item.state === "active");
  const pairingInvalid = runtimeSensorID !== "" && (kind !== "otlp" || loadState !== "success" || !runtimeAnchors.some((item) => item.id === runtimeSensorID));
  const attention = sensors.filter((item) => item.state === "degraded" || item.state === "revoked").length;
  const firstSensor = loadState === "success" && sensors.length === 0;
  const enrollmentCreated = receipt?.operation === "enrollment";
  const tokenRotated = receipt?.operation === "rotation";
  const visibleCredential = mayIssueToken ? receipt?.value ?? null : null;
  const enrollAction = canWrite && (fresh
    ? <Button variant="primary" onClick={() => { setFeedback(null); setEnrolling(true); }}>Enroll sensor</Button>
    : <Button onClick={onReauthenticate}>Reauthenticate to enroll</Button>);
  return <div className="page">
    <PageHeader title="Runtime sensors" description="Enroll collectors and check runtime coverage in this environment." actions={!firstSensor && loadState === "success" && enrollAction} />
    {feedback && !enrolling && !detailTarget && <p role={feedback.role}>{feedback.message}</p>}
    {firstSensor ? <section className="setup-guide" aria-labelledby="sensor-setup-heading">
      <header><h2 id="sensor-setup-heading">Set up your first runtime sensor</h2>
        <p>{canWrite ? "Choose the evidence you want to collect in this environment." : "Ask your environment administrator to enroll a collector. Once it reports in, you can review its coverage here."}</p>
      </header>
      <div className="sensor-setup-body">
        <Select label="Collector to set up" value={kind} onChange={event => setKind(event.target.value as SensorInput["kind"])}>
          <option value="tetragon">Tetragon · Kubernetes process and network events</option>
          <option value="otlp">OTLP · application telemetry</option>
        </Select>
        <ol>
          <li>Enroll the {kind === "tetragon" ? "Kubernetes sensor" : "OTLP source"} and save its one-time token.</li>
          <li>{kind === "tetragon" ? "Run the install command from the installer bundle and enter the enrollment token when prompted." : "Configure a Zasp-compatible semantic collector with the token and enrollment binding. The collector must convert application spans to Zasp runtime events."}</li>
          <li>{kind === "tetragon" ? "Open the sensor here and check its first heartbeat and event rate." : "Send a supported session event through the collector, then open Sessions to find it."}</li>
        </ol>
        {canWrite && !fresh && <p>Confirm your sign-in to create an enrollment token.</p>}
        {enrollAction}
      </div>
    </section> : <>
    {sensors.length > 0 && <MetricGrid metrics={[{ label: "Sensors", value: sensors.length, tone: "brand" }, { label: "Active", value: active, tone: "success" }, { label: "Needs attention", value: attention, tone: attention > 0 ? "warning" : "success" }, { label: "Awaiting heartbeat", value: sensors.filter((item) => item.state === "pending").length }]} />}
    <Card title="Sensor coverage" action={loadState === "error" ? <Button onClick={() => void load()}>Retry</Button> : undefined}>
      {loadState === "loading" && <LoadingState label="Loading sensors…" />}
      {loadState === "error" && <p role="alert">Sensors are unavailable. Retry to check coverage.</p>}
      {loadState !== "loading" && sensors.length > 0 && <div className="connection-list">
        {sensors.map(sensor => (
          <button key={sensor.id} type="button" disabled={busy}
            aria-label={`Open ${sensor.name}`} onClick={() => void openSensor(sensor)}>
            <strong>{sensor.name}</strong><span>{sensor.kind} · {sensor.mode.replace("_", " ")}</span><span>{sensor.state}</span>
          </button>
        ))}
      </div>}
    </Card></>}
    <Modal open={enrolling} title={enrollmentCreated ? "Sensor enrollment created" : "Enroll runtime sensor"}
      onClose={closeEnrollment} closeDisabled={busy}
      footer={enrollmentCreated ? <Button type="button" onClick={closeEnrollment}>Done</Button> : <>
        <Button type="button" disabled={busy} onClick={closeEnrollment}>Cancel</Button>
        <Button type="button" variant="primary" disabled={!mayIssueToken || busy || name.length < 1 || name.trim() !== name || pairingInvalid} onClick={create}>
          Create enrollment
        </Button>
      </>}>
      {enrollmentCreated ? <OneTimeCredential value={visibleCredential} onCheckHeartbeat={(sensor) => {
        closeEnrollment();
        void openSensor(sensor);
      }} /> : <>
        {feedback && <p role={feedback.role}>{feedback.message}</p>}
        <div className="form-grid sensor-enrollment-form">
          <Field label="Sensor name" value={name} maxLength={128} disabled={busy} onChange={(event) => setName(event.target.value)} />
          <Select label="Sensor kind" value={kind} disabled={busy} onChange={(event) => {
            setKind(event.target.value as SensorInput["kind"]);
            setRuntimeSensorID("");
          }}>
            <option value="tetragon">Tetragon</option><option value="otlp">OTLP</option>
          </Select>
          <Select label="Collection mode" value={mode} disabled={busy} onChange={(event) => setMode(event.target.value as SensorMode)}>
            <option value="metadata_only">Metadata only</option><option value="full">Full</option>
          </Select>
          {kind === "otlp" && <Select label="Runtime sensor pairing" value={runtimeSensorID}
            disabled={busy || loadState !== "success"} onChange={(event) => setRuntimeSensorID(event.target.value)}>
            <option value="">No pairing (semantic only)</option>
            {runtimeAnchors.map((item) => <option key={item.id} value={item.id}>{item.name} ({item.id})</option>)}
          </Select>}
        </div>
        {kind === "otlp" && <p>Pairing cannot be changed. Create a new enrollment to choose another runtime sensor.</p>}
        <p>The token grants private event-ingest authority for this sensor and scope only.</p>
      </>}
    </Modal>
    <Modal open={detailTarget !== null}
      title={tokenRotated ? "Enrollment token rotated" : deletion?.value.name ?? detailTarget?.name ?? "Sensor"}
      onClose={closeSelected} closeDisabled={busy} size={tokenRotated ? "medium" : "large"}
      footer={tokenRotated ? <Button type="button" onClick={completeRotation}>Done</Button> : <>
        <Button type="button" disabled={busy} onClick={closeSelected}>Close</Button>
        {selected && canWrite && (fresh ? <Button type="button" ref={rotateButton} disabled={busy} icon={<RotateCw size={15} />} onClick={rotate}>
          Rotate enrollment token
        </Button> : <Button type="button" disabled={busy} onClick={onReauthenticate}>Reauthenticate to rotate</Button>)}
        {deletion && canWrite && <DeleteSensorAction key={deletion.value.id + "/" + deletion.version} name={deletion.value.name} busy={busy} onConfirm={() => void remove()} />}
      </>}>
      {tokenRotated ? <OneTimeCredential value={visibleCredential} rotation onCheckHeartbeat={(sensor) => void openSensor(sensor)} />
        : selected ? <div className="connector-detail">
          {feedback && <p role={feedback.role}>{feedback.message}</p>}
          <div className="connector-setup-hero">
            <div className="connector-logo"><RadioTower /></div>
            <div>
              <h3>{selected.value.name}</h3>
              <p><Badge tone={selected.value.state === "active" ? "success" : selected.value.state === "degraded" ? "warning" : "neutral"}>{selected.value.state}</Badge> Resource version {selected.version}</p>
            </div>
          </div>
          {selected.value.kind === "otlp" && <section aria-label="Configured runtime pairing">
            <h3>Configured runtime pairing</h3>
            <p>{selected.value.runtime_sensor_id ?? "Unpaired semantic source"}</p>
            <p>A configured pairing does not confirm current runtime activity or event attribution.</p>
          </section>}
          {canWrite && <div className="form-grid sensor-enrollment-form">
            <Field label="Sensor name" value={editName} maxLength={128} disabled={busy} onChange={(event) => setEditName(event.target.value)} />
            <Select label="Collection mode" value={editMode} disabled={busy} onChange={(event) => setEditMode(event.target.value as SensorMode)}>
              <option value="metadata_only">Metadata only</option><option value="full">Full</option>
            </Select>
            <Button type="button" variant="primary" disabled={busy || editName.length < 1 || editName.trim() !== editName} onClick={update}>Save sensor</Button>
          </div>}
          <section aria-label="Heartbeat coverage" className="sensor-heartbeat">
            <h3>Heartbeat coverage</h3>
            {selected.value.state === "pending" && !selected.value.last_heartbeat_at && !coverage?.last_heartbeat && <p>Awaiting the first heartbeat.</p>}
            {coverage ? <>
              <MetricGrid metrics={[
                { label: "Status", value: coverage.status, tone: coverage.status === "healthy" ? "success" : "warning" },
                { label: "Kernel", value: coverage.kernel || "not reported" },
                { label: "Event rate", value: `${coverage.event_rate} events/s` },
                { label: "Drops", value: coverage.drops, tone: coverage.drops === 0 ? "success" : "warning" },
              ]} />
              <p>{coverage.capabilities.length ? coverage.capabilities.join(" · ") : "No capabilities reported"}</p>
            </> : coverageFailed ? <p role="alert">Heartbeat coverage is unavailable.</p> : <p role="status">Loading heartbeat coverage…</p>}
            {coverage && <Button type="button" disabled={busy} onClick={() => void openSensor(selected.value)}>Refresh sensor</Button>}
            {coverageFailed && <Button type="button" disabled={busy} onClick={() => {
              const signal = detailRequest.current?.signal;
              if (signal) void loadCoverage(selected.value.id, signal);
            }}>Retry coverage</Button>}
          </section>
        </div> : detailError && detailTarget ? <>
          <p role="alert">{detailError}</p>
          {listedDeletion && canWrite && <p>{listedDeletion.value.name} is still pending in the sensor directory. You can delete this enrollment while details are unavailable.</p>}
          <Button type="button" disabled={busy} onClick={() => void openSensor(detailTarget)}>Retry sensor details</Button>
        </> : <p role="status">Loading sensor details…</p>}
    </Modal>
  </div>;
}

function isRecoverableDetailFailure(error: unknown) {
  if (error instanceof APIProductError) return error.status >= 500;
  if (error instanceof APITransportError) return error.kind === "timeout" || error.kind === "invalid_response";
  return error instanceof TypeError;
}

function sensorDetailFailure(error: unknown) {
  if (error instanceof APIProductError) {
    if (error.product.code === "authorization_unavailable" || error.product.code === "authorization_pending") return "Sensor access is temporarily unavailable. Try again in a moment.";
    if (error.product.code === "scope_stale" || error.product.code === "authorization_changed") return "Sensor access changed. Refresh the sensor details to check your current access.";
    if (error.status === 403) return "You do not have access to this sensor’s details.";
    if (error.status === 404) return "This sensor is no longer available in this environment.";
  }
  return "Sensor details are unavailable.";
}

function sensorDeletionFailure(error: unknown) {
  if (error instanceof APIProductError) {
    if (error.product.code === "authorization_unavailable" || error.product.code === "authorization_pending") return "Sensor access is temporarily unavailable. Refresh the sensor details before trying again.";
    if (error.product.code === "scope_stale" || error.product.code === "authorization_changed") return "Sensor access changed. Refresh the sensor details to check your current access.";
    if (error.status === 403) return "You do not have permission to delete this sensor.";
    if (error.status === 404) return "This sensor is no longer available in this environment.";
    if (error.status === 409 || error.status === 412) return "The current sensor version could not be confirmed. Refresh the sensor details before deleting it.";
  }
  return "Sensor deletion was not confirmed. Refresh the current version before retrying.";
}

function DeleteSensorAction({ name, busy, onConfirm }: { name: string; busy: boolean; onConfirm(): void }) {
  const [confirming, setConfirming] = useState(false);
  return <>
    <Button type="button" variant="danger" disabled={busy} icon={<Trash2 size={15} />} onClick={() => setConfirming(true)}>Delete sensor</Button>
    <Modal open={confirming} title="Delete sensor?" onClose={() => setConfirming(false)} closeDisabled={busy} size="medium" footer={<>
      <Button type="button" disabled={busy} onClick={() => setConfirming(false)}>Cancel</Button>
      <Button type="button" variant="danger" disabled={busy} onClick={onConfirm}>Confirm deletion</Button>
    </>}>
      <p>Deleting <strong>{name}</strong> revokes its active tokens and stops it from sending new data.</p>
    </Modal>
  </>;
}

function OneTimeCredential({ value, rotation = false, onCheckHeartbeat }: { value: SensorEnrollment | null; rotation?: boolean; onCheckHeartbeat(sensor: SensorTarget): void }) {
  const copyButton = useRef<HTMLButtonElement>(null);
  const [copyFeedback, setCopyFeedback] = useState<Partial<Record<"token" | "command", NonNullable<Feedback>>>>({});
  useEffect(() => {
    if (value) copyButton.current?.focus({ preventScroll: true });
  }, [value]);

  const copy = async (text: string, kind: "token" | "command") => {
    const label = kind === "token" ? "Token" : "Deployment command";
    let result: NonNullable<Feedback>;
    try {
      await navigator.clipboard.writeText(text);
      result = { role: "status", message: `${label} copied to clipboard.` };
    } catch {
      result = { role: "alert", message: `Copy failed. Select and copy the ${label.toLowerCase()} manually.` };
    }
    setCopyFeedback((current) => ({ ...current, [kind]: result }));
  };

  if (!value) return <p role="alert">The one-time token was cleared when your authorization changed.</p>;
  const tetragon = value.kind === "tetragon";
  const binding = value.enrollment_binding && /^[0-9a-f]{64}$/.test(value.enrollment_binding) ? value.enrollment_binding : null;
  const deployment = tetragon && !rotation && binding ? `./zasp sensor install --binding ${binding}` : null;
  const setupTitle = !tetragon ? "OTLP setup instructions" : rotation ? "Update the existing Kubernetes Secret" : "Kubernetes setup instructions";

  return <div className="sensor-enrollment-result">
    <p className="sensor-enrollment-name">{value.name}</p>
    <section className="sensor-credential" aria-label="One-time enrollment token">
      <h3>Copy this token now</h3>
      <p>Save this one-time token before closing. Zasp cannot show it again.</p>
      <code className="sensor-credential-value">{value.token}</code>
      <div className="sensor-credential-actions">
        <Button type="button" ref={copyButton} variant="primary" icon={<Copy aria-hidden="true" />} onClick={() => void copy(value.token, "token")}>
          Copy token
        </Button>
        <p>Expires <Time value={value.token_expires_at} /></p>
      </div>
      <p className="sensor-copy-feedback" role="status" aria-atomic="true" data-state={copyFeedback.token?.role}>{copyFeedback.token?.message}</p>
    </section>
    {tetragon && !rotation && !binding && <p role="alert">The enrollment binding is unavailable. Ask your Zasp administrator for it before installing.</p>}
    <details className="sensor-setup-instructions">
      <summary>{setupTitle}</summary>
      {deployment && <div className="sensor-deployment-tools">
        <Button type="button" icon={<Copy aria-hidden="true" />} onClick={() => void copy(deployment, "command")}>Copy deployment command</Button>
        <p className="sensor-copy-feedback" role="status" aria-atomic="true" data-state={copyFeedback.command?.role}>{copyFeedback.command?.message}</p>
        <details className="sensor-deployment-preview">
          <summary>View command</summary>
          <pre aria-label="Kubernetes install command"><code>{deployment}</code></pre>
        </details>
      </div>}
      <ol>
        {tetragon ? rotation ? <li>
          <strong>Replace the token in the cluster</strong>
          <p>Update the Kubernetes Secret’s <code>token</code> value and keep the existing enrollment binding.</p>
        </li> : binding && <li>
          <strong>Run the installer</strong>
          <p>From the extracted installer bundle, run the command in a terminal with access to your cluster. Confirm the Kubernetes context. The installer prompts for the token and saves it in a Kubernetes Secret.</p>
          <details className="sensor-deployment-preview">
            <summary>Manual Helm setup</summary>
            <div className="sensor-deployment-tools">
              <p>Save the token under the <code>token</code> key of a Secret in the deployment namespace. Keep it out of Helm values and command history.</p>
              <p>Install <code>deploy/staging/tetragon</code> first, then <code>deploy/staging/product</code> with <code>values-sensor-only.yaml</code> and the sensor settings below.</p>
              <pre aria-label="Manual Helm sensor settings"><code>{`sensorAgent.tokenSecretName=<pre-created-secret-name>\nsensorAgent.enrollmentBinding=${binding}`}</code></pre>
              <p>Set <code>sensorAgent.controlPlaneURL</code> to your intake origin. Supply the pinned sensor image and network ranges for intake, the Kubernetes API, and your nodes.</p>
            </div>
          </details>
        </li> : <li>
          <strong>Configure the semantic collector</strong>
          <p>Convert spans into Zasp runtime events and send them to the private event-ingest service. Use the token as its bearer credential, together with this enrollment binding.</p>
          {binding ? <pre aria-label="OTLP enrollment binding"><code>enrollment_binding={binding}</code></pre>
            : <p role="alert">The enrollment binding is unavailable.</p>}
        </li>}
        <li>
          <strong>{rotation ? "Check the heartbeat" : "Check the first heartbeat"}</strong>
          <p>{!tetragon && "The collector reports its heartbeat separately from session events. Confirm a supported session event appears in Sessions. "}Opening the sensor closes this token view.</p>
          <Button type="button" onClick={() => onCheckHeartbeat({ id: value.id, name: value.name })}>Check heartbeat</Button>
        </li>
      </ol>
    </details>
  </div>;
}

function sensorWithoutToken(value: SensorEnrollment): Sensor {
  return { id: value.id, name: value.name, kind: value.kind, mode: value.mode, state: value.state, version: value.version, token_expires_at: value.token_expires_at, last_heartbeat_at: value.last_heartbeat_at, created_at: value.created_at, updated_at: value.updated_at, ...(value.runtime_sensor_id ? { runtime_sensor_id: value.runtime_sensor_id } : {}) };
}
