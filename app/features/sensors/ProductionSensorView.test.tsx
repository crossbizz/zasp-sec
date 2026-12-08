import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import type { Sensor, SensorCoverage, SensorEnrollment } from "../../../apps/web/api/generated";
import { APIProvider } from "../../api/APIProvider";
import { APIProductError, APITransportError, createAPIClient } from "../../../apps/web/api/client";
import { ProductionSensorSurface, ProductionSensorView, type SensorsAPI } from "./ProductionSensorView";

const sensorID = "pid_10000001-0000-4000-8000-000000000001";
const token = "zasp_sensor_v1.EREREREREREREREREREREQ.IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI";
const sensor: Sensor = { id: sensorID, name: "production-runtime", kind: "tetragon", mode: "metadata_only", state: "active", version: 4, token_expires_at: "2026-09-20T00:00:00Z", last_heartbeat_at: "2026-08-20T00:01:00Z", created_at: "2026-08-20T00:00:00Z", updated_at: "2026-08-20T00:01:00Z" };
const coverage: SensorCoverage = { sensor_id: sensorID, supported: true, status: "healthy", last_heartbeat: "2026-08-20T00:01:00Z", kernel: "6.8.0", btf: true, capabilities: ["file", "network", "process"], event_rate: 125, drops: 0 };
const enrollment: SensorEnrollment = { ...sensor, version: 1, state: "pending", token_expires_at: "2026-09-20T00:00:00Z", last_heartbeat_at: null, token, enrollment_binding: "a".repeat(64) };

function sensorAPI(overrides: Partial<SensorsAPI> = {}): SensorsAPI {
  return {
    listSensors: async () => [sensor],
    getSensor: async () => ({ value: sensor, version: '"4"' }),
    getSensorCoverage: async () => coverage,
    createSensor: async () => ({ value: enrollment, version: '"1"' }),
    updateSensor: async (_id, _version, value) => ({ value: { ...sensor, ...value, version: 5 }, version: '"5"' }),
    deleteSensor: async () => ({ version: '"5"' }),
    rotateSensorToken: async () => ({ value: { ...enrollment, version: 5 }, version: '"5"' }),
    ...overrides,
  };
}

describe("production sensor management", () => {
  it("guides a first-time operator into the selected collector enrollment", async () => {
    const user = userEvent.setup();
    const createSensor = vi.fn(sensorAPI().createSensor);
    render(<ProductionSensorView api={sensorAPI({ listSensors: async () => [], createSensor })} canWrite fresh onReauthenticate={() => undefined} />);
    expect(await screen.findByRole("heading", { name: "Set up your first runtime sensor" })).toBeVisible();
    expect(screen.getByText(/installer bundle/)).toBeVisible();
    await user.selectOptions(screen.getByLabelText("Collector to set up"), "otlp");
    expect(screen.getByText(/Zasp-compatible semantic collector/)).toBeVisible();
    await user.click(screen.getByRole("button", { name: "Enroll sensor" }));
    expect(within(screen.getByRole("dialog")).getByLabelText("Sensor kind")).toHaveValue("otlp");
    expect(createSensor).not.toHaveBeenCalled();
  });

  it("guides read-only and expired sessions without issuing an enrollment", async () => {
    const api = sensorAPI({ listSensors: async () => [] });
    const reauthenticate = vi.fn();
    const view = render(<ProductionSensorView api={api} canWrite={false} fresh onReauthenticate={reauthenticate} />);
    expect(await screen.findByText(/Ask your environment administrator/)).toBeVisible();
    expect(screen.queryByRole("button", { name: /enroll/i })).not.toBeInTheDocument();
    view.rerender(<ProductionSensorView api={api} canWrite fresh={false} onReauthenticate={reauthenticate} />);
    await userEvent.click(screen.getByRole("button", { name: "Reauthenticate to enroll" }));
    expect(reauthenticate).toHaveBeenCalledOnce();
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });

  it("offers a retry when the sensor directory failed to load", async () => {
    const listSensors = vi.fn().mockRejectedValueOnce(new Error("offline")).mockResolvedValueOnce([]);
    render(<ProductionSensorView api={sensorAPI({ listSensors })} canWrite fresh onReauthenticate={() => undefined} />);
    expect(await screen.findByRole("alert")).toBeVisible();
    expect(screen.queryByRole("heading", { name: "Set up your first runtime sensor" })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(await screen.findByRole("heading", { name: "Set up your first runtime sensor" })).toBeVisible();
  });
  it("provides one visible page heading when switching between sensors and devices", async () => {
    const client = createAPIClient({
      fetch: async (request) => {
        const path = new URL(request.url).pathname;
        const data = path.endsWith("/devices")
          ? { items: [], counts: { expected: 0, enrolled: 0, online: 0, acknowledged: 0 }, next_after_id: null }
          : { items: [] };
        return new Response(JSON.stringify(data), { headers: { "Content-Type": "application/json" } });
      },
    });
    const user = userEvent.setup();
    render(<APIProvider client={client}><ProductionSensorSurface canWrite={false} fresh onReauthenticate={() => undefined} /></APIProvider>);
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Runtime sensors");
    await user.click(screen.getByRole("tab", { name: "Devices" }));
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Managed devices");
    expect(screen.getByRole("heading", { level: 2, name: "Device inventory" })).toBeVisible();
    await user.click(screen.getByRole("tab", { name: "Sensors" }));
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("Runtime sensors");
  });

  it("pairs OTLP only with an active scoped runtime and clears selection when kind changes", async () => {
    const user = userEvent.setup();
    const paired = { ...enrollment, id: "pid_78200002-0000-4000-8000-000000000002", name: "semantic-source", kind: "otlp" as const, runtime_sensor_id: sensorID };
    const createSensor = vi.fn(async () => ({ value: paired, version: '"1"' }));
    const inactive = { ...sensor, id: "pid_78200003-0000-4000-8000-000000000003", name: "inactive-runtime", state: "pending" as const };
    render(<ProductionSensorView api={sensorAPI({ createSensor, listSensors: async () => [sensor, inactive, paired] })} canWrite fresh onReauthenticate={() => undefined} />);
    await screen.findByRole("button", { name: "Open production-runtime" });
    await user.click(screen.getByRole("button", { name: "Enroll sensor" }));
    expect(screen.queryByLabelText("Runtime sensor pairing")).not.toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText("Sensor kind"), "otlp");
    const pairing = screen.getByLabelText("Runtime sensor pairing");
    expect(within(pairing).getAllByRole("option")).toHaveLength(2);
    expect(within(pairing).queryByRole("option", { name: /inactive-runtime|semantic-source/ })).not.toBeInTheDocument();
    await user.selectOptions(pairing, sensorID);
    await user.selectOptions(screen.getByLabelText("Sensor kind"), "tetragon");
    await user.selectOptions(screen.getByLabelText("Sensor kind"), "otlp");
    expect(screen.getByLabelText("Runtime sensor pairing")).toHaveValue("");
    expect(screen.getByText("Pairing cannot be changed. Create a new enrollment to choose another runtime sensor.")).toBeVisible();
    await user.selectOptions(screen.getByLabelText("Runtime sensor pairing"), sensorID);
    await user.type(screen.getByLabelText("Sensor name"), paired.name);
    await user.click(screen.getByRole("button", { name: "Create enrollment" }));
    expect(await screen.findByText(token)).toBeVisible();
    expect(screen.queryByText("Kubernetes setup instructions")).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Copy deployment command" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Runtime sensor pairing")).not.toBeInTheDocument();
    await user.click(screen.getByText("OTLP setup instructions"));
    expect(screen.getByLabelText("OTLP enrollment binding")).toHaveTextContent(`enrollment_binding=${enrollment.enrollment_binding}`);
    expect(createSensor).toHaveBeenCalledWith({ name: paired.name, kind: "otlp", mode: "metadata_only", runtime_sensor_id: sensorID }, expect.objectContaining({ idempotencyKey: expect.stringMatching(/^sensor_/) }));
    await user.click(screen.getByRole("button", { name: "Done" }));
    await user.click(screen.getByRole("button", { name: "Enroll sensor" }));
    await user.selectOptions(screen.getByLabelText("Sensor kind"), "otlp");
    expect(screen.getByLabelText("Runtime sensor pairing")).toHaveValue("");
  });

  it("loads authoritative sensors and heartbeat coverage", async () => {
    const user = userEvent.setup();
    const getSensorCoverage = vi.fn(sensorAPI().getSensorCoverage);
    render(<ProductionSensorView api={sensorAPI({ getSensorCoverage })} canWrite fresh onReauthenticate={() => undefined} />);
    await user.click(await screen.findByRole("button", { name: "Open production-runtime" }));
    const dialog = screen.getByRole("dialog", { name: "production-runtime" });
    expect(await within(dialog).findByText("healthy")).toBeVisible();
    expect(within(dialog).getByText("6.8.0")).toBeVisible();
    expect(within(dialog).getByText("125 events/s")).toBeVisible();
    expect(getSensorCoverage).toHaveBeenCalledWith(sensorID, expect.any(AbortSignal));
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.getByRole("button", { name: "Open production-runtime" })).toHaveFocus());
  });

  it("reveals enrollment material once and clears it from the document on close", async () => {
    const user = userEvent.setup();
    const writeText = vi.spyOn(navigator.clipboard, "writeText");
    const createSensor = vi.fn(sensorAPI().createSensor);
    render(<ProductionSensorView api={sensorAPI({ createSensor, listSensors: async () => [] })} canWrite fresh onReauthenticate={() => undefined} />);
    await user.click(await screen.findByRole("button", { name: "Enroll sensor" }));
    await user.type(screen.getByLabelText("Sensor name"), "production-runtime");
    await user.click(screen.getByRole("button", { name: "Create enrollment" }));
    const dialog = await screen.findByRole("dialog", { name: "Sensor enrollment created" });
    expect(within(dialog).getByText(token)).toBeVisible();
    expect(within(dialog).queryByLabelText("Sensor name")).not.toBeInTheDocument();
    const copyToken = within(dialog).getByRole("button", { name: "Copy token" });
    expect(copyToken).toHaveFocus();
    await user.click(copyToken);
    expect(writeText).toHaveBeenNthCalledWith(1, token);
    expect(await within(dialog).findByText("Token copied to clipboard.")).toBeVisible();

    const instructions = within(dialog).getByText("Kubernetes setup instructions");
    expect(instructions.closest("details")).not.toHaveAttribute("open");
    await user.click(instructions);
    expect(within(dialog).getByText(/prompts for the token and saves it in a Kubernetes Secret/)).toBeVisible();
    const command = within(dialog).getByLabelText("Kubernetes install command").textContent;
    expect(command).toBe(`./zasp sensor install --binding ${enrollment.enrollment_binding}`);
    expect(command).not.toContain(token);
    const preview = within(dialog).getByText("View command");
    expect(preview.closest("details")).not.toHaveAttribute("open");
    await user.click(within(dialog).getByRole("button", { name: "Copy deployment command" }));
    expect(writeText).toHaveBeenNthCalledWith(2, command);
    expect(await within(dialog).findByText("Deployment command copied to clipboard.")).toBeVisible();
    await user.click(preview);
    expect(within(dialog).getByLabelText("Kubernetes install command")).toBeVisible();
    const manualSetup = within(dialog).getByText("Manual Helm setup");
    expect(manualSetup.closest("details")).not.toHaveAttribute("open");
    await user.click(manualSetup);
    expect(within(dialog).getByText("values-sensor-only.yaml")).toBeVisible();
    expect(within(dialog).getByText("sensorAgent.controlPlaneURL")).toBeVisible();
    const settings = within(dialog).getByLabelText("Manual Helm sensor settings");
    expect(settings).toBeVisible();
    expect(settings.textContent?.split("\n")).toEqual([
      "sensorAgent.tokenSecretName=<pre-created-secret-name>",
      `sensorAgent.enrollmentBinding=${enrollment.enrollment_binding}`,
    ]);
    expect(settings).not.toHaveTextContent(token);
    expect(within(dialog).queryByText("values-customer-edge.yaml")).not.toBeInTheDocument();
    expect(createSensor).toHaveBeenCalledWith({ name: "production-runtime", kind: "tetragon", mode: "metadata_only" }, expect.objectContaining({ idempotencyKey: expect.stringMatching(/^sensor_/) }));
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    await user.click(screen.getByRole("button", { name: "Done" }));
    expect(screen.queryByText(token)).not.toBeInTheDocument();
    expect(document.body.innerHTML).not.toContain(token);
  });

  it.each([undefined, "invalid-binding"])("withholds the install command for an invalid enrollment binding (%s)", async (binding) => {
    const user = userEvent.setup();
    const api = sensorAPI({
      listSensors: async () => [],
      createSensor: async () => ({ value: { ...enrollment, enrollment_binding: binding }, version: '"1"' }),
    });
    render(<ProductionSensorView api={api} canWrite fresh onReauthenticate={() => undefined} />);

    await user.click(await screen.findByRole("button", { name: "Enroll sensor" }));
    await user.type(screen.getByLabelText("Sensor name"), "sensor-without-binding");
    await user.click(screen.getByRole("button", { name: "Create enrollment" }));

    expect(await screen.findByText(token)).toBeVisible();
    expect(screen.getByRole("alert")).toHaveTextContent("The enrollment binding is unavailable.");
    await user.click(screen.getByText("Kubernetes setup instructions"));
    expect(screen.queryByRole("button", { name: "Copy deployment command" })).not.toBeInTheDocument();
    expect(screen.queryByLabelText("Kubernetes install command")).not.toBeInTheDocument();
    expect(screen.queryByText("Manual Helm setup")).not.toBeInTheDocument();
  });

  it("keeps management available for a pending sensor when coverage fails", async () => {
    const user = userEvent.setup();
    const pending = { ...sensor, state: "pending" as const, last_heartbeat_at: null };
    const getSensorCoverage = vi.fn(sensorAPI().getSensorCoverage).mockRejectedValueOnce(new Error("coverage unavailable"));
    const deleteSensor = vi.fn(sensorAPI().deleteSensor);
    render(<ProductionSensorView api={sensorAPI({ getSensor: async () => ({ value: pending, version: '"4"' }), listSensors: async () => [pending], getSensorCoverage, deleteSensor })} canWrite fresh onReauthenticate={() => undefined} />);
    await user.click(await screen.findByRole("button", { name: "Open production-runtime" }));
    const dialog = screen.getByRole("dialog", { name: pending.name });
    expect(await within(dialog).findByText("Awaiting the first heartbeat.")).toBeVisible();
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Heartbeat coverage is unavailable.");
    expect(within(dialog).getByRole("button", { name: "Delete sensor" })).toBeEnabled();
    await user.click(within(dialog).getByRole("button", { name: "Retry coverage" }));
    expect(await within(dialog).findByText("healthy")).toBeVisible();
    await user.click(within(dialog).getByRole("button", { name: "Delete sensor" }));
    expect(deleteSensor).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Confirm deletion" }));
    expect(deleteSensor).toHaveBeenCalledWith(sensorID, '"4"', expect.objectContaining({ idempotencyKey: expect.stringMatching(/^sensor_/) }));
  });

  it("offers a detail retry and requires an authoritative version before showing controls", async () => {
    const user = userEvent.setup();
    const getSensor = vi.fn(sensorAPI().getSensor).mockRejectedValueOnce(new Error("detail unavailable"));
    const getSensorCoverage = vi.fn(sensorAPI().getSensorCoverage);
    render(<ProductionSensorView api={sensorAPI({ getSensor, getSensorCoverage })} canWrite fresh onReauthenticate={() => undefined} />);
    await user.click(await screen.findByRole("button", { name: "Open production-runtime" }));
    const dialog = screen.getByRole("dialog", { name: sensor.name });
    const retry = await within(dialog).findByRole("button", { name: "Retry sensor details" });
    expect(within(dialog).queryByRole("button", { name: "Delete sensor" })).not.toBeInTheDocument();
    expect(getSensorCoverage).not.toHaveBeenCalled();
    await user.click(retry);
    expect(await within(dialog).findByText("healthy")).toBeVisible();
    expect(getSensor).toHaveBeenCalledTimes(2);
    expect(within(dialog).getByRole("button", { name: "Delete sensor" })).toBeEnabled();
  });

  it("confirms pending deletion with the refreshed directory version when detail cannot load", async () => {
    const user = userEvent.setup();
    const pending = { ...sensor, state: "pending" as const, last_heartbeat_at: null };
    const listSensors = vi.fn().mockResolvedValueOnce([pending]).mockResolvedValueOnce([{ ...pending, version: 7 }]);
    const getSensor = vi.fn().mockRejectedValue(new APITransportError("invalid_response", "Sensor response omitted a valid resource version"));
    const deleteSensor = vi.fn(sensorAPI().deleteSensor);
    render(<ProductionSensorView api={sensorAPI({ getSensor, listSensors, deleteSensor })} canWrite fresh onReauthenticate={() => undefined} />);

    await user.click(await screen.findByRole("button", { name: "Open production-runtime" }));
    const details = screen.getByRole("dialog", { name: pending.name });
    const remove = await within(details).findByRole("button", { name: "Delete sensor" });
    expect(listSensors).toHaveBeenCalledTimes(2);
    expect(within(details).getByText(/still pending in the sensor directory/)).toBeVisible();
    expect(within(details).queryByRole("button", { name: "Save sensor" })).not.toBeInTheDocument();
    expect(within(details).queryByRole("button", { name: "Rotate enrollment token" })).not.toBeInTheDocument();

    await user.click(remove);
    const confirmation = screen.getByRole("dialog", { name: "Delete sensor?" });
    expect(confirmation).toHaveTextContent(pending.name);
    await user.click(within(confirmation).getByRole("button", { name: "Cancel" }));
    expect(deleteSensor).not.toHaveBeenCalled();

    await user.click(remove);
    await user.click(screen.getByRole("button", { name: "Confirm deletion" }));
    expect(deleteSensor).toHaveBeenCalledExactlyOnceWith(sensorID, '"7"', expect.objectContaining({ idempotencyKey: expect.stringMatching(/^sensor_/) }));
    expect(await screen.findByText("Sensor deleted and its active tokens revoked.")).toBeVisible();
    expect(screen.queryByRole("button", { name: "Open production-runtime" })).not.toBeInTheDocument();
  });

  it.each([
    [401, "authentication_required", "Sensor details are unavailable."],
    [403, "request_forbidden", "You do not have access to this sensor’s details."],
    [404, "not_found", "This sensor is no longer available in this environment."],
    [409, "scope_stale", "Sensor access changed."],
  ] as const)("withholds pending deletion when detail returns %s %s", async (status, code, message) => {
    const pending = { ...sensor, state: "pending" as const, last_heartbeat_at: null };
    const listSensors = vi.fn().mockResolvedValue([pending]);
    const getSensor = vi.fn().mockRejectedValue(new APIProductError(status, { code, message: "Read failed", correlation_id: sensorID, retryable: false }));
    render(<ProductionSensorView api={sensorAPI({ getSensor, listSensors })} canWrite fresh onReauthenticate={() => undefined} />);
    await userEvent.click(await screen.findByRole("button", { name: "Open production-runtime" }));
    const details = screen.getByRole("dialog", { name: pending.name });
    expect(await within(details).findByRole("alert")).toHaveTextContent(message);
    expect(within(details).queryByRole("button", { name: "Delete sensor" })).not.toBeInTheDocument();
    expect(listSensors).toHaveBeenCalledOnce();
  });

  it("withholds the pending deletion fallback if the refreshed directory omits the sensor", async () => {
    const pending = { ...sensor, state: "pending" as const, last_heartbeat_at: null };
    const listSensors = vi.fn().mockResolvedValueOnce([pending]).mockResolvedValueOnce([]);
    const getSensor = vi.fn().mockRejectedValue(new APITransportError("timeout", "Sensor details timed out"));
    render(<ProductionSensorView api={sensorAPI({ getSensor, listSensors })} canWrite fresh onReauthenticate={() => undefined} />);
    await userEvent.click(await screen.findByRole("button", { name: "Open production-runtime" }));
    const details = screen.getByRole("dialog", { name: pending.name });
    await within(details).findByRole("alert");
    await waitFor(() => expect(listSensors).toHaveBeenCalledTimes(2));
    expect(within(details).queryByRole("button", { name: "Delete sensor" })).not.toBeInTheDocument();
  });

  it("requires a new read and confirmation after the pending version changes before deletion", async () => {
    const user = userEvent.setup();
    const pending = { ...sensor, state: "pending" as const, last_heartbeat_at: null };
    const listSensors = vi.fn().mockResolvedValue([pending]);
    const getSensor = vi.fn().mockRejectedValueOnce(new APITransportError("timeout", "Sensor details timed out"))
      .mockResolvedValueOnce({ value: { ...pending, version: 8 }, version: '"8"' });
    const deleteSensor = vi.fn(sensorAPI().deleteSensor).mockRejectedValueOnce(new APIProductError(409, {
      code: "operation_conflict", message: "Operation conflicted", correlation_id: sensorID, retryable: false,
    }));
    render(<ProductionSensorView api={sensorAPI({ getSensor, listSensors, deleteSensor })} canWrite fresh onReauthenticate={() => undefined} />);
    await user.click(await screen.findByRole("button", { name: "Open production-runtime" }));
    const dialog = screen.getByRole("dialog", { name: pending.name });
    await user.click(await within(dialog).findByRole("button", { name: "Delete sensor" }));
    await user.click(screen.getByRole("button", { name: "Confirm deletion" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("Refresh the sensor details before deleting it.");
    expect(within(dialog).queryByRole("button", { name: "Delete sensor" })).not.toBeInTheDocument();
    expect(deleteSensor.mock.calls[0]?.slice(0, 2)).toEqual([sensorID, '"4"']);

    await user.click(within(dialog).getByRole("button", { name: "Retry sensor details" }));
    await user.click(await within(dialog).findByRole("button", { name: "Delete sensor" }));
    expect(deleteSensor).toHaveBeenCalledTimes(1);
    await user.click(screen.getByRole("button", { name: "Confirm deletion" }));
    expect(deleteSensor.mock.calls[1]?.slice(0, 2)).toEqual([sensorID, '"8"']);
  });

  it("clears a one-time token on fresh-auth expiry and keeps it cleared after reauthentication", async () => {
    const user = userEvent.setup();
    const api = sensorAPI({ listSensors: async () => [] });
    const view = render(<ProductionSensorView api={api} canWrite fresh onReauthenticate={() => undefined} />);
    await user.click(await screen.findByRole("button", { name: "Enroll sensor" }));
    await user.type(screen.getByLabelText("Sensor name"), sensor.name);
    await user.click(screen.getByRole("button", { name: "Create enrollment" }));
    expect(await screen.findByText(token)).toBeVisible();
    view.rerender(<ProductionSensorView api={api} canWrite fresh={false} onReauthenticate={() => undefined} />);
    expect(await screen.findByRole("alert")).toHaveTextContent("The one-time token was cleared");
    expect(screen.queryByText(token)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Copy token" })).not.toBeInTheDocument();
    view.rerender(<ProductionSensorView api={api} canWrite fresh onReauthenticate={() => undefined} />);
    expect(screen.queryByText(token)).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Done" })).toBeEnabled();
  });

  it("does not retry or fabricate a token after an ambiguous create response", async () => {
    const user = userEvent.setup();
    const createSensor = vi.fn(async () => { throw new TypeError("response lost"); });
    render(<ProductionSensorView api={sensorAPI({ createSensor, listSensors: async () => [] })} canWrite fresh onReauthenticate={() => undefined} />);
    await user.click(await screen.findByRole("button", { name: "Enroll sensor" }));
    await user.type(screen.getByLabelText("Sensor name"), "uncertain-runtime");
    await user.click(screen.getByRole("button", { name: "Create enrollment" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("may have succeeded");
    expect(screen.getByRole("alert")).toHaveTextContent("rotate its token");
    expect(createSensor).toHaveBeenCalledOnce();
    expect(document.body.innerHTML).not.toContain("zasp_sensor_v1.");
  });

  it("uses displayed versions for update, rotation, and deletion", async () => {
    const user = userEvent.setup();
    const updateSensor = vi.fn(sensorAPI().updateSensor);
    const rotateSensorToken = vi.fn(sensorAPI().rotateSensorToken);
    const deleteSensor = vi.fn(sensorAPI().deleteSensor);
    render(<ProductionSensorView api={sensorAPI({ updateSensor, rotateSensorToken, deleteSensor })} canWrite fresh onReauthenticate={() => undefined} />);
    await user.click(await screen.findByRole("button", { name: "Open production-runtime" }));
    await screen.findByText("healthy");
    await user.clear(screen.getByLabelText("Sensor name"));
    await user.type(screen.getByLabelText("Sensor name"), "renamed-runtime");
    await user.click(screen.getByRole("button", { name: "Save sensor" }));
    await waitFor(() => expect(updateSensor).toHaveBeenCalledWith(sensorID, '"4"', { name: "renamed-runtime", mode: "metadata_only" }, expect.objectContaining({ idempotencyKey: expect.stringMatching(/^sensor_/) })));
    await user.click(screen.getByRole("button", { name: "Rotate enrollment token" }));
    expect(await screen.findByText(token)).toBeVisible();
    expect(rotateSensorToken).toHaveBeenCalledWith(sensorID, '"5"', expect.objectContaining({ idempotencyKey: expect.stringMatching(/^sensor_/) }));
    const receipt = screen.getByRole("dialog", { name: "Enrollment token rotated" });
    await user.click(within(receipt).getByText("Update the existing Kubernetes Secret"));
    expect(within(receipt).getByText(/keep the existing enrollment binding/)).toBeVisible();
    expect(within(receipt).queryByRole("button", { name: "Copy deployment command" })).not.toBeInTheDocument();
    expect(within(receipt).queryByLabelText("Kubernetes install command")).not.toBeInTheDocument();
    expect(within(receipt).queryByRole("button", { name: "Delete sensor" })).not.toBeInTheDocument();
    await user.click(within(receipt).getByRole("button", { name: "Done" }));
    expect(screen.queryByText(token)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Delete sensor" }));
    await user.click(screen.getByRole("button", { name: "Confirm deletion" }));
    await waitFor(() => expect(deleteSensor).toHaveBeenCalledWith(sensorID, '"5"', expect.objectContaining({ idempotencyKey: expect.stringMatching(/^sensor_/) })));
    expect(screen.queryByRole("dialog", { name: /runtime/ })).not.toBeInTheDocument();
  });

  it("requires fresh authentication before creating or rotating tokens", async () => {
    const user = userEvent.setup();
    const reauthenticate = vi.fn();
    render(<ProductionSensorView api={sensorAPI()} canWrite fresh={false} onReauthenticate={reauthenticate} />);
    await user.click(await screen.findByRole("button", { name: "Reauthenticate to enroll" }));
    expect(reauthenticate).toHaveBeenCalledOnce();
    await user.click(screen.getByRole("button", { name: "Open production-runtime" }));
    await screen.findByText("healthy");
    await user.click(screen.getByRole("button", { name: "Reauthenticate to rotate" }));
    expect(reauthenticate).toHaveBeenCalledTimes(2);
  });
});
