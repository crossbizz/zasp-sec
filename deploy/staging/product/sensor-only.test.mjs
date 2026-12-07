import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { loadAll } from "js-yaml";

const run = promisify(execFile);
const chart = fileURLToPath(new URL("./", import.meta.url));
const origin = "https://ingest.example.test";
const binding = "a".repeat(64);
const sensorImage = "registry.example.test/zasp/sensor-agent@sha256:" + "d".repeat(64);
const settings = {
  "sensorAgent.controlPlaneURL": origin,
  "sensorAgent.enrollmentBinding": binding,
  "sensorAgent.tokenSecretName": "sensor-enrollment",
  "global.productImages.sensorAgent": sensorImage,
  "network.controlPlaneCIDRs[0]": "192.0.2.16/32",
  "network.kubernetesAPICIDRs[0]": "10.96.0.1/32",
  "network.nodeCIDRs[0]": "10.10.0.0/24",
};

async function render(values, options = []) {
  const flags = Object.entries(values).flatMap(([key, value]) => ["--set-string", key + "=" + value]);
  const { stdout } = await run("helm", [
    "template", "zasp-sensor", chart, "--namespace", "zasp-edge",
    "--values", chart + "values-sensor-only.yaml", ...flags, ...options,
  ]);
  return loadAll(stdout).filter(Boolean);
}

test("sensor-only profile renders independently with its own machine origin and token mount", async () => {
  const resources = await render(settings);
  const workloads = resources.filter(resource => ["Deployment", "DaemonSet", "Job", "StatefulSet"].includes(resource.kind));
  assert.deepEqual(workloads.map(resource => [resource.kind, resource.metadata.name]), [["DaemonSet", "sensor-agent"]]);
  assert.ok(resources.every(resource => !resource.metadata.name.includes("runtime-gateway")));
  assert.ok(resources.every(resource => !["Secret", "PersistentVolumeClaim", "ServiceMonitor", "PrometheusRule"].includes(resource.kind)));
  const pod = workloads[0].spec.template.spec;
  assert.deepEqual(pod.nodeSelector, { "kubernetes.io/os": "linux" });
  const consumer = pod.containers.find(container => container.name === "sensor-agent");
  const producer = pod.containers.find(container => container.name === "lineage-producer");
  for (const { env, image } of [consumer, producer]) {
    assert.equal(image, sensorImage);
    assert.equal(env.find(item => item.name === "ZASP_SENSOR_CONTROL_PLANE_URL").value, origin);
    assert.equal(env.find(item => item.name === "ZASP_SENSOR_ENROLLMENT_BINDING").value, binding);
  }
  assert.equal(pod.volumes.find(volume => volume.name === "token-source").secret.secretName, "sensor-enrollment");
  assert.ok(consumer.volumeMounts.some(mount => mount.name === "token-source" && mount.readOnly));
  assert.ok(producer.volumeMounts.every(mount => mount.name !== "token-source"));
  assert.ok(producer.env.every(item => item.name !== "ZASP_SENSOR_TOKEN_FILE"));
  const defaultDeny = resources.find(resource => resource.kind === "NetworkPolicy" && resource.metadata.name === "default-deny");
  assert.deepEqual(defaultDeny.spec, {
    podSelector: {
      matchExpressions: [{ key: "app.kubernetes.io/name", operator: "In", values: ["sensor-agent", "tetragon"] }],
    },
    policyTypes: ["Ingress", "Egress"],
  });

  for (const [name, cidr, port] of [
    ["sensor-agent-control-plane", "192.0.2.16/32", 443],
    ["sensor-agent-kubernetes-api", "10.96.0.1/32", 443],
    ["sensor-agent-node-metrics", "10.10.0.0/24", 2112],
  ]) {
    const egress = resources.find(resource => resource.kind === "NetworkPolicy" && resource.metadata.name === name).spec.egress;
    assert.deepEqual(egress, [{ to: [{ ipBlock: { cidr } }], ports: [{ protocol: "TCP", port }] }]);
  }
});

test("sensor-only preflights its machine origin and egress CIDRs", async () => {
  for (const [key, label] of [
    ["sensorAgent.controlPlaneURL", "sensorAgent.controlPlaneURL"],
    ["network.controlPlaneCIDRs[0]", "network.controlPlaneCIDRs"],
    ["network.kubernetesAPICIDRs[0]", "network.kubernetesAPICIDRs"],
    ["network.nodeCIDRs[0]", "network.nodeCIDRs"],
  ]) {
    const incomplete = { ...settings };
    delete incomplete[key];
    await assert.rejects(render(incomplete), { stderr: new RegExp(label + " is required") });
  }
});

test("sensor-only allows configured Kubernetes API ports for both node collectors", async () => {
  const resources = await render(settings, ["--set-json", "network.kubernetesAPIPorts=[443,6443]"]);
  for (const name of ["sensor-agent-kubernetes-api", "tetragon-kubernetes-api"]) {
    const policy = resources.find(resource => resource.kind === "NetworkPolicy" && resource.metadata.name === name);
    assert.deepEqual(policy.spec.egress[0].ports, [
      { protocol: "TCP", port: 443 },
      { protocol: "TCP", port: 6443 },
    ]);
  }
  for (const ports of ["[0]", "[65536]", "[1.5]", "[]"]) {
    await assert.rejects(render(settings, ["--set-json", "network.kubernetesAPIPorts=" + ports]), {
      stderr: /network\.kubernetesAPIPorts/,
    });
  }
});
