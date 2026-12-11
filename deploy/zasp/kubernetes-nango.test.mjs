import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { helm, rendered, release, clientURL, preloadChartPostgres } from "./testing/kubernetes-nango.mjs";
import { nangoImage } from "../production/nango-image-proof.mjs";

const byName = (values, name) => values.find(value => value.name === name);
const podOf = docs => docs.find(doc => doc.kind === "StatefulSet").spec.template.spec;

test("Kubernetes adds allowed AWS read roles and projects external IDs into LocalStack only", () => {
  const role = "arn:aws:iam::123456789012:role/zasp-reference/customer-discovery";
  const nango = { enabled: true, existingSecret: "provider-service-credentials", aws: { roleARNs: [role], externalIDsSecret: "customer-external-ids" } };
  const pod = podOf(rendered(nango));
  const api = byName(pod.containers, "api");
  assert.deepEqual(JSON.parse(byName(api.env, "ZASP_AWS_CUSTOMER_ROLE_ARNS").value), ["arn:aws:iam::000000000000:role/zasp-reference/customer-read", role]);
  assert.deepEqual(JSON.parse(byName(api.env, "ZASP_AWS_CUSTOMER_ROLE_PREFIXES").value), ["arn:aws:iam::000000000000:role/zasp-reference/", "arn:aws:iam::123456789012:role/zasp-reference/"]);
  const secret = byName(pod.volumes, "nango-aws-external-ids");
  assert.equal(secret.secret.secretName, "customer-external-ids");
  const mounting = [...pod.containers, ...pod.initContainers].filter(container => byName(container.volumeMounts ?? [], secret.name));
  assert.deepEqual(mounting.map(container => container.name), ["localstack"]);
  assert.deepEqual(byName(mounting[0].volumeMounts, secret.name), {name: secret.name, mountPath: "/var/run/secrets/zasp-aws-external-ids", readOnly: true});
  const missingSecret = helm("template", {...nango, aws: {roleARNs: [role]}});
  assert.notEqual(missingSecret.status, 0);
  assert.match(missingSecret.stderr, /nango\.aws\.externalIDsSecret is required/);
});

const githubDiscovery = {
  appSlug: "team-discovery",
  appID: "1234567",
  clientID: "Iv1.Abcdef0123456789",
  existingSecret: "github-discovery-inputs",
  installationWebhookSecret: "github-installation-webhook-inputs",
};
const githubNango = { enabled: true, existingSecret: "provider-service-credentials" };

test("Kubernetes opts in to GitHub discovery with scoped credentials and an API-only webhook", () => {
  const docs = rendered(githubNango, { githubDiscovery });
  const pod = podOf(docs);
  const api = byName(pod.containers, "api");
  const worker = byName(pod.containers, "worker-discovery");
  assert.equal(byName(api.env, "ZASP_GITHUB_APP_ID")?.value, githubDiscovery.appID);
  assert.equal(byName(worker.env, "ZASP_GITHUB_APP_ID")?.value, githubDiscovery.appID);
  assert.equal(byName(api.env, "ZASP_GITHUB_NANGO_APP_SLUG")?.value, githubDiscovery.appSlug);
  assert.equal(byName(api.env, "ZASP_GITHUB_CLIENT_ID")?.value, githubDiscovery.clientID);
  assert.equal(byName(worker.env, "ZASP_GITHUB_CLIENT_ID"), undefined);
  assert.equal(byName(worker.env, "ZASP_GITHUB_NANGO_APP_SLUG"), undefined);
  assert.equal(byName(api.env, "ZASP_GITHUB_CLIENT_SECRET_FILE")?.value, "/var/run/secrets/zasp-github-discovery/client-secret");
  assert.equal(byName(worker.env, "ZASP_GITHUB_CLIENT_SECRET_FILE"), undefined);
  for (const container of [api, worker]) {
    assert.equal(byName(container.env, "ZASP_GITHUB_PRIVATE_KEY_FILE")?.value, "/var/run/secrets/zasp-github-discovery/app-private-key");
  }
  assert.equal(byName(api.env, "ZASP_GITHUB_WEBHOOK_SECRET_FILE")?.value, "/var/run/secrets/zasp-github-webhook/webhook-secret");
  assert.equal(byName(worker.env, "ZASP_GITHUB_WEBHOOK_SECRET_FILE"), undefined);

  const secret = byName(pod.volumes, "github-discovery-api-credentials")?.secret;
  assert.equal(secret?.secretName, githubDiscovery.existingSecret);
  assert.deepEqual(secret.items, [
    { key: "client-secret", path: "client-secret" },
    { key: "app-private-key", path: "app-private-key" },
  ]);
  const workerSecret = byName(pod.volumes, "github-discovery-worker-credentials")?.secret;
  assert.equal(workerSecret?.secretName, githubDiscovery.existingSecret);
  assert.deepEqual(workerSecret.items, [{ key: "app-private-key", path: "app-private-key" }]);
  const webhook = byName(pod.volumes, "github-installation-webhook")?.secret;
  assert.equal(webhook?.secretName, githubDiscovery.installationWebhookSecret);
  assert.deepEqual(webhook.items, [{ key: "webhook-secret", path: "webhook-secret" }]);
  const containers = [...pod.initContainers, ...pod.containers];
  const mounts = name => containers.filter(container => byName(container.volumeMounts ?? [], name)).map(container => container.name);
  assert.deepEqual(mounts("github-discovery-api-credentials"), ["api"]);
  assert.deepEqual(mounts("github-discovery-worker-credentials"), ["worker-discovery"]);
  assert.deepEqual(mounts("github-installation-webhook"), ["api"]);
  const discoveryFiles = container => container.volumeMounts.filter(mount => mount.name.startsWith("github-discovery-"));
  assert.deepEqual(discoveryFiles(api), [
    { name: "github-discovery-api-credentials", mountPath: "/var/run/secrets/zasp-github-discovery/app-private-key", subPath: "app-private-key", readOnly: true },
    { name: "github-discovery-api-credentials", mountPath: "/var/run/secrets/zasp-github-discovery/client-secret", subPath: "client-secret", readOnly: true },
  ]);
  assert.deepEqual(discoveryFiles(worker), [
    { name: "github-discovery-worker-credentials", mountPath: "/var/run/secrets/zasp-github-discovery/app-private-key", subPath: "app-private-key", readOnly: true },
  ]);
  assert.equal(docs.some(doc => doc.kind === "Secret" && [secret.secretName, webhook.secretName].includes(doc.metadata.name)), false);
  assert.equal(containers.some(container => container.env?.some(variable => variable.name.startsWith("ZASP_GITHUB_FIX_"))), false);
  const script = docs.find(doc => doc.kind === "ConfigMap" && doc.metadata.name === release + "-files").data["entrypoint.sh"];
  const githubExports = script.split("\n").filter(line => /^ +export ZASP_GITHUB_(APP_ID|CLIENT_ID)=/.test(line));
  const command = [...githubExports, `printf '%s\\n' "$ZASP_GITHUB_APP_ID" "$ZASP_GITHUB_CLIENT_ID"`].join("\n");
  const check = spawnSync("sh", ["-ec", command], {
    env: { ZASP_GITHUB_APP_ID: githubDiscovery.appID, ZASP_GITHUB_CLIENT_ID: githubDiscovery.clientID },
    encoding: "utf8",
  });
  assert.ifError(check.error);
  assert.equal(check.status, 0, check.stderr);
  assert.deepEqual(check.stdout.trim().split("\n"), [githubDiscovery.appID, githubDiscovery.clientID]);
});

test("Kubernetes validates GitHub discovery opt-in and leaves default and maintenance profiles unconfigured", () => {
  const bad = [
    { ...githubDiscovery, appID: "" },
    { ...githubDiscovery, appID: "9007199254740993" },
    { ...githubDiscovery, appSlug: "Team Discovery" },
    { ...githubDiscovery, clientID: "arbitrary" },
    { ...githubDiscovery, existingSecret: "" },
    { ...githubDiscovery, installationWebhookSecret: githubDiscovery.existingSecret },
  ];
  for (const config of bad) {
    const result = helm("template", githubNango, { githubDiscovery: config });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /githubDiscovery/);
  }
  const disabledNango = helm("template", { enabled: false }, { githubDiscovery });
  assert.notEqual(disabledNango.status, 0);
  assert.match(disabledNango.stderr, /githubDiscovery.*nango\.enabled/);
  for (const options of [{}, { githubDiscovery, product: false }]) {
    const pod = podOf(rendered(githubNango, options));
    assert.equal(byName(pod.volumes, "github-discovery-api-credentials"), undefined);
    assert.equal(byName(pod.volumes, "github-discovery-worker-credentials"), undefined);
    assert.equal(byName(pod.volumes, "github-installation-webhook"), undefined);
    assert.equal(pod.containers.some(container => container.env?.some(variable => variable.name.startsWith("ZASP_GITHUB_"))), false);
  }
  const noWebhook = podOf(rendered(githubNango, { githubDiscovery: { ...githubDiscovery, installationWebhookSecret: "" } }));
  assert.equal(byName(noWebhook.volumes, "github-installation-webhook"), undefined);
  assert.equal(byName(byName(noWebhook.containers, "api").env, "ZASP_GITHUB_WEBHOOK_SECRET_FILE"), undefined);
});

test("the kind smoke uses the verified PostgreSQL digest for both database containers", () => {
  const pod = podOf(rendered({ enabled: true, existingSecret: "provider-service-credentials" }));
  const original = byName(pod.initContainers, "postgres").image;
  const nango = byName(pod.initContainers, "nango");
  const mirror = "docker.io/library/postgres@" + original.split("@")[1];
  preloadChartPostgres(pod, chartImage => {
    assert.equal(chartImage, original);
    return mirror;
  });
  for (const name of ["postgres", "database-init"]) {
    assert.equal(byName(pod.initContainers, name).image, mirror);
    assert.equal(byName(pod.initContainers, name).imagePullPolicy, "Never");
  }
  assert.equal(nango.image, nangoImage);
});

test("the kind smoke reports a missing tool before creating a cluster", () => {
  const directory = mkdtempSync(join(tmpdir(), "zasp-nango-smoke-preflight-"));
  const output = join(directory, "output");
  try {
    const script = fileURLToPath(new URL("./testing/kubernetes-nango-smoke.mjs", import.meta.url));
    const result = spawnSync(process.execPath, [script], {
      env: { PATH: directory, GITHUB_OUTPUT: output },
      encoding: "utf8",
    });
    assert.ifError(result.error);
    assert.equal(result.status, 1);
    assert.match(result.stderr, /::error title=Nango Kubernetes smoke::check kind installation/);
    assert.equal(readFileSync(output, "utf8"), "failure=check kind installation\n");
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
});

test("Kubernetes installs the Nango database, migration and server, and binds the product clients to its private service", () => {
  const nango = { enabled: true, existingSecret: "provider-service-credentials" };
  const lint = helm("lint", nango);
  assert.ifError(lint.error);
  assert.equal(lint.status, 0, lint.stdout + lint.stderr);

  const docs = rendered(nango);
  const pod = podOf(docs);
  const ordered = pod.initContainers.map(container => container.name);
  assert.ok(ordered.indexOf("database-init") >= 0 && ordered.indexOf("database-init") < ordered.indexOf("nango-migrate"));
  assert.ok(ordered.indexOf("nango") > ordered.indexOf("nango-migrate"));
  const initDB = byName(pod.initContainers, "database-init");
  assert.match(initDB.args.join("\n"), /CREATE DATABASE nango OWNER nango/);
  const migrate = byName(pod.initContainers, "nango-migrate");
  const server = byName(pod.initContainers, "nango");
  assert.deepEqual(migrate.command, ["node", "packages/server/dist/migrate.js"]);
  assert.deepEqual(server.command, ["node", "packages/server/dist/server.js"]);
  assert.equal(server.restartPolicy, "Always");
  assert.equal(server.startupProbe.httpGet.path, "/ready");
  assert.equal(server.readinessProbe.httpGet.port, "nango");
  assert.equal(server.livenessProbe.httpGet.path, "/health");

  for (const container of [migrate, server]) {
    assert.equal(container.image, nangoImage);
    assert.equal(container.securityContext.runAsNonRoot, true);
    const db = new URL(byName(container.env, "NANGO_DATABASE_URL").value);
    assert.equal(db.hostname, "127.0.0.1");
    assert.equal(db.username, "nango");
    assert.equal(db.pathname, "/nango");
    assert.deepEqual(byName(container.env, "NANGO_ENCRYPTION_KEY").valueFrom.secretKeyRef, { name: nango.existingSecret, key: "encryption-key" });
  }
  assert.deepEqual(byName(server.env, "NANGO_SECRET_KEY_PROD").valueFrom.secretKeyRef, { name: nango.existingSecret, key: "service-key" });
  assert.deepEqual(byName(server.env, "NANGO_ADMIN_KEY").valueFrom.secretKeyRef, { name: nango.existingSecret, key: "admin-key" });
  assert.equal(byName(server.env, "NANGO_PUBLIC_SERVER_URL").value, "http://127.0.0.1:3003");
  assert.equal(byName(server.env, "NANGO_SERVER_URL").value, "http://127.0.0.1:3003");
  assert.equal(byName(server.env, "NANGO_PUBLIC_CONNECT_URL").value, clientURL + "/connect");
  assert.equal(docs.some(doc => doc.kind === "Secret" && doc.metadata.name === nango.existingSecret), false);

  const service = docs.find(doc => doc.kind === "Service" && doc.metadata.name === release + "-nango");
  assert.equal(service.spec.type, "ClusterIP");
  assert.equal(service.spec.publishNotReadyAddresses, true);
  assert.deepEqual(service.spec.ports, [{ name: "nango", port: 3003, targetPort: "nango" }]);
  const policy = docs.find(doc => doc.kind === "NetworkPolicy");
  const trafficToNango = policy.spec.ingress.filter(rule => rule.ports.some(port => port.port === 3003));
  assert.deepEqual(trafficToNango.map(rule => rule.from), [[{ podSelector: { matchLabels: service.spec.selector } }]]);
  const clientVolume = byName(pod.volumes, "nango-client");
  assert.equal(clientVolume.secret.secretName, nango.existingSecret);
  assert.deepEqual(clientVolume.secret.items, [{ key: "service-key", path: "service-key" }]);
  const clients = pod.containers.filter(container => byName(container.volumeMounts ?? [], clientVolume.name));
  assert.deepEqual(clients.map(container => container.name).sort(), ["api", "worker-discovery"]);
  for (const client of clients) {
    assert.equal(byName(client.volumeMounts, clientVolume.name).mountPath, "/var/run/secrets/zasp-nango");
    assert.equal(byName(client.env, "ZASP_NANGO_BASE_URL").value, clientURL);
    assert.equal(byName(client.env, "ZASP_DISCOVERY_SAAS_COLLECTOR_VERSION").value, "collector_v1");
  }
});

test("Kubernetes renders and validates Nango secrets independently of the existing product secret", () => {
  const serviceKey = randomUUID();
  const encryptionKey = randomBytes(32).toString("base64");
  const adminKey = randomBytes(32).toString("hex");
  const nango = { enabled: true };
  const secrets = { nangoServiceKey: serviceKey, nangoEncryptionKey: encryptionKey, nangoAdminKey: adminKey };
  const docs = rendered(nango, { secrets });
  const secret = docs.find(doc => doc.kind === "Secret" && doc.metadata.name === release + "-nango");
  assert.equal(Buffer.from(secret.data["service-key"], "base64").toString(), serviceKey);
  assert.equal(Buffer.from(secret.data["encryption-key"], "base64").toString(), encryptionKey);
  assert.equal(Buffer.from(secret.data["admin-key"], "base64").toString(), adminKey);
  const pod = podOf(docs);
  assert.equal(JSON.stringify(pod).includes(adminKey), false);
  assert.equal(JSON.stringify(pod).includes(serviceKey), false);
  assert.equal(JSON.stringify(pod).includes(encryptionKey), false);
  for (const [key, value] of [["nangoServiceKey", ""], ["nangoServiceKey", randomBytes(32).toString("hex")], ["nangoEncryptionKey", "bad"], ["nangoAdminKey", ""], ["nangoAdminKey", serviceKey]]) {
    const result = helm("template", nango, { secrets: { ...secrets, [key]: value } });
    assert.ifError(result.error);
    assert.notEqual(result.status, 0);
    assert.ok(result.stderr.includes(key));
  }
});

test("the disabled and maintenance Kubernetes profiles leave Nango offline", () => {
  for (const [nango, options] of [[{ enabled: false }, {}], [{ enabled: true, existingSecret: "provider-service-credentials" }, { product: false }]]) {
    const docs = rendered(nango, options);
    const pod = podOf(docs);
    assert.equal(pod.initContainers.some(container => container.name.startsWith("nango")), false);
    assert.equal(pod.volumes.some(volume => volume.name === "nango-client"), false);
    assert.equal(docs.some(doc => doc.kind === "Service" && doc.metadata.name === release + "-nango"), false);
    assert.equal(pod.containers.some(container => container.env?.some(entry => entry.name === "ZASP_NANGO_BASE_URL")), false);
  }
});
