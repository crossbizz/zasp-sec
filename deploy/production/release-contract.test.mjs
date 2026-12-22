import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { watch } from "node:fs";
import { cp, mkdir, mkdtemp, readFile, readdir, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { load, loadAll } from "js-yaml";

import { hostedReleaseInputs, inspectContainerBuilds, renderCustomerEdgeRelease, renderRelease, validateRenderedRelease } from "./release-contract.mjs";
import { canonicalRuntimeFixture, customerEdgeReleaseFixture as edgeRelease, productionReleaseFixture as release } from "./release-fixture.mjs";
import { auditExportReleaseFixture } from "./audit-export-release-fixture.mjs";

import { goTestRuntime, requireGoTestVersion } from "./go-test-runtime.mjs";

const exec = promisify(execFile);

test("hosted GitHub App client IDs accept legacy and current formats exactly", () => {
  const releaseWithClientID = (githubClientID) => ({ ...release, connectors: { ...release.connectors, githubClientID } });
  for (const clientID of ["Iv1.1234567890abcdef", "Iv23a1B2c3D4e5F6g7H8"]) {
    assert.equal(new Map(hostedReleaseInputs(releaseWithClientID(clientID)).set).get("connectors.githubClientID"), clientID);
  }
  const malformed = [
    "Iv23.a1B2c3D4e5F6g7H8", "Iv24a1B2c3D4e5F6g7H8", "Iv23a1B2c3D4e5F6g7H-",
    "Iv23a1B2c3D4e5F6g7H", "Iv23a1B2c3D4e5F6g7H8x", "Iv23a1B2c3D4e5F6g7H8\n", ["Iv23a1B2c3D4e5F6g7H8"],
  ];
  for (const clientID of malformed) {
    assert.throws(() => hostedReleaseInputs(releaseWithClientID(clientID)), /release rejected/);
  }
});

test("T-R02 T-R04 T-R05 T-R06 hosted GitHub App and assessment inputs are opt-in and scoped to their consumers", async () => {
  const { set } = hostedReleaseInputs(release);
  const chart = new URL("../staging/product/", import.meta.url).pathname;
  const render = async (settings = {}) => {
    const values = [...set, ...Object.entries(settings)].flatMap(([key, value]) => ["--set-string", `${key}=${value.replaceAll("\\", "\\\\").replaceAll(",", "\\,")}`]);
    const { stdout } = await exec("helm", ["template", "zasp", chart, "--namespace", "agentsec", "--show-only", "templates/workloads.yaml", ...values], { maxBuffer: 4 * 1024 * 1024 });
    return loadAll(stdout).filter(Boolean);
  };
  const disabled = await render();
  const disabledAPI = envOf(one(disabled, "Deployment", "agentsec-api"));
  assert.equal(disabledAPI.ZASP_GITHUB_NANGO_APP_SLUG, undefined);
  assert.equal(disabledAPI.ZASP_GITHUB_WEBHOOK_SECRET_FILE, undefined);
  assert.equal(envOf(one(disabled, "Deployment", "agentsec-discovery-worker")).ZASP_GITHUB_ADVISORY_SNAPSHOT_FILE, undefined);

  const digest = "a".repeat(64);
  const resources = await render({
    "nango.githubAppSlug": "reviewed-discovery",
    "connectors.githubInstallationWebhookSecret": "installation-delivery-key",
    "discovery.githubAssessment.advisorySnapshotConfigMap": "approved-advisories",
    "discovery.githubAssessment.advisorySnapshotSHA256": digest,
    "discovery.githubAssessment.fingerprintKeySecret": "assessment-fingerprint",
  });
  const api = one(resources, "Deployment", "agentsec-api");
  const discovery = one(resources, "Deployment", "agentsec-discovery-worker");
  const worker = discovery.spec.template.spec;
  assert.equal(envOf(api).ZASP_GITHUB_NANGO_APP_SLUG, "reviewed-discovery");
  assert.equal(envOf(api).ZASP_GITHUB_WEBHOOK_SECRET_FILE, "/var/run/secrets/zasp-github-webhook/webhook-secret");
  assert.equal(envOf(discovery).ZASP_GITHUB_NANGO_APP_SLUG, undefined);
  assert.equal(envOf(discovery).ZASP_GITHUB_WEBHOOK_SECRET_FILE, undefined);
  assert.equal(envOf(discovery).ZASP_GITHUB_ADVISORY_SNAPSHOT_SHA256, digest);
  assert.equal(envOf(discovery).ZASP_GITHUB_ADVISORY_SNAPSHOT_FILE, "/var/run/zasp-github-assessment/advisories.json");
  assert.equal(envOf(discovery).ZASP_GITHUB_SECRET_SCANNER_FILE, "/app/betterleaks");
  assert.equal(envOf(discovery).ZASP_GITHUB_SECRET_FINGERPRINT_KEY_FILE, "/var/run/secrets/zasp-github-assessment/fingerprint-key");
  assert.deepEqual(worker.volumes.find(volume => volume.name === "github-advisory-snapshot").configMap, {
    name: "approved-advisories", items: [{ key: "advisories.json", path: "advisories.json" }],
  });
  assert.deepEqual(worker.volumes.find(volume => volume.name === "github-secret-fingerprint").secret, {
    secretName: "assessment-fingerprint", defaultMode: 288, items: [{ key: "fingerprint-key", path: "fingerprint-key" }],
  });
  assert.equal(envOf(discovery).TMPDIR, "/var/run/zasp-github-scratch");
  assert.deepEqual(worker.volumes.find(volume => volume.name === "github-repository-scratch").emptyDir, { medium: "Memory", sizeLimit: "64Mi" });
  assert.deepEqual(worker.containers[0].volumeMounts.find(mount => mount.name === "github-repository-scratch"), {
    name: "github-repository-scratch", mountPath: "/var/run/zasp-github-scratch",
  });
  assert.equal(worker.containers[0].volumeMounts.filter(mount => mount.name.startsWith("github-") && mount.readOnly).length, 2);
  assert.deepEqual(api.spec.template.spec.volumes.filter(volume => volume.name.startsWith("github-")), [{
    name: "github-installation-webhook", secret: {
      secretName: "installation-delivery-key", defaultMode: 288, items: [{ key: "webhook-secret", path: "webhook-secret" }],
    },
  }]);
  assert.equal(worker.volumes.some(volume => volume.name === "github-installation-webhook"), false);
  await assert.rejects(render({ "discovery.githubAssessment.advisorySnapshotConfigMap": "approved-advisories" }), /requires an advisory snapshot ConfigMap and its lowercase SHA-256/);
  await assert.rejects(render({ "nango.githubAppSlug": "reviewed-discovery", "discovery.githubAppID": "123457" }), /requires a canonical slug and the same GitHub App ID/);
  await assert.rejects(render({ "connectors.githubInstallationWebhookSecret": "installation-delivery-key" }), /requires nango\.githubAppSlug/);
});

test("T-P04 T-P05 hosted GitHub checks keep signing keys and callback limits scoped", async () => {
  const { set } = hostedReleaseInputs(release);
  const chart = new URL("../staging/product/", import.meta.url).pathname;
  const render = async (enabled, overrides = {}) => {
    const inputs = [...set, ...Object.entries({
      "nango.githubAppSlug": "reviewed-discovery",
      "connectors.githubInstallationWebhookSecret": "discovery-webhook-key",
      "discovery.githubAssessment.advisorySnapshotConfigMap": "approved-advisories",
      "discovery.githubAssessment.advisorySnapshotSHA256": "a".repeat(64),
      "connectors.githubChecks.readAppID": "234567",
      "connectors.githubChecks.writeAppID": "345678",
      "connectors.githubChecks.readKeyReference": "ref:github/checks/read-key-fixture",
      "connectors.githubChecks.writeKeyReference": "ref:github/checks/write-key-fixture",
      "connectors.githubChecks.webhookSecret": "pr-webhook-key",
      ...overrides,
    })].flatMap(([key, value]) => ["--set-string", `${key}=${value.replaceAll("\\", "\\\\").replaceAll(",", "\\,")}`]);
    const { stdout } = await exec("helm", ["template", "zasp", chart, "--namespace", "agentsec", "--show-only", "templates/workloads.yaml", "--show-only", "templates/ingress.yaml", "--set", `connectors.githubChecks.enabled=${enabled}`, ...inputs], { maxBuffer: 4 * 1024 * 1024 });
    return loadAll(stdout).filter(Boolean);
  };
  const disabled = await render(false);
  assert.equal(disabled.some(({ metadata }) => metadata.name === "zasp-github-pull-request"), false);
  assert.equal(envOf(one(disabled, "Deployment", "agentsec-api")).ZASP_GITHUB_CHECKS_READ_APP_ID, undefined);
  const enabled = await render(true);
  const api = one(enabled, "Deployment", "agentsec-api");
  const discovery = one(enabled, "Deployment", "agentsec-discovery-worker");
  assert.equal(envOf(api).ZASP_GITHUB_CHECKS_READ_APP_ID, "234567");
  assert.equal(envOf(api).ZASP_GITHUB_CHECKS_WEBHOOK_SECRET_FILE, "/var/run/secrets/zasp-github-pull-request/webhook-secret");
  assert.equal(envOf(api).ZASP_GITHUB_CHECKS_READ_KEY_REFERENCE, undefined);
  assert.equal(envOf(api).ZASP_GITHUB_CHECKS_WRITE_KEY_REFERENCE, undefined);
  assert.equal(envOf(discovery).ZASP_GITHUB_CHECKS_WEBHOOK_SECRET_FILE, undefined);
  assert.equal(envOf(discovery).ZASP_GITHUB_CHECKS_READ_KEY_REFERENCE, "ref:github/checks/read-key-fixture");
  assert.equal(envOf(discovery).ZASP_GITHUB_CHECKS_WRITE_KEY_REFERENCE, "ref:github/checks/write-key-fixture");
  assert.equal(envOf(discovery).ZASP_GITHUB_CHECKS_WRITE_APP_ID, "345678");
  assert.equal(discovery.spec.template.spec.volumes.some(volume => volume.name === "github-pull-request-webhook"), false);
  assert.deepEqual(api.spec.template.spec.volumes.find(volume => volume.name === "github-pull-request-webhook").secret, {
    secretName: "pr-webhook-key", defaultMode: 288, items: [{ key: "webhook-secret", path: "webhook-secret" }],
  });
  const ingress = one(enabled, "Ingress", "zasp-github-pull-request");
  assert.equal(ingress.metadata.annotations["nginx.ingress.kubernetes.io/proxy-body-size"], "256k");
  assert.deepEqual(ingress.spec.rules[0].http.paths.map(({ path, pathType }) => [path, pathType]), [["/api/v1/webhooks/github-pull-request", "Exact"]]);
  assert.equal(one(enabled, "Ingress", "zasp-product").metadata.annotations["nginx.ingress.kubernetes.io/proxy-body-size"], "16k");
  await assert.rejects(render(true, { "connectors.githubChecks.webhookSecret": "discovery-webhook-key" }), /separate PR webhook Secret/);
  await assert.rejects(render(true, { "connectors.githubChecks.writeKeyReference": "ref:github/discovery-key-fixture" }), /key references must be scoped/);
});

test("hosted releases default to Supabase without Neon recovery settings", async () => {
  const { database, recovery, ...defaults } = release;
  const baseline = canonicalRuntimeFixture();
  const defaultInputs = hostedReleaseInputs(defaults, baseline);
  assert.equal(new Map(defaultInputs.set).get("database.provider"), "supabase");
  assert.equal(defaultInputs.recoveryEnabled, false);
  assert.ok(defaultInputs.set.every(([key]) => !key.startsWith("recovery.")));

  const caSecretName = "product-database-ca";
  const resources = await renderRelease({ ...defaults, database: { caSecretName } }, baseline);
  assert.ok(resources.every(({ metadata }) => !/^(agentsec|zasp)-recovery-/.test(metadata.name)));
  for (const resource of [one(resources, "Job", "agentsec-schema-v61"), one(resources, "Deployment", "agentsec-api")]) {
    assert.equal(envOf(resource).DATABASE_PROVIDER, "supabase");
    assert.equal(envOf(resource).PGSSLROOTCERT, "/var/run/secrets/zasp-database/ca.crt");
    const { volumes, containers } = resource.spec.template.spec;
    assert.deepEqual(volumes.find(({ name }) => name === "database-ca")?.secret, { secretName: caSecretName, items: [{ key: "ca.crt", path: "ca.crt" }] });
    assert.deepEqual(containers[0].volumeMounts.find(({ name }) => name === "database-ca"), { name: "database-ca", mountPath: "/var/run/secrets/zasp-database", readOnly: true });
  }

  const postgres = hostedReleaseInputs({ ...defaults, database: { provider: "postgres", egressCIDR: "10.80.0.6/32" }, recovery: { canaryEnabled: false } });
  assert.equal(new Map(postgres.set).get("database.provider"), "postgres");
  assert.equal(new Map(postgres.set).get("network.postgresCIDR"), "10.80.0.6/32");
  assert.equal(postgres.recoveryEnabled, false);

  assert.equal(hostedReleaseInputs({ ...defaults, database, recovery }).recoveryEnabled, true);
  assert.throws(() => hostedReleaseInputs({ ...defaults, recovery }), /requires database\.provider=neon/);
  assert.throws(() => hostedReleaseInputs({ ...defaults, database: { provider: "postgres" }, recovery }), /requires database\.provider=neon/);
  assert.throws(() => hostedReleaseInputs(defaults), /requires the baseline authorizationTemporal profile/);
  assert.throws(() => hostedReleaseInputs({ ...defaults, database: { caSecretName: "invalid/secret" } }, baseline), /release rejected/);
});

test("release removes its owned export values after Helm success or refusal", async () => {
  for (const mode of ["success", "failure"]) {
    const directory = await mkdtemp(path.join(tmpdir(), "zasp-export-release-cleanup-"));
    const observed = new Set();
    const watcher = watch(directory, (_event, name) => {
      if (String(name).startsWith("zasp-audit-export-values-")) observed.add(String(name));
    });
    try {
      const source = `
        import { renderRelease } from ${JSON.stringify(new URL("./release-contract.mjs", import.meta.url).href)};
        import { productionReleaseFixture as release } from ${JSON.stringify(new URL("./release-fixture.mjs", import.meta.url).href)};
        import { auditExportReleaseFixture } from ${JSON.stringify(new URL("./audit-export-release-fixture.mjs", import.meta.url).href)};
        const config = auditExportReleaseFixture();
        const expectFailure = process.argv[1] === "failure";
        // This conflict is validated by the actual chart against its connector role.
        if (expectFailure) config.readerRoleArn = release.connectors.roleArn;
        let failed = false;
        try { await renderRelease(release, {schemaVersion:52, sessionSearchPhase:"precision-intake", auditExports:config}); }
        catch (error) { if (error.message !== "release rejected") throw error; failed = true; }
        if (failed !== expectFailure) throw new Error("unexpected render outcome");
      `;
      await exec(process.execPath, ["--input-type=module", "-e", source, mode], { env: { ...process.env, TMPDIR: directory }, timeout: 30000 });
      assert.equal(observed.size, 1, "render must have created its owned values directory");
      assert.deepEqual(await readdir(directory), [], "render left an export values file behind");
    } finally {
      watcher.close();
      await rm(directory, { recursive: true, force: true });
    }
  }
});

test("release owns its export configuration while Helm runs", async () => {
  const exports = auditExportReleaseFixture();
  const expected = structuredClone(exports);
  const pending = renderRelease(release, { schemaVersion: 52, sessionSearchPhase: "precision-consumers", auditExports: exports });
  exports.readerRoleArn = exports.writerRoleArn;
  exports.policies[1].maximum_inflight = 99;
  const resources = await pending;
  assert.equal(envOf(one(resources, "Deployment", "agentsec-api")).ZASP_AUDIT_EXPORT_READER_ROLE_ARN, expected.readerRoleArn);
  assert.equal(envOf(one(resources, "Job", "agentsec-schema-v52")).ZASP_AUDIT_EXPORT_MAXIMUM_INFLIGHT, "3");
});

test("release refuses export activation outside its approved schema and phase", async () => {
  for (const options of [
    { schemaVersion: 51, sessionSearchPhase: "precision-intake" },
    { schemaVersion: 52, sessionSearchPhase: "compatibility" },
  ]) await assert.rejects(renderRelease(release, { ...options, auditExports: auditExportReleaseFixture() }), /release rejected/);
  const exports = auditExportReleaseFixture();
  exports.cursorSigningKey = "must-not-enter-a-values-file";
  await assert.rejects(renderRelease(release, { schemaVersion: 52, sessionSearchPhase: "precision-intake", auditExports: exports }), /release rejected/);
});

test("full release renders export API workers and selected migration policy together", async () => {
  const exports = auditExportReleaseFixture();
  const resources = await renderRelease(release, { schemaVersion: 52, sessionSearchPhase: "precision-intake", auditExports: exports });
  const api = one(resources, "Deployment", "agentsec-api");
  assert.deepEqual(JSON.parse(envOf(api).ZASP_AUDIT_EXPORT_POLICIES_JSON), exports.policies);
  assert.equal(envOf(api).ZASP_AUDIT_EXPORT_READER_ROLE_ARN, exports.readerRoleArn);
  assert.match(api.spec.template.spec.containers[0].args[0], /ZASP_AUDIT_EXPORT_CURSOR_SIGNING_KEY/);
  const migration = one(resources, "Job", "agentsec-schema-v52");
  assert.equal(envOf(migration).ZASP_AUDIT_EXPORT_POLICY_ID, exports.currentPolicyID);
  assert.equal(envOf(migration).ZASP_AUDIT_EXPORT_EXPECTED_CURRENT_POLICY_ID, exports.expectedCurrentPolicyID);
  assert.equal(envOf(migration).ZASP_AUDIT_EXPORT_MAXIMUM_INFLIGHT, "3");
  assert.equal(envOf(one(resources, "Deployment", "zasp-audit-export-worker")).ZASP_WORKER_MODE, "audit-export");
  assert.equal(envOf(one(resources, "Deployment", "zasp-audit-export-outbox")).ZASP_WORKER_MODE, "audit-export-outbox");
  assert.doesNotThrow(() => validateRenderedRelease(resources, "123456789012", 52, "precision-intake", exports));
  for (const mutate of [
    r => { one(r, "Deployment", "agentsec-api").spec.template.spec.containers[0].env.push({ name: "ZASP_AUDIT_EXPORT_READER_ROLE_ARN", value: exports.writerRoleArn }); },
    r => { one(r, "Job", "agentsec-schema-v52").spec.template.spec.containers[0].args = ["/bin/true"]; },
    r => { one(r, "Deployment", "zasp-audit-export-outbox").spec.template.spec.containers[0].env.push({ name: "ZASP_AUDIT_EXPORT_POLICIES_JSON", value: JSON.stringify(exports.policies) }); },
    r => { one(r, "Deployment", "web").spec.template.spec.containers[0].env = [{ name: "ZASP_AUDIT_EXPORT_CURSOR_SIGNING_KEY", value: "leak" }]; },
  ]) {
    const drift = structuredClone(resources); mutate(drift);
    assert.throws(() => validateRenderedRelease(drift, "123456789012", 52, "precision-intake", exports), /release rejected/);
  }
});

test("routing release requires the dual-version correlation worker", async () => {
  const resources = await renderRelease(release);
  const worker = one(resources, "Deployment", "agentsec-runtime-correlation");
  assert.equal(envOf(worker).ZASP_RUNTIME_STAGE_VERSION, "runtime-correlation-v2");
  assert.equal(envOf(worker).ZASP_DATABASE_AUTHORITY, "zasp_runtime_correlation_worker");
  assert.equal(one(resources, "Deployment", "agentsec-api").spec.template.metadata.annotations["zasp.io/schema-version"], "49");
  assert.ok(one(resources, "Job", "agentsec-schema-v49"));
  assert.doesNotThrow(() => validateRenderedRelease(resources, "123456789012"));
  for (const version of ["runtime-correlation-v1", "runtime-correlation-v3", ""]) {
    const drift = structuredClone(resources);
    const container = one(drift, "Deployment", "agentsec-runtime-correlation").spec.template.spec.containers[0];
    container.env.find(({ name }) => name === "ZASP_RUNTIME_STAGE_VERSION").value = version;
    assert.throws(() => validateRenderedRelease(drift, "123456789012"), /release rejected/);
  }
  for (const mutate of [
    container => { container.env = container.env.filter(({ name }) => name !== "ZASP_RUNTIME_STAGE_VERSION"); },
    container => { container.env.push({ name: "ZASP_RUNTIME_STAGE_VERSION", value: "runtime-correlation-v1" }); },
    container => { container.env.find(({ name }) => name === "ZASP_RUNTIME_STAGE_VERSION").valueFrom = { secretKeyRef: { name: "override", key: "version" } }; },
  ]) {
    const drift = structuredClone(resources);
    mutate(one(drift, "Deployment", "agentsec-runtime-correlation").spec.template.spec.containers[0]);
    assert.throws(() => validateRenderedRelease(drift, "123456789012"), /release rejected/);
  }
});

test("sandbox compatibility staging explicitly pins49 before future activation", async () => {
  const resources = await renderRelease(release, { schemaVersion: 49 });
  const migration = one(resources, "Job", "agentsec-schema-v49");
  assert.match(migration.spec.template.spec.containers[0].args[0], /agentsec-migrate up-to-49$/);
  assert.doesNotThrow(() => validateRenderedRelease(resources, "123456789012", 49));
  for (const command of ["up", "up-to-48", "up-to-50"]) {
    const drift = structuredClone(resources);
    one(drift, "Job", "agentsec-schema-v49").spec.template.spec.containers[0].args[0] = migration.spec.template.spec.containers[0].args[0].replace("up-to-49", command);
    assert.throws(() => validateRenderedRelease(drift, "123456789012", 49), /release rejected/);
  }
});

test("compatibility staging explicitly pins48 without activating routing", async () => {
  const resources = await renderRelease(release, { schemaVersion: 48 });
  const migration = one(resources, "Job", "agentsec-schema-v48");
  assert.match(migration.spec.template.spec.containers[0].args[0], /agentsec-migrate up-to-48$/);
  assert.equal(one(resources,"Deployment","agentsec-api").spec.template.metadata.annotations["zasp.io/schema-version"], "48");
  assert.equal(envOf(one(resources,"Deployment","agentsec-runtime-correlation")).ZASP_RUNTIME_STAGE_VERSION, "runtime-correlation-v2");
  assert.doesNotThrow(() => validateRenderedRelease(resources,"123456789012",48));
  assert.throws(() => validateRenderedRelease(resources,"123456789012"), /release rejected/);
  for (const mutate of [
    drift => { one(drift,"Job","agentsec-schema-v48").spec.template.spec.containers[0].args[0] = migration.spec.template.spec.containers[0].args[0].replace("up-to-48","up"); },
    drift => { one(drift,"Job","agentsec-schema-v48").spec.template.spec.containers[0].command = ["/bin/true"]; },
    drift => { one(drift,"Job","agentsec-schema-v48").spec.template.spec.containers.push(structuredClone(migration.spec.template.spec.containers[0])); },
    drift => { one(drift,"Deployment","agentsec-api").spec.template.metadata.annotations["zasp.io/schema-version"] = "49"; },
    drift => { one(drift,"Deployment","agentsec-api").spec.template.spec.containers[0].env.push({ name:"ZASP_EXPECTED_SCHEMA_VERSION", value:"49" }); },
  ]) {
    const drift=structuredClone(resources); mutate(drift);
    assert.throws(() => validateRenderedRelease(drift,"123456789012",48), /release rejected/);
  }
  for (const options of [{ schemaVersion:47 },{ schemaVersion:50 },{ schemaVersion:"48" },{ schemaVersion:48, extra:true },null]) await assert.rejects(renderRelease(release,options),/release rejected/);
});

test("production CI runs sensor lineage and authenticated replay regressions", async () => {
  const workflow = load(await readFile(new URL("../../.github/workflows/runnable-ui-acceptance.yml", import.meta.url), "utf8"));
  const step = workflow.jobs.verify.steps.find(({ name }) => name === "Verify sensor lineage and authenticated replay");
  assert.ok(step, "sensor runtime and acceptance tests must run at every push");
  assert.ok(step.run.includes("go test -C services/sensor-agent -race -count=1 ./..."));
  assert.ok(step.run.includes("TestRuntimeAcceptance"));
  assert.ok(step.run.includes("TestProductionRuntimeIngestHTTPPersistsTransactionalOutboxBeforeAcceptance"));
  assert.ok(step.run.includes('test -x "$(pg_config --bindir)/initdb"'));
  assert.ok(step.run.includes('export PATH="$(pg_config --bindir):$PATH"'));
  const fixtureIndex = workflow.jobs.verify.steps.findIndex(({ name }) => name === "Install PostgreSQL 18 reference fixture tools");
  const uiIndex = workflow.jobs.verify.steps.findIndex(({ name }) => name === "Verify runnable UI");
  assert.ok(fixtureIndex >= 0 && fixtureIndex < uiIndex, "all PostgreSQL test steps need the fixture binaries on PATH");
  const fixtureSetup = workflow.jobs.verify.steps[fixtureIndex].run;
  assert.equal(workflow.jobs.verify["runs-on"], "ubuntu-24.04");
  assert.ok(fixtureSetup.includes("postgresql-18 postgresql-client-18"));
  assert.ok(fixtureSetup.includes("fixture_pg_bin=/usr/lib/postgresql/18/bin"));
  assert.ok(fixtureSetup.includes("for fixture_tool in initdb postgres pg_isready pg_ctl pg_config"));
  assert.ok(fixtureSetup.includes('"postgres (PostgreSQL) 18."*) ;;'));
  assert.ok(fixtureSetup.includes('test -x "$fixture_pg_bin/$fixture_tool"'));
  assert.ok(fixtureSetup.includes('printf \'%s\\n\' "$fixture_pg_bin" >> "$GITHUB_PATH"'));
});

test("customer edge selects precise source only explicitly", async () => {
  for (const profile of ["tetragon-local-stream-v2", "tetragon-local-stream-v3"]) {
    const resources = await renderCustomerEdgeRelease(edgeRelease, { sourceProfile: profile });
    const producer = one(resources, "DaemonSet", "sensor-agent").spec.template.spec.containers.find(c => c.name === "lineage-producer");
    assert.deepEqual(producer.env.filter(e => e.name === "ZASP_LINEAGE_SOURCE_PROFILE"), [{ name: "ZASP_LINEAGE_SOURCE_PROFILE", value: profile }]);
  }
  for (const options of [null, 1, { sourceProfile: "" }, { sourceProfile: "tetragon-local-stream-v4" }, { sourceProfile: " tetragon-local-stream-v3" }, { sourceProfile: "tetragon-local-stream-v3", extra: true }]) await assert.rejects(renderCustomerEdgeRelease(edgeRelease, options), /edge release rejected/);
});

test("customer edge isolates lineage producer, consumer and layout initialization", async () => {
  const resources = await renderCustomerEdgeRelease(edgeRelease);
  const pod = one(resources, "DaemonSet", "sensor-agent").spec.template.spec;
  assert.equal(pod.automountServiceAccountToken, false);
  const consumer = pod.containers.find(({ name }) => name === "sensor-agent");
  const producer = pod.containers.find(({ name }) => name === "lineage-producer");
  assert.ok(producer);
  const env = container => Object.fromEntries(container.env.filter(item => item.value !== undefined).map(item => [item.name, item.value]));
  assert.equal(env(consumer).ZASP_SENSOR_ROLE, "lineage-consumer");
  assert.equal(env(producer).ZASP_SENSOR_ROLE, "lineage-producer");
  assert.equal(env(producer).ZASP_LINEAGE_SOURCE_PROFILE, "tetragon-local-stream-v2");
  assert.equal(env(producer).ZASP_TETRAGON_SOCKET, "/var/run/tetragon/tetragon.sock");
  assert.equal(env(producer).ZASP_SENSOR_TOKEN_FILE, undefined);
  assert.equal(env(consumer).ZASP_TETRAGON_LOG_FILE, undefined);
  assert.equal(env(consumer).ZASP_SENSOR_CURSOR_FILE, undefined);
  assert.equal(producer.securityContext.runAsUser, 0);
  assert.equal(producer.securityContext.runAsGroup, 65532);
  assert.deepEqual(producer.securityContext.capabilities, { drop: ["ALL"] });
  assert.equal(consumer.securityContext.runAsUser, 65532);
  assert.equal(producer.volumeMounts.some(({ name }) => ["token", "token-source"].includes(name)), false);
  assert.equal(consumer.volumeMounts.some(({ name }) => name === "tetragon-socket"), false);
  assert.deepEqual(producer.volumeMounts.find(({ name }) => name === "tetragon-socket"), {
    name: "tetragon-socket", mountPath: "/var/run/tetragon", readOnly: true,
  });
  assert.ok(producer.volumeMounts.some(m => m.subPath === "producer" && !m.readOnly));
  assert.ok(producer.volumeMounts.some(m => m.subPath === "acks" && m.readOnly));
  assert.ok(consumer.volumeMounts.some(m => m.subPath === "producer" && m.readOnly));
  assert.ok(consumer.volumeMounts.some(m => m.subPath === "acks" && !m.readOnly));
  assert.ok(consumer.volumeMounts.some(m => m.subPath === "consumer" && !m.readOnly));
  const layout = pod.initContainers.find(({ name }) => name === "initialize-lineage-layout");
  assert.ok(layout);
  assert.equal(env(layout).ZASP_SENSOR_ROLE, "lineage-layout");
  assert.deepEqual(layout.securityContext.capabilities, { drop: ["ALL"], add: ["CHOWN", "DAC_READ_SEARCH"] });
  assert.deepEqual(layout.volumeMounts.map(m => m.name), ["state"]);
  assert.equal(pod.initContainers.some(c => c.volumeMounts.some(m => m.name === "kubernetes-authority")), false);
  const socket = pod.volumes.find(({ name }) => name === "tetragon-socket");
  assert.deepEqual(socket.hostPath, { path: "/var/run/tetragon", type: "DirectoryOrCreate" });
  assert.equal(pod.volumes.find(({ name }) => name === "state").hostPath.path, "/var/lib/zasp-sensor-lineage");
  assert.deepEqual(one(resources, "ClusterRole", "sensor-lineage-identity").rules, [
    { apiGroups: [""], resources: ["nodes"], verbs: ["get"] },
    { apiGroups: [""], resources: ["namespaces"], resourceNames: ["kube-system"], verbs: ["get"] },
  ]);
});

test("session query API IAM grants only fixed read endpoints", async () => {
  const terraform = await readFile(new URL("../staging/main.tf", import.meta.url), "utf8");
  const policy = terraform.match(/resource "aws_iam_role_policy" "api_connectors" \{[\s\S]*?(?=\nresource |$)/)?.[0] ?? "";
  const paths = [...policy.matchAll(/\/zasp-runtime-sessions-v1\/([^"\s]+)/g)].map(match => match[1]).sort();
  assert.deepEqual(paths, ["_doc/_zasp_session_schema_v1", "_mapping", "_search"]);
  assert.doesNotMatch(policy, /ESHttpPut|ESHttpDelete|ESHttpPatch|sessions-v1\/\*/);
});

test("runtime session search bootstrap and worker IAM have separate fixed paths", async () => {
  const terraform = await readFile(new URL("../staging/main.tf", import.meta.url), "utf8");
  const block = (name) => terraform.match(new RegExp(`resource "aws_iam_role_policy" "${name}" \\{[\\s\\S]*?(?=\\nresource |$)`))?.[0] ?? "";
  const init = block("projection_search_init");
  assert.match(block("runtime"), /Action\s*=\s*compact\(\["s3:GetObject", "s3:GetObjectVersion", each\.key == "archive" \? null : "s3:PutObject"\]\)/);
  for (const index of ["zasp-inventory-v1", "zasp-runtime-events-v1", "zasp-runtime-sessions-v1"]) {
    assert.ok(init.includes(`/${index}/_mapping`), `${index} mapping read`);
    assert.ok(init.includes(`/${index}"`), `${index} create`);
  }
  assert.ok(init.includes("/zasp-runtime-sessions-v1/_doc/_zasp_session_schema_v1"));
  assert.doesNotMatch(init, /es:ESHttpPost|es:ESHttpDelete|_bulk|_mget|_refresh|_search"/);
  const sessionBlocks = [...block("runtime").matchAll(/each\.key == "index" \? jsonencode\(\{[\s\S]*?\}\) : null/g)].map(match=>match[0]).filter(value=>value.includes("zasp-runtime-sessions-v1"));
  assert.equal(sessionBlocks.length, 2);
  const get = sessionBlocks.find(value=>value.includes('["es:ESHttpGet"]'));
  const post = sessionBlocks.find(value=>value.includes('["es:ESHttpPost"]'));
  assert.ok(get && post);
  for (const path of ["_mapping", "_doc/_zasp_session_schema_v1"]) assert.ok(get.includes(`/zasp-runtime-sessions-v1/${path}`));
  for (const path of ["_bulk", "_mget", "_refresh"]) assert.ok(post.includes(`/zasp-runtime-sessions-v1/${path}`));
  for (const statement of sessionBlocks) assert.doesNotMatch(statement, /ESHttpPut|ESHttpDelete|sessions-v1\/\*|sessions-v1"/);
  const source = await readFile(new URL("../../services/platform/agentsec-worker/projection_init.go", import.meta.url), "utf8");
  assert.match(source, /initializeProductionSearchSchemas\(bounded, driver, raw, sessions\)/);
});

test("Attack Lab release requires a separate same-account test role", async () => {
  for (const runnerTestRoleArn of [undefined, release.attackLab.controllerRoleArn, release.discovery.roleArn, "arn:aws:iam::210987654321:role/zasp-production-attack-lab-runner-test"]) {
    const attackLab = { ...release.attackLab, runnerTestRoleArn };
    if (runnerTestRoleArn === undefined) delete attackLab.runnerTestRoleArn;
    await assert.rejects(renderRelease({ ...release, attackLab }), /release rejected/);
  }
});

test("Attack Lab test IAM identity trusts only its run service account and denies cloud permissions", async () => {
  const terraform = await readFile(new URL("../staging/main.tf", import.meta.url), "utf8");
  const block = (kind, name) => terraform.match(new RegExp(`resource "${kind}" "${name}" \\{[\\s\\S]*?(?=\\nresource |$)`))?.[0] ?? "";
  const role = block("aws_iam_role", "attack_lab_runner_test");
  assert.match(role, /name\s*=\s*"\$\{var\.cluster_name\}-attack-lab-runner-test"/);
  assert.match(role, /permissions_boundary\s*=\s*aws_iam_policy\.attack_lab_runner_test_boundary\.arn/);
  assert.match(role, /Federated = aws_iam_openid_connect_provider\.eks\.arn/);
  assert.match(role, /Action = "sts:AssumeRoleWithWebIdentity"/);
  assert.match(role, /StringEquals[\s\S]*:aud" = "sts\.amazonaws\.com"[\s\S]*:sub" = "system:serviceaccount:zasp-attack-lab:agentsec-attack-lab-runner"/);
  assert.doesNotMatch(role, /StringLike|AssumeRole"|Principal\s*=\s*"\*"|discovery-worker|attack-lab-controller/);
  const boundary = block("aws_iam_policy", "attack_lab_runner_test_boundary");
  assert.match(boundary, /Effect = "Deny", Action = "\*", Resource = "\*"/);
  assert.doesNotMatch(boundary, /Allow/);
  const policy = block("aws_iam_role_policy", "attack_lab_runner_test");
  assert.match(policy, /role\s*=\s*aws_iam_role\.attack_lab_runner_test\.id/);
  assert.match(policy, /policy\s*=\s*aws_iam_policy\.attack_lab_runner_test_boundary\.policy/);
});

test("Attack Lab routes image pulls through its own bucket-restricted S3 endpoint", async () => {
  const terraform = await readFile(new URL("../staging/main.tf", import.meta.url), "utf8");
  const block = (kind, name) => terraform.match(new RegExp(`resource "${kind}" "${name}" \\{[\\s\\S]*?(?=\\nresource |$)`))?.[0] ?? "";
  const subnet = block("aws_subnet", "attack_lab");
  assert.match(subnet, /cidr_block\s*=\s*local\.attack_lab_subnet_cidrs\[count.index\]/);
  assert.match(subnet, /map_public_ip_on_launch\s*=\s*false/);
  assert.match(subnet, /precondition/);
  const association = block("aws_route_table_association", "attack_lab");
  assert.match(association, /subnet_id\s*=\s*aws_subnet\.attack_lab\[count.index\]\.id/);
  assert.match(association, /route_table_id\s*=\s*aws_route_table\.attack_lab\.id/);
  assert.match(block("aws_eks_fargate_profile", "attack_lab"), /subnet_ids\s*=\s*aws_subnet\.attack_lab\[\*\]\.id/);
  const endpoint = block("aws_vpc_endpoint", "attack_lab_s3");
  assert.match(endpoint, /route_table_ids\s*=\s*\[aws_route_table\.attack_lab\.id\]/);
  assert.match(endpoint, /policy\s*=\s*jsonencode\(local\.attack_lab_network\.image_layer_policy\)/);
  assert.match(block("aws_vpc_endpoint", "s3"), /route_table_ids\s*=\s*\[aws_vpc\.staging\.main_route_table_id\]/);
  assert.match(block("aws_vpc_security_group_egress_rule", "attack_lab_runner_s3"), /prefix_list_id\s*=\s*aws_vpc_endpoint\.attack_lab_s3\.prefix_list_id/);
});

test("Attack Lab security group consumes the executable bounded egress contract", async () => {
  const terraform = await readFile(new URL("../staging/main.tf", import.meta.url), "utf8");
  const contract = JSON.parse(await readFile(new URL("../staging/attack-lab-egress-contract.json", import.meta.url), "utf8"));
  assert.deepEqual(contract.rules, {
    proxy: { protocol: "tcp", port: 8443 }, ecr: { protocol: "tcp", port: 443 },
    s3: { protocol: "tcp", port: 443 }, control_plane: { protocol: "tcp", port: 443 },
    dns_udp: { protocol: "udp", port: 53 }, dns_tcp: { protocol: "tcp", port: 53 },
  });
  assert.deepEqual(contract.image_layer_policy, { Version: "2012-10-17", Statement: [{
    Sid: "ImageLayersOnly", Effect: "Allow", Principal: "*", Action: "s3:GetObject",
    Resource: "arn:${partition}:s3:::prod-${region}-starport-layer-bucket/*",
  }] });
  const groups = [...terraform.matchAll(/resource "aws_vpc_security_group_egress_rule" "attack_lab_runner_([^"]+)" \{([\s\S]*?)(?=\nresource |$)/g)];
  assert.deepEqual(groups.map(([, name]) => name).sort(), Object.keys(contract.rules).sort());
  const destinations = {
    proxy: "aws_security_group.attack_lab_proxy.id", ecr: "aws_security_group.attack_lab_ecr_endpoints.id",
    s3: "aws_vpc_endpoint.attack_lab_s3.prefix_list_id",
    control_plane: "aws_eks_cluster.staging.vpc_config[0].cluster_security_group_id",
    dns_udp: "aws_eks_cluster.staging.vpc_config[0].cluster_security_group_id",
    dns_tcp: "aws_eks_cluster.staging.vpc_config[0].cluster_security_group_id",
  };
  for (const [, name, body] of groups) {
    assert.match(body, new RegExp(`ip_protocol\\s*=\\s*local\\.attack_lab_network\\.rules\\.${name}\\.protocol`));
    for (const key of ["from_port", "to_port"]) assert.match(body, new RegExp(`${key}\\s*=\\s*local\\.attack_lab_network\\.rules\\.${name}\\.port`));
    assert.doesNotMatch(body, /cidr_ipv[46]/);
    const targetKey = name === "s3" ? "prefix_list_id" : "referenced_security_group_id";
    assert.equal(body.match(new RegExp(`${targetKey}\\s*=\\s*([^\\n]+)`))?.[1].trim(), destinations[name]);
  }
  const allEgress = [...terraform.matchAll(/resource "aws_vpc_security_group_egress_rule" "([^"]+)" \{([\s\S]*?)(?=\nresource |$)/g)].filter(([, , body]) => /security_group_id\s*=\s*aws_security_group\.attack_lab\.id\s/.test(body));
  assert.equal(allEgress.length, 6, "no alternate runner egress rules");
  const runnerGroup = terraform.match(/resource "aws_security_group" "attack_lab" \{([\s\S]*?)(?=\nresource |$)/)?.[1] ?? "";
  assert.doesNotMatch(runnerGroup, /egress\s*\{/);
  for (const [, body] of terraform.matchAll(/resource "aws_security_group_rule" "[^"]+" \{([\s\S]*?)(?=\nresource |$)/g)) assert.doesNotMatch(body, /aws_security_group\.attack_lab\.id/);
});

test("production container builds are exact, non-root, health-bound, and secret-free", async () => {
  const builds = await inspectContainerBuilds();
  assert.deepEqual(builds.map(({ name, user, port }) => ({ name, user, port })), [
    { name: "web", user: "65532:65532", port: 3000 },
    { name: "agentsec-api", user: "65532:65532", port: 8080 },
    { name: "agentsec-worker", user: "65532:65532", port: 8081 },
    { name: "attack-lab-runner", user: "65532:65532", port: null },
    { name: "red-team-worker", user: "1000:1000", port: 8081 },
    { name: "event-ingest", user: "65532:65532", port: 8081 },
    { name: "gateway-control", user: "65532:65532", port: 8081 },
    { name: "runtime-gateway", user: "65532:65532", port: 8081 },
    { name: "sensor-agent", user: "65532:65532", port: 8081 },
  ]);
  for (const build of builds) {
    assert.equal(build.readOnlyCompatible, true);
    assert.equal(build.containsSecret, false);
    if (build.name === "attack-lab-runner") assert.equal(build.healthcheck, "");
    else assert.match(build.healthcheck, /127\.0\.0\.1/);
    assert.equal(build.digestPinned, true);
  }
  const webDockerfile = await readFile(new URL("./web.Dockerfile", import.meta.url), "utf8");
  assert.doesNotMatch(webDockerfile, /(?:ARG|ENV)\s+.*(?:SECRET|TOKEN|PASSWORD|DSN)/i);
  assert.match(webDockerfile, /\/src\/dist\/standalone/);
  assert.doesNotMatch(webDockerfile, /\/src\/node_modules/);
  assert.match(await readFile(new URL("../../next.config.ts", import.meta.url), "utf8"), /output:\s*["']standalone["']/);
});

test("customer edge renders database-free gateway, multi-node sensor, and pinned Tetragon", async () => {
  const resources = await renderCustomerEdgeRelease(edgeRelease);
  const deployment = one(resources, "Deployment", "runtime-gateway");
  const pod = deployment.spec.template.spec;
  const container = pod.containers[0];
  assert.equal(container.image, edgeRelease.image);
  assert.equal(pod.serviceAccountName, "runtime-gateway");
  assert.equal(pod.automountServiceAccountToken, false);
  assert.equal(pod.securityContext.fsGroupChangePolicy, "OnRootMismatch");
  assert.equal(container.securityContext.readOnlyRootFilesystem, true);
  assert.deepEqual(envOf(deployment), {
    ZASP_GATEWAY_CONTROL_BASE_URL: edgeRelease.controlPlaneURL,
    ZASP_GATEWAY_ORGANIZATION_ID: edgeRelease.organizationID,
    ZASP_GATEWAY_WORKSPACE_ID: edgeRelease.workspaceID,
    ZASP_GATEWAY_ENVIRONMENT_ID: edgeRelease.environmentID,
    ZASP_GATEWAY_DEVICE_ID: edgeRelease.deviceID,
    ZASP_GATEWAY_CREDENTIAL_ID: edgeRelease.credentialID,
    ZASP_GATEWAY_PRIVATE_KEY_FILE: "/var/run/secrets/zasp-config/credential.json",
    ZASP_GATEWAY_POLICY_KEYS_FILE: "/var/run/secrets/zasp-config/policy-keys.json",
    ZASP_GATEWAY_POLICY_CACHE_FILE: "/var/lib/zasp/policy/cache.json",
    ZASP_GATEWAY_EVIDENCE_STORE_DIRECTORY: "/var/lib/zasp/policy/evidence",
    ZASP_GATEWAY_EVIDENCE_MAX_BYTES: "8589934592",
    ZASP_GATEWAY_PROXY_UPSTREAM_URL: edgeRelease.proxyUpstreamURL,
    ZASP_GATEWAY_PROXY_ALLOWED_CIDRS: edgeRelease.proxyAllowedCIDRs.join(","),
    ZASP_GATEWAY_PROXY_CLIENT_TOKEN_FILE: "/var/run/secrets/zasp-config/proxy-token",
    ZASP_GATEWAY_BOOTSTRAP_FAILURE_MODE: "closed", ZASP_GATEWAY_MAX_REQUEST_BYTES: "65536",
    ZASP_GATEWAY_MAX_PENDING_EVENTS: "1024", ZASP_GATEWAY_OPERATION_TIMEOUT: "10s",
    ZASP_GATEWAY_SYNC_INTERVAL: "30s", ZASP_GATEWAY_SHUTDOWN_TIMEOUT: "15s",
  });
  assert.doesNotMatch(JSON.stringify(deployment), /ZASP_(?:POSTGRES|DATABASE)|postgres|DATABASE_URL/);
  assert.deepEqual(pod.volumes.find(({ name }) => name === "credential-source").secret, { defaultMode: 288, secretName: edgeRelease.credentialSecretName });
  assert.deepEqual(pod.volumes.find(({ name }) => name === "policy-keys-source").secret, { defaultMode: 288, secretName: edgeRelease.policyKeysSecretName });
  assert.deepEqual(pod.volumes.find(({ name }) => name === "proxy-token-source").secret, { defaultMode: 288, secretName: edgeRelease.proxyClientTokenSecretName });
  assert.match(pod.initContainers[0].args[0], /cp \/source\/credential\/credential\.json \/config\/credential\.json/);
  assert.match(pod.initContainers[0].args[0], /chmod 600 \/config\/credential\.json \/config\/policy-keys\.json/);
  assert.match(pod.initContainers[0].args[0], /cp \/source\/proxy\/token \/config\/proxy-token/);
  assert.equal(container.volumeMounts.some(({ name }) => name === "credential-source" || name === "policy-keys-source"), false);
  assert.equal(pod.volumes.find(({ name }) => name === "policy-cache").persistentVolumeClaim.claimName, "runtime-gateway-cache");
  const claim = one(resources, "PersistentVolumeClaim", "runtime-gateway-cache");
  assert.equal(claim.spec.storageClassName, edgeRelease.storageClassName);
  assert.equal(claim.spec.resources.requests.storage, "32Gi");
  assert.equal(resources.some(({ kind }) => kind === "Ingress"), false);
  assert.equal(resources.some(({ kind }) => kind === "PodDisruptionBudget"), false);
  const egress = one(resources, "NetworkPolicy", "runtime-gateway-control-plane");
  assert.deepEqual(egress.spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr)), edgeRelease.controlPlaneCIDRs);
  const proxyEgress = one(resources, "NetworkPolicy", "runtime-gateway-proxy-upstream");
  assert.deepEqual(proxyEgress.spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr)), edgeRelease.proxyAllowedCIDRs);
  const monitoring = one(resources, "NetworkPolicy", "runtime-gateway-monitoring");
  assert.deepEqual(monitoring.spec.ingress[0].ports, [{ protocol: "TCP", port: 8081 }]);
  assert.equal(one(resources, "ServiceMonitor", "runtime-gateway").spec.endpoints[0].path, "/metrics");

  const sensor = one(resources, "DaemonSet", "sensor-agent");
  const sensorPod = sensor.spec.template.spec;
  const sensorContainer = sensorPod.containers.find(({ name }) => name === "sensor-agent");
  assert.equal(sensorContainer.image, edgeRelease.sensorImage);
  assert.equal(sensorPod.serviceAccountName, "sensor-agent");
  assert.equal(sensorPod.automountServiceAccountToken, false);
  assert.equal(sensorContainer.securityContext.privileged, false);
  assert.equal(sensorContainer.securityContext.readOnlyRootFilesystem, true);
  assert.equal(sensorContainer.securityContext.runAsUser, 65532);
  assert.equal(sensorPod.hostNetwork, false);
  assert.deepEqual(envOf(sensor), {
    GOMEMLIMIT: "128MiB",
    ZASP_SENSOR_ROLE: "lineage-consumer",
    ZASP_SENSOR_ENROLLMENT_BINDING: edgeRelease.sensorEnrollmentBinding,
    ZASP_SENSOR_CONTROL_PLANE_URL: edgeRelease.controlPlaneURL,
    ZASP_SENSOR_TOKEN_FILE: "/var/run/secrets/zasp-sensor/token",
    ZASP_SENSOR_TOKEN_SOURCE: "kubernetes-projected",
    ZASP_LINEAGE_SPOOL_DIRECTORY: "/var/lib/zasp-lineage/producer",
    ZASP_LINEAGE_ACK_DIRECTORY: "/var/lib/zasp-lineage/acks",
    ZASP_LINEAGE_STATE_DIRECTORY: "/var/lib/zasp-lineage/consumer",
    ZASP_SENSOR_NAMESPACE: "fieldRef:metadata.namespace",
    ZASP_SENSOR_POD_NAME: "fieldRef:metadata.name",
    ZASP_SENSOR_NODE_NAME: "fieldRef:spec.nodeName",
    HOST_IP: "fieldRef:status.hostIP",
    ZASP_SENSOR_KERNEL_FILE: "/host/proc/sys/kernel/osrelease",
    ZASP_SENSOR_BTF_FILE: "/host/sys/kernel/btf/vmlinux",
    ZASP_TETRAGON_METRICS_URL: "http://$(HOST_IP):2112/metrics",
    ZASP_SENSOR_BATCH_SIZE: "100",
    ZASP_SENSOR_MAX_PROCESSES: "10000",
    ZASP_SENSOR_POLL_INTERVAL: "1s",
    ZASP_SENSOR_OPERATION_TIMEOUT: "10s",
    ZASP_SENSOR_SHUTDOWN_TIMEOUT: "15s",
    ZASP_SENSOR_LEASE_DURATION: "15s",
    ZASP_SENSOR_REPORT_TTL: "30s",
  });
  assert.equal(sensorPod.volumes.find(({ name }) => name === "token-source").secret.secretName, edgeRelease.sensorTokenSecretName);
  assert.equal(sensorPod.volumes.find(({ name }) => name === "token-source").secret.defaultMode, 0o440);
  assert.equal(sensorPod.volumes.find(({ name }) => name === "state").hostPath.path, edgeRelease.stateHostPath);
  assert.equal(sensorPod.volumes.find(({ name }) => name === "tetragon-socket").hostPath.type, "DirectoryOrCreate");
  assert.deepEqual(sensorContainer.volumeMounts.find(({ name }) => name === "token-source"), { name: "token-source", mountPath: "/var/run/secrets/zasp-sensor", readOnly: true });
  assert.equal(sensorPod.volumes.some(({ name }) => name === "token"), false);
  assert.equal(sensorPod.initContainers.some(({ name }) => name === "materialize-sensor-authority"), false);
  assert.deepEqual(one(resources, "Role", "sensor-agent").rules, [
    { apiGroups: ["coordination.k8s.io"], resources: ["leases"], verbs: ["get", "list", "create", "update"] },
    { apiGroups: [""], resources: ["pods"], verbs: ["list"] },
  ]);
  assert.equal(one(resources, "RoleBinding", "sensor-agent").subjects[0].name, "sensor-agent");
  assert.deepEqual(one(resources, "NetworkPolicy", "sensor-agent-kubernetes-api").spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr)), edgeRelease.kubernetesAPICIDRs);
  assert.deepEqual(one(resources, "NetworkPolicy", "sensor-agent-node-metrics").spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr)), edgeRelease.nodeCIDRs);
  assert.equal(one(resources, "ServiceMonitor", "sensor-agent").spec.endpoints[0].path, "/metrics");
  const edgeAlerts = one(resources, "PrometheusRule", "zasp-customer-edge").spec.groups.flatMap(({ rules }) => rules);
  assert.deepEqual(edgeAlerts.map(({ alert }) => alert), [
    "ZaspRuntimeGatewayNotReady",
    "ZaspRuntimeGatewayEvidenceCapacityWarning",
    "ZaspRuntimeGatewayEvidenceCapacityCritical",
    "ZaspRuntimeGatewayEvidenceDatabaseCapacityCritical",
    "ZaspRuntimeGatewayEvidenceVolumeFreeCritical",
    "ZaspRuntimeGatewayEvidenceQuarantined",
    "ZaspSensorAgentNotReady",
    "ZaspEdgeDaemonSetUnavailable",
  ]);
  assert.equal(
    edgeAlerts.find(({ alert }) => alert === "ZaspRuntimeGatewayNotReady").expr,
    'agentsec_ready{namespace="agentsec",service="runtime-gateway"} == 0 or absent(agentsec_ready{namespace="agentsec",service="runtime-gateway"})',
  );
  assert.equal(
    edgeAlerts.find(({ alert }) => alert === "ZaspRuntimeGatewayEvidenceCapacityWarning").expr,
    'zasp_gateway_evidence_receipt_utilization_ratio{namespace="agentsec",service="runtime-gateway"} >= 0.8',
  );
  assert.equal(
    edgeAlerts.find(({ alert }) => alert === "ZaspRuntimeGatewayEvidenceCapacityCritical").expr,
    'zasp_gateway_evidence_receipt_utilization_ratio{namespace="agentsec",service="runtime-gateway"} >= 0.95',
  );
  assert.equal(
    edgeAlerts.find(({ alert }) => alert === "ZaspRuntimeGatewayEvidenceDatabaseCapacityCritical").expr,
    'zasp_gateway_evidence_database_utilization_ratio{namespace="agentsec",service="runtime-gateway"} >= 0.8',
  );
  assert.equal(
    edgeAlerts.find(({ alert }) => alert === "ZaspRuntimeGatewayEvidenceVolumeFreeCritical").expr,
    'kubelet_volume_stats_available_bytes{namespace="agentsec",persistentvolumeclaim="runtime-gateway-cache"} / kubelet_volume_stats_capacity_bytes{namespace="agentsec",persistentvolumeclaim="runtime-gateway-cache"} <= 0.25',
  );
  assert.equal(
    edgeAlerts.find(({ alert }) => alert === "ZaspRuntimeGatewayEvidenceQuarantined").expr,
    'zasp_gateway_evidence_quarantined{namespace="agentsec",service="runtime-gateway"} > 0',
  );
  const tracingPolicies = resources.filter(({ kind }) => kind === "TracingPolicy");
  assert.deepEqual(tracingPolicies.map(({ metadata }) => metadata.name).sort(), ["zasp-network-connect", "zasp-sensitive-file"]);
  assert.equal(tracingPolicies.every(({ spec }) => JSON.stringify(spec.podSelector) === "{}"), true);
  assert.equal(tracingPolicies.every(({ spec }) => JSON.stringify(spec.containerSelector) === JSON.stringify({ matchExpressions: [{ key: "name", operator: "Exists" }] })), true);
  const fileProbe = tracingPolicies.find(({ metadata }) => metadata.name === "zasp-sensitive-file").spec.kprobes[0];
  assert.equal(fileProbe.call, "security_file_permission");
  assert.deepEqual(fileProbe.data, [{ index: 0, type: "uint64", source: "current_task", resolve: "cgroups.dfl_cgrp.kn.id", label: "zasp_cgroup_v2_id" }]);
  assert.deepEqual(fileProbe.selectors, [{ matchArgs: [{ index: 0, operator: "Prefix", values: ["/etc", "/var/run/secrets", "/run/secrets"] }] }]);
  assert.equal(tracingPolicies.find(({ metadata }) => metadata.name === "zasp-network-connect").spec.kprobes[0].data, undefined);

  const tetragon = resources.find(({ kind, spec }) => kind === "DaemonSet" && spec?.template?.spec?.containers?.some(({ name }) => name === "tetragon"));
  assert.ok(tetragon);
  const tetragonPod = tetragon.spec.template.spec;
  assert.equal(tetragonPod.hostNetwork, true);
  assert.deepEqual(tetragonPod.containers.map(({ name }) => name), ["tetragon"]);
  const [tetragonContainer] = tetragonPod.containers;
  assert.match(tetragonContainer.image, /^quay\.io\/cilium\/tetragon:v1\.8\.0@sha256:[0-9a-f]{64}$/);
  assert.equal(tetragonContainer.securityContext.privileged, false);
  assert.equal(tetragonContainer.securityContext.allowPrivilegeEscalation, false);
  assert.deepEqual(tetragonContainer.securityContext.capabilities.drop, ["ALL"]);
  assert.deepEqual([...tetragonContainer.securityContext.capabilities.add].sort(), ["DAC_OVERRIDE", "SYSLOG", "SYS_ADMIN", "SYS_PTRACE", "SYS_RESOURCE"]);
  assert.deepEqual(tetragonPod.initContainers.map(({ name }) => name), ["mount-bpf-fs"]);
  const [mountBpf] = tetragonPod.initContainers;
  assert.equal(mountBpf.image, tetragonContainer.image);
  assert.equal(mountBpf.securityContext.privileged, true);
  assert.deepEqual(mountBpf.volumeMounts, [{ name: "bpf-maps", mountPath: "/sys/fs/bpf", mountPropagation: "Bidirectional" }]);
  assert.deepEqual(tetragonContainer.volumeMounts.find(({ name }) => name === "bpf-maps"), {
    name: "bpf-maps", mountPath: "/sys/fs/bpf", mountPropagation: "HostToContainer",
  });
  for (const [name, mountPath] of [["tetragon-run", "/var/run/tetragon"], ["export-logs", "/var/run/cilium/tetragon"]]) {
    assert.equal(tetragonContainer.volumeMounts.find(mount => mount.name === name).mountPath, mountPath);
    assert.equal(tetragonPod.volumes.find(volume => volume.name === name).hostPath.path, mountPath);
  }
  const tetragonConfig = one(resources, "ConfigMap", "zasp-tetragon-config");
  assert.equal(tetragonConfig.data["cluster-name"], "zasp-runtime");
  assert.equal(tetragonConfig.data["server-address"], "unix:///var/run/tetragon/tetragon.sock");
  assert.equal(tetragonConfig.data["export-filename"], "/var/run/cilium/tetragon/tetragon.log");
  assert.deepEqual(JSON.parse(tetragonConfig.data["export-allowlist"]), { event_set: ["PROCESS_EXEC", "PROCESS_EXIT", "PROCESS_KPROBE"] });
  assert.equal(tetragonConfig.data["export-file-perm"], "644");
  assert.equal(tetragonConfig.data["export-file-max-size-mb"], "32");
  assert.equal(tetragonConfig.data["export-file-compress"], "false");
  assert.equal(tetragonConfig.data["export-file-max-backups"], "4");
  assert.deepEqual(tetragonConfig.data["export-denylist"].split("\n").sort(), ['{"health_check":true}', '{"namespace":["","cilium","kube-system"]}'].sort());
  assert.equal(tetragonConfig.data["field-filters"], '{"fields":"process.arguments,parent.arguments,ancestors.arguments,process.cwd,parent.cwd,ancestors.cwd","action":"EXCLUDE"}');
  assert.equal(tetragonConfig.data["metrics-label-filter"], "namespace,workload");
  assert.equal(resources.some((resource) => resource.kind === "Deployment" && /tetragon-operator/.test(resource.metadata?.name ?? "")), false);
  assert.equal(resources.filter(({ kind }) => kind === "ServiceAccount").every(({ metadata }) => metadata.annotations?.["eks.amazonaws.com/role-arn"] === undefined), true);
  assert.doesNotMatch(JSON.stringify(resources), /ZASP_(?:POSTGRES|DATABASE)|DATABASE_URL/);
});

test("customer edge rejects mutable sensors, broad networks, shared secrets, and ambient state", async () => {
  for (const value of [
    { ...edgeRelease, sensorImage: "zasp/sensor-agent:latest" },
    { ...edgeRelease, sensorTokenSecretName: edgeRelease.credentialSecretName },
    ...[undefined, null, "", "a".repeat(63), "A".repeat(64), "a".repeat(64) + " "].map((sensorEnrollmentBinding) => ({ ...edgeRelease, sensorEnrollmentBinding })),
    { ...edgeRelease, kubernetesAPICIDRs: [] },
    { ...edgeRelease, nodeCIDRs: ["0.0.0.0/0"] },
    { ...edgeRelease, stateHostPath: "/tmp/zasp-sensor" },
    { ...edgeRelease, extra: "ambient" },
  ]) await assert.rejects(() => renderCustomerEdgeRelease(value), /edge release rejected/);
});

test("production release renders private Nango dependency plus a fail-closed local Collector", async () => {
  const resources = await renderRelease(release);

  const nango = one(resources, "Deployment", "nango");
  assert.equal(nango.spec.replicas, 2);
  assert.match(nango.spec.template.spec.containers[0].image, /^nangohq\/nango-server:hosted-[a-f0-9]+@sha256:[a-f0-9]{64}$/);
  assert.equal(nango.spec.template.spec.serviceAccountName, "nango");
  assert.equal(nango.spec.template.spec.automountServiceAccountToken, false);
  assert.equal(nango.spec.template.spec.securityContext.runAsUser, 1000);
  assert.equal(nango.spec.template.spec.securityContext.runAsGroup, 1000);
  assert.equal(nango.spec.template.spec.containers[0].securityContext.runAsUser, 1000);
  assert.equal(nango.spec.template.spec.containers[0].securityContext.runAsGroup, 1000);
  assert.deepEqual(Object.fromEntries(nango.spec.template.spec.containers[0].env.filter(({ value }) => value !== undefined).map(({ name, value }) => [name, value])), {
    CSP_REPORT_ONLY: "true",
    FLAG_AUTH_ROLES_ENABLED: "false",
    FLAG_SERVE_CONNECT_UI: "false",
    NANGO_CLOUD: "false",
    NANGO_DB_APPLICATION_NAME: "zasp-production-nango",
    NANGO_DB_POOL_MAX: "20",
    NANGO_DB_POOL_MIN: "0",
    NANGO_DB_SCHEMA: "nango",
    NANGO_DB_SSL: "true",
    NANGO_ENTERPRISE: "false",
    NANGO_LOGS_ENABLED: "false",
    NANGO_MIGRATE_AT_START: "false",
    NANGO_PUBLIC_CONNECT_URL: "http://nango.agentsec.svc.cluster.local:3003/connect",
    NANGO_PUBLIC_SERVER_URL: `https://${release.host}/api/v1/integrations`,
    NANGO_SERVER_URL: `https://${release.host}/api/v1/integrations`,
    NANGO_TELEMETRY_SDK: "false",
    RECORDS_DATABASE_POOL_MAX: "20",
    RECORDS_DATABASE_POOL_MIN: "0",
    RECORDS_DATABASE_SCHEMA: "nango_records",
    RECORDS_DATABASE_SSL: "true",
    SERVER_PORT: "3003",
  });
  assert.deepEqual(nango.spec.template.spec.containers[0].env.find(({ name }) => name === "NANGO_DATABASE_URL").valueFrom.secretKeyRef, { name: release.nango.storageSecretName, key: "database-url" });
  assert.deepEqual(nango.spec.template.spec.containers[0].env.find(({ name }) => name === "NANGO_SECRET_KEY_PROD").valueFrom.secretKeyRef, { name: release.nango.storageSecretName, key: "service-key" });
  assert.equal(nango.spec.template.spec.containers[0].env.some(({ name }) => name === "FLAG_AUTH_ENABLED"), false);
  assert.match(nango.spec.template.spec.containers[0].args[0], /sslmode.*verify-full/);
  assert.match(nango.spec.template.spec.containers[0].args[0], /exec node packages\/server\/dist\/server\.js/);
  assert.doesNotMatch(nango.spec.template.spec.containers[0].args[0], /packages\/server\/entrypoint\.sh/);
  const databaseURLGuard = nango.spec.template.spec.containers[0].args[0].split("\n")[0];
  const fixtureDatabaseURL = ({
    username = "nango",
    password = "fixture-only",
    port = "5432",
    query = "?sslmode=verify-full",
  } = {}) => {
    const value = new URL(`postgresql://db.internal.example:${port}/nango${query}`);
    value.username = username;
    if (password !== null) value.password = password;
    return value.href;
  };
  const validDatabaseURL = fixtureDatabaseURL();
  const runDatabaseURLGuard = (nangoURL, recordsURL = nangoURL) => exec("/bin/sh", ["-ec", databaseURLGuard], {
    encoding: "utf8",
    env: { PATH: process.env.PATH ?? "", NANGO_DATABASE_URL: nangoURL, RECORDS_DATABASE_URL: recordsURL },
  });
  assert.deepEqual(await runDatabaseURLGuard(validDatabaseURL), { stdout: "", stderr: "" });
  for (const [nangoURL, recordsURL] of [
    [fixtureDatabaseURL({ query: "" }), undefined],
    [fixtureDatabaseURL({ query: "?sslmode=no-verify" }), undefined],
    [fixtureDatabaseURL({ query: "?sslmode=verify-full&sslmode=disable" }), undefined],
    [fixtureDatabaseURL({ query: "?sslmode=verify-full&application_name=unsafe" }), undefined],
    [fixtureDatabaseURL({ port: "6432" }), undefined],
    [fixtureDatabaseURL({ password: null }), undefined],
    [validDatabaseURL, fixtureDatabaseURL({ username: "other" })],
  ]) await assert.rejects(() => runDatabaseURLGuard(nangoURL, recordsURL));
  assert.equal(nango.spec.template.spec.containers[0].env.some(({ name }) => name === "NANGO_DB_NAME"), false);
  assert.deepEqual(nango.spec.template.spec.containers[0].env.find(({ name }) => name === "NANGO_ENCRYPTION_KEY").valueFrom.secretKeyRef, { name: release.nango.storageSecretName, key: "encryption-key" });
  assert.deepEqual(nango.spec.template.spec.containers[0].env.find(({ name }) => name === "RECORDS_DATABASE_URL").valueFrom.secretKeyRef, { name: release.nango.storageSecretName, key: "database-url" });
  assert.deepEqual(nango.spec.template.spec.containers[0].startupProbe.httpGet, { path: "/ready", port: "http", scheme: "HTTP" });
  assert.deepEqual(nango.spec.template.spec.containers[0].readinessProbe.httpGet, { path: "/ready", port: "http", scheme: "HTTP" });
  assert.deepEqual(nango.spec.template.spec.containers[0].livenessProbe.httpGet, { path: "/health", port: "http", scheme: "HTTP" });
  assert.equal(nango.spec.template.spec.containers[0].env.find(({ name }) => name === "NANGO_MIGRATE_AT_START").value, "false");
  const nangoMigration = one(resources, "Job", "nango-migrate");
  assert.equal(nangoMigration.metadata.annotations["helm.sh/hook"], "pre-install,pre-upgrade");
  assert.equal(nangoMigration.metadata.annotations["helm.sh/hook-weight"], "-20");
  assert.equal(nangoMigration.metadata.annotations["helm.sh/hook-delete-policy"], "before-hook-creation,hook-succeeded");
  assert.equal(nangoMigration.spec.backoffLimit, 1);
  assert.equal(nangoMigration.spec.activeDeadlineSeconds, 600);
  assert.equal(nangoMigration.spec.template.spec.serviceAccountName, "nango-migrate");
  assert.equal(nangoMigration.spec.template.spec.automountServiceAccountToken, false);
  assert.equal(nangoMigration.spec.template.spec.containers[0].image, nango.spec.template.spec.containers[0].image);
  assert.deepEqual(nangoMigration.spec.template.spec.containers[0].command, ["/bin/sh", "-ec"]);
  assert.match(nangoMigration.spec.template.spec.containers[0].args[0], /sslmode.*verify-full/);
  assert.match(nangoMigration.spec.template.spec.containers[0].args[0], /exec node packages\/server\/dist\/migrate\.js/);
  assert.equal(nangoMigration.spec.template.spec.containers[0].securityContext.runAsUser, 1000);
  assert.equal(nangoMigration.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem, true);
  assert.equal(nangoMigration.spec.template.spec.containers[0].env.find(({ name }) => name === "RECORDS_DATABASE_SSL").value, "true");
  assert.equal(nangoMigration.spec.template.spec.containers[0].env.some(({ name, value }) => name === "NANGO_MIGRATE_AT_START" && value === "true"), false);
  const migrationAccount = one(resources, "ServiceAccount", "nango-migrate");
  assert.equal(migrationAccount.metadata.annotations["helm.sh/hook"], "pre-install,pre-upgrade");
  assert.equal(migrationAccount.metadata.annotations["helm.sh/hook-weight"], "-22");
  assert.equal(migrationAccount.metadata.annotations["helm.sh/hook-delete-policy"], "before-hook-creation");
  const migrationNetwork = one(resources, "NetworkPolicy", "nango-migrate-private");
  assert.equal(migrationNetwork.metadata.annotations["helm.sh/hook"], "pre-install,pre-upgrade");
  assert.equal(migrationNetwork.metadata.annotations["helm.sh/hook-weight"], "-21");
  assert.equal(migrationNetwork.metadata.annotations["helm.sh/hook-delete-policy"], "before-hook-creation");
  assert.deepEqual(migrationNetwork.spec.podSelector.matchLabels, { "app.kubernetes.io/name": "nango-migrate" });
  assert.equal(one(resources, "Service", "nango").spec.type, "ClusterIP");
  assert.equal(one(resources, "PodDisruptionBudget", "nango").spec.minAvailable, 1);
  const nangoNetwork = one(resources, "NetworkPolicy", "nango-private");
  assert.deepEqual(nangoNetwork.spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock?.cidr).filter(Boolean)).sort(), [...release.nango.databaseEgressCIDRs, ...release.nango.providerEgressCIDRs].sort());
  assert.doesNotMatch(JSON.stringify(nangoNetwork), /0\.0\.0\.0\/0|::\/0/);
  const apiNangoNetwork = one(resources, "NetworkPolicy", "api-to-nango");
  assert.deepEqual(apiNangoNetwork.spec.podSelector.matchLabels, { "app.kubernetes.io/name": "agentsec-api" });
  assert.deepEqual(apiNangoNetwork.spec.egress, [{ to: [{ podSelector: { matchLabels: { "app.kubernetes.io/name": "nango" } } }], ports: [{ protocol: "TCP", port: 3003 }] }]);
  assert.equal(resources.some(({ kind, metadata }) => kind === "Ingress" && /nango/i.test(metadata.name)), false);
  assert.equal(resources.some(({ metadata }) => /(?:runner|persist|orchestrat|functions|webhooks|jobs)/i.test(metadata.name) && /nango/i.test(metadata.name)), false);

  const collector = one(resources, "Deployment", "otel-collector");
  assert.equal(collector.spec.replicas, 2);
  assert.match(collector.spec.template.spec.containers[0].image, /^otel\/opentelemetry-collector-contrib:0\.158\.0@sha256:[a-f0-9]{64}$/);
  assert.equal(collector.spec.template.spec.automountServiceAccountToken, false);
  assert.equal(one(resources, "Service", "otel-collector").spec.type, "ClusterIP");
  assert.deepEqual(one(resources, "Service", "otel-collector").spec.ports.map(({ port }) => port), [4317, 4318, 13133, 8888]);
  assert.equal(one(resources, "PodDisruptionBudget", "otel-collector").spec.minAvailable, 1);
  const config = load(one(resources, "ConfigMap", "otel-collector").data["collector.yaml"]);
  assert.deepEqual(config.processors.memory_limiter, { check_interval: "1s", limit_mib: 384, spike_limit_mib: 64 });
  assert.deepEqual(config.processors.batch, { send_batch_size: 512, send_batch_max_size: 1024, timeout: "5s" });
  assert.deepEqual(config.processors["transform/redact_content"], {
    error_mode: "propagate",
    trace_statements: [
      'set(resource.schema_url, "")',
      'set(resource.attributes["service.namespace"], "agentsec")',
      'set(resource.attributes["service.name"], "unknown") where resource.attributes["service.name"] != "agentsec-api" and resource.attributes["service.name"] != "agentsec-worker"',
      'set(resource.attributes["service.version"], "redacted")',
      'set(resource.attributes["deployment.environment.name"], "unknown") where resource.attributes["deployment.environment.name"] != "development" and resource.attributes["deployment.environment.name"] != "test" and resource.attributes["deployment.environment.name"] != "staging" and resource.attributes["deployment.environment.name"] != "production"',
      'set(scope.name, "redacted")',
      'set(scope.version, "")',
      'set(scope.schema_url, "")',
      'set(scope.attributes, {})',
      'set(span.name, "redacted")',
      'set(span.status.message, "")',
      'set(span.trace_state, "")',
      'set(spanevent.name, "redacted")',
    ],
    metric_statements: [
      'set(resource.schema_url, "")',
      'set(resource.attributes["service.namespace"], "agentsec")',
      'set(resource.attributes["service.name"], "unknown") where resource.attributes["service.name"] != "agentsec-api" and resource.attributes["service.name"] != "agentsec-worker"',
      'set(resource.attributes["service.version"], "redacted")',
      'set(resource.attributes["deployment.environment.name"], "unknown") where resource.attributes["deployment.environment.name"] != "development" and resource.attributes["deployment.environment.name"] != "test" and resource.attributes["deployment.environment.name"] != "staging" and resource.attributes["deployment.environment.name"] != "production"',
      'set(scope.name, "redacted")',
      'set(scope.version, "")',
      'set(scope.schema_url, "")',
      'set(scope.attributes, {})',
      'set(metric.description, "")',
      'set(metric.unit, "")',
      'set(metric.metadata, {})',
      'set(exemplar.filtered_attributes, {})',
    ],
    log_statements: [
      'set(resource.schema_url, "")',
      'set(resource.attributes["service.namespace"], "agentsec")',
      'set(resource.attributes["service.name"], "unknown") where resource.attributes["service.name"] != "agentsec-api" and resource.attributes["service.name"] != "agentsec-worker"',
      'set(resource.attributes["service.version"], "redacted")',
      'set(resource.attributes["deployment.environment.name"], "unknown") where resource.attributes["deployment.environment.name"] != "development" and resource.attributes["deployment.environment.name"] != "test" and resource.attributes["deployment.environment.name"] != "staging" and resource.attributes["deployment.environment.name"] != "production"',
      'set(scope.name, "redacted")',
      'set(scope.version, "")',
      'set(scope.schema_url, "")',
      'set(scope.attributes, {})',
      'set(log.body, "")',
      'set(log.event_name, "redacted")',
      'set(log.severity_text, "")',
    ],
  });
  assert.deepEqual(config.processors["filter/drop_unsafe_trace_links"], { error_mode: "propagate", trace_conditions: ["Len(span.links) > 0"] });
  assert.deepEqual(config.processors["filter/allow_metrics"], {
    error_mode: "propagate",
    metric_conditions: ['metric.name != "agentsec_ready" and metric.name != "agentsec_build_info" and metric.name != "zasp_http_requests_total" and metric.name != "zasp_http_request_duration_seconds" and metric.name != "zasp_http_slo_requests_total" and metric.name != "zasp_http_slo_request_duration_seconds" and metric.name != "zasp_http_rate_limited_total" and metric.name != "zasp_auth_rejections_total" and metric.name != "zasp_dependency_operations_total" and metric.name != "zasp_job_operations_total" and metric.name != "zasp_postgres_pool_connections" and metric.name != "zasp_metrics_render_overflow" and metric.name != "zasp_worker_claimed_total" and metric.name != "zasp_worker_active" and metric.name != "zasp_worker_inflight" and metric.name != "zasp_worker_lease_loss_total" and metric.name != "zasp_worker_retry_total" and metric.name != "zasp_worker_exhaustion_total" and metric.name != "zasp_worker_failure_total" and metric.name != "zasp_worker_driver_ready" and metric.name != "zasp_worker_projection_backlog_age_seconds"'],
  });
  assert.equal(config.processors.redaction.allow_all_keys, false);
  assert.equal(config.processors.redaction.summary, "silent");
  assert.deepEqual(config.service.telemetry.metrics.readers, [{ pull: { exporter: { prometheus: { host: "0.0.0.0", port: 8888 } } } }]);
  assert.deepEqual(Object.keys(config.exporters), ["nop"]);
  assert.deepEqual(config.service.pipelines.traces.processors, ["memory_limiter", "filter/drop_unsafe_trace_links", "transform/redact_content", "redaction", "batch"]);
  assert.deepEqual(config.service.pipelines.metrics.processors, ["memory_limiter", "transform/redact_content", "filter/allow_metrics", "redaction", "batch"]);
  assert.deepEqual(config.service.pipelines.logs.processors, ["memory_limiter", "transform/redact_content", "redaction", "batch"]);
  for (const signal of ["traces", "metrics", "logs"]) assert.deepEqual(config.service.pipelines[signal].exporters, ["nop"]);
  const collectorNetwork = one(resources, "NetworkPolicy", "otel-collector-private");
  assert.equal(collectorNetwork.spec.egress.length, 1);
  assert.deepEqual(collectorNetwork.spec.ingress[0], {
    from: [{ podSelector: { matchLabels: { "app.kubernetes.io/part-of": "zasp" } } }],
    ports: [{ protocol: "TCP", port: 4317 }, { protocol: "TCP", port: 4318 }, { protocol: "TCP", port: 13133 }],
  });
  assert.deepEqual(one(resources, "ServiceMonitor", "otel-collector").spec.endpoints, [{ interval: "30s", path: "/metrics", port: "metrics", scrapeTimeout: "5s" }]);
  assert.equal(resources.some(({ kind, metadata }) => kind === "PrometheusRule" && metadata.name === "otel-collector"), false);
  assert.equal(resources.some(({ kind, metadata }) => kind === "Ingress" && /otel/i.test(metadata.name)), false);
  assert.doesNotMatch(JSON.stringify(collector), /OTEL_EXPORTER_OTLP_(?:ENDPOINT|AUTHORIZATION)/);
});

test("rendered release rejects an unreviewed job identity", async () => {
  const resources = await renderRelease(release);
  const names = resources.filter(({ kind }) => kind === "Job").map(({ metadata }) => metadata.name).sort();
  assert.deepEqual(names, ["agentsec-projection-graph-init-v1", "agentsec-projection-search-init-v1", "agentsec-schema-v49", "nango-migrate", "zasp-canary-secret-sync"]);
  assert.throws(() => validateRenderedRelease([...resources, {
    apiVersion: "batch/v1",
    kind: "Job",
    metadata: { name: "unreviewed-job" },
    spec: { template: { spec: { serviceAccountName: "nango" } } },
  }], "123456789012"), /release rejected/);
});

test("Grafana and New Relic Collector overlays bound remote failure with one exact secret", async () => {
  for (const telemetry of [
    { backend: "grafana", endpoint: "https://otlp-gateway-prod-us-west-0.grafana.net/otlp", authSecretName: "otel-grafana", egressCIDRs: ["192.0.2.16/28"] },
    { backend: "newrelic", endpoint: "https://otlp.nr-data.net", authSecretName: "otel-newrelic", egressCIDRs: ["198.51.100.16/28"] },
  ]) {
    const resources = await renderRelease({ ...release, telemetry });
    const collector = one(resources, "Deployment", "otel-collector");
    const config = load(one(resources, "ConfigMap", "otel-collector").data["collector.yaml"]);
    assert.deepEqual(config.exporters["otlphttp/remote"], {
      endpoint: "${env:OTEL_EXPORTER_OTLP_ENDPOINT}",
      headers: { Authorization: "${env:OTEL_EXPORTER_OTLP_AUTHORIZATION}" },
      timeout: "5s",
      sending_queue: { enabled: true, num_consumers: 2, queue_size: 256, sizer: "requests", wait_for_result: false, block_on_overflow: false },
      retry_on_failure: { enabled: true, initial_interval: "1s", max_interval: "5s", max_elapsed_time: "60s" },
    });
    for (const signal of ["traces", "metrics", "logs"]) assert.deepEqual(config.service.pipelines[signal].exporters, ["otlphttp/remote"]);
    const env = collector.spec.template.spec.containers[0].env;
    assert.equal(env.find(({ name }) => name === "OTEL_EXPORTER_OTLP_ENDPOINT").value, telemetry.endpoint);
    assert.deepEqual(env.find(({ name }) => name === "OTEL_EXPORTER_OTLP_AUTHORIZATION").valueFrom.secretKeyRef, { name: telemetry.authSecretName, key: "authorization" });
    const network = one(resources, "NetworkPolicy", "otel-collector-private");
    assert.deepEqual(network.spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock?.cidr).filter(Boolean)), telemetry.egressCIDRs);
    const queueRule = one(resources, "PrometheusRule", "otel-collector");
    assert.deepEqual(queueRule.spec.groups[0].rules, [
      {
        alert: "ZaspOTelCollectorQueueLoss",
        expr: 'sum(increase({__name__=~"otelcol_exporter_enqueue_failed_(log_records|metric_points|spans)",service="otel-collector",exporter="otlphttp/remote"}[5m])) > 0',
        labels: { severity: "page" },
        annotations: {
          summary: "OpenTelemetry remote queue dropped telemetry",
          runbook_url: "https://zasp.example/runbooks/observability-and-canaries#collector",
        },
      },
      {
        alert: "ZaspOTelCollectorQueueMetricMissing",
        expr: 'absent(otelcol_exporter_queue_capacity{service="otel-collector",exporter="otlphttp/remote"})',
        for: "10m",
        labels: { severity: "page" },
        annotations: {
          summary: "OpenTelemetry remote queue capacity metric disappeared",
          runbook_url: "https://zasp.example/runbooks/observability-and-canaries#collector",
        },
      },
    ]);
    assert.equal(resources.some(({ kind }) => kind === "Secret"), false);
  }
});

test("hosted Discovery stages signup separately and mounts the key only for the API", async () => {
  const { set } = hostedReleaseInputs(release);
  const chart = new URL("../staging/product/", import.meta.url).pathname;
  const values = set.flatMap(([key, value]) => ["--set-string", `${key}=${value.replaceAll("\\", "\\\\").replaceAll(",", "\\,")}`]);
  const render = async (...args) => {
    const { stdout } = await exec("helm", ["template", "zasp", chart, "--namespace", "agentsec", ...values, ...args], { maxBuffer: 4 * 1024 * 1024 });
    return loadAll(stdout).filter(Boolean);
  };

  await assert.rejects(render("--set", "global.publicSignupEnabled=true"), /public signup requires Discovery sign-in/);
  await assert.rejects(render("--set", "global.discoverySignInEnabled=true"), /discoverySessionKeyObjectName is required/);
  await assert.rejects(render("--set", "global.discoverySignInEnabled=true", "--set-string", "global.deploymentMode=single_tenant"), /Discovery sign-in requires shared SaaS/);
  const staged = await render("--set", "global.discoverySignInEnabled=true", "--set-string", "secrets.discoverySessionKeyObjectName=fixture-discovery-key");
  const api = one(staged, "Deployment", "agentsec-api");
  const web = one(staged, "Deployment", "web");
  for (const workload of [api, web]) {
    const env = envOf(workload);
    assert.equal(env.ZASP_DISCOVERY_SIGNIN_ENABLED, "true");
    assert.equal(env.ZASP_PUBLIC_SIGNUP_ENABLED, "false");
  }
  assert.match(JSON.stringify(api.spec.template.spec.containers[0].args), /discovery-session-key/);
  assert.doesNotMatch(JSON.stringify(web), /discovery-session-key|ZASP_DISCOVERY_SESSION_KEY/);
  const csi = staged.find(resource => resource.kind === "SecretProviderClass" && JSON.stringify(resource).includes("fixture-discovery-key"));
  assert.ok(csi);
  assert.match(csi.spec.parameters.objects, /objectAlias: discovery-session-key/);
  const enabled = await render("--set", "global.discoverySignInEnabled=true,global.publicSignupEnabled=true", "--set-string", "secrets.discoverySessionKeyObjectName=fixture-discovery-key");
  assert.equal(envOf(one(enabled, "Deployment", "agentsec-api")).ZASP_PUBLIC_SIGNUP_ENABLED, "true");
  assert.equal(envOf(one(enabled, "Deployment", "web")).ZASP_PUBLIC_SIGNUP_ENABLED, "true");
});

test("release renders one TLS origin, split ports, private internals, and migration/schema gates", async () => {
  const resources = await renderRelease(release);
  const ingress = one(resources, "Ingress", "zasp-product");
  assert.equal(ingress.spec.tls[0].secretName, release.tlsSecretName);
  assert.equal(ingress.spec.rules[0].host, release.host);
  assert.deepEqual(ingress.spec.rules[0].http.paths.map(({ path, pathType, backend }) => [path, pathType, backend.service.name, backend.service.port.number]), [
    ["/mcp", "Exact", "agentsec-api", 8080],
    ["/api/v1", "Prefix", "agentsec-api", 8080],
    ["/", "Prefix", "web", 3000],
  ]);
  assert.equal(ingress.metadata.annotations["nginx.ingress.kubernetes.io/proxy-body-size"], "16k");
  const callbackIngress = one(resources, "Ingress", "zasp-discovery-callback");
  assert.deepEqual(callbackIngress.spec.tls, ingress.spec.tls);
  assert.equal(callbackIngress.metadata.annotations["nginx.ingress.kubernetes.io/enable-access-log"], "false");
  assert.deepEqual(callbackIngress.spec.rules[0].http.paths.map(({ path, pathType, backend }) => [path, pathType, backend.service.name]), [
    ["/auth/discovery/callback", "Exact", "web"],
  ]);
  for (const component of ["agentsec-api", "web"]) {
    const env = envOf(one(resources, "Deployment", component));
    assert.equal(env.ZASP_DISCOVERY_SIGNIN_ENABLED, "false");
    assert.equal(env.ZASP_PUBLIC_SIGNUP_ENABLED, "false");
  }
  const assessmentIngress = one(resources, "Ingress", "zasp-assessment-reports");
  assert.equal(assessmentIngress.spec.ingressClassName, ingress.spec.ingressClassName);
  assert.deepEqual(assessmentIngress.spec.tls, ingress.spec.tls);
  assert.equal(assessmentIngress.spec.rules[0].host, release.host);
  assert.equal(assessmentIngress.metadata.annotations["nginx.ingress.kubernetes.io/proxy-body-size"], String(4 * Math.ceil(4 * 1024 * 1024 / 3) + 8192));
  assert.equal(assessmentIngress.metadata.annotations["nginx.ingress.kubernetes.io/configuration-snippet"], ingress.metadata.annotations["nginx.ingress.kubernetes.io/configuration-snippet"]);
  assert.deepEqual(assessmentIngress.spec.rules[0].http.paths.map(({ path, pathType, backend }) => [path, pathType, backend.service.name, backend.service.port.number]), [
    ["/api/v1/assessment-reports", "Exact", "agentsec-api", 8080],
  ]);
  const runtimeIngress = one(resources, "Ingress", "zasp-runtime");
  assert.equal(runtimeIngress.spec.tls[0].secretName, release.tlsSecretName);
  assert.equal(runtimeIngress.spec.rules[0].host, release.host);
  assert.equal(runtimeIngress.metadata.annotations["nginx.ingress.kubernetes.io/proxy-body-size"], "64m");
  assert.deepEqual(runtimeIngress.spec.rules[0].http.paths.map(({ path, backend }) => [path, backend.service.name, backend.service.port.number]), [
    ["/internal/v1/runtime-gateway/authority", "agentsec-gateway-control", 8080],
    ["/internal/v1/policy-bundles", "agentsec-gateway-control", 8080],
    ["/internal/v1/runtime/decisions", "agentsec-gateway-control", 8080],
    ["/internal/v1/runtime/events", "agentsec-event-ingest", 8080],
    ["/internal/v1/sensor/heartbeat", "agentsec-event-ingest", 8080],
  ]);
  const annotations = ingress.metadata.annotations;
  for (const value of ["Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"]) {
    assert.match(annotations["nginx.ingress.kubernetes.io/configuration-snippet"], new RegExp(value));
  }
  assert.deepEqual(one(resources, "Service", "agentsec-api").spec.ports.map(({ name, port }) => [name, port]), [["product", 8080], ["internal", 8081]]);
  assert.deepEqual(resources.filter(({ kind }) => kind === "Ingress").map(({ metadata }) => metadata.name).sort(), ["zasp-assessment-reports", "zasp-discovery-callback", "zasp-product", "zasp-runtime"]);
  assert.equal(resources.some(({ kind, metadata }) => kind === "Service" && ["neo4j", "nango", "otel-collector"].includes(metadata.name) && metadata.annotations?.["service.beta.kubernetes.io/aws-load-balancer-type"]), false);
  assert.equal(one(resources, "Job", "agentsec-schema-v49").metadata.annotations["helm.sh/hook"], "pre-install,pre-upgrade");
  assert.match(one(resources, "Job", "agentsec-schema-v49").spec.template.spec.containers[0].args[0], /exec \/app\/agentsec-migrate up/);
  const migration = one(resources, "Job", "agentsec-schema-v49");
  assert.equal(migration.spec.template.spec.serviceAccountName, "agentsec-migration");
  assert.equal(migration.spec.template.spec.containers[0].env.some(({ valueFrom }) => valueFrom?.secretKeyRef), false);
  assert.equal(migration.spec.template.spec.containers[0].volumeMounts[0].mountPath, "/var/run/secrets/zasp-migration");
  assert.deepEqual(Object.fromEntries(migration.spec.template.spec.containers[0].env.map(({ name, value }) => [name, value])), {
    DATABASE_PROVIDER: "neon",
    ZASP_MIGRATION_TIMEOUT: "10m",
    ZASP_MIGRATION_DB_PRINCIPAL: "zasp_migration",
    ZASP_DISCOVERY_API_DB_PRINCIPAL: "zasp_api_runtime",
    ZASP_DISCOVERY_WORKER_DB_PRINCIPAL: "zasp_discovery_runtime",
    ZASP_DISCOVERY_SCHEDULER_DB_PRINCIPAL: "zasp_scheduler_runtime",
    ZASP_PROJECTION_RISK_DB_PRINCIPAL: "zasp_projection_risk_runtime",
    ZASP_PROJECTION_GRAPH_DB_PRINCIPAL: "zasp_projection_graph_runtime",
    ZASP_PROJECTION_SEARCH_DB_PRINCIPAL: "zasp_projection_search_runtime",
    ZASP_RUNTIME_INGEST_DB_PRINCIPAL: "zasp_ingest_runtime",
    ZASP_RUNTIME_WORKER_DB_PRINCIPAL: "zasp_runtime_worker_runtime",
    ZASP_OUTBOX_WORKER_DB_PRINCIPAL: "zasp_outbox_runtime",
    ZASP_RECOVERY_OUTBOX_DB_PRINCIPAL: "zasp_recovery_outbox_runtime",
    ZASP_RECOVERY_WORKER_DB_PRINCIPAL: "zasp_recovery_runtime",
    ZASP_RED_TEAM_OUTBOX_DB_PRINCIPAL: "zasp_red_team_outbox_runtime",
    ZASP_RED_TEAM_WORKER_DB_PRINCIPAL: "zasp_red_team_worker_runtime",
    ZASP_RED_TEAM_ADAPTER_DB_PRINCIPAL: "zasp_red_team_adapter_runtime",
    ZASP_ATTACK_LAB_CONTROLLER_DB_PRINCIPAL: "zasp_attack_lab_controller_runtime",
    ZASP_ATTACK_LAB_OUTBOX_DB_PRINCIPAL: "zasp_attack_lab_outbox_runtime",
    ZASP_ATTACK_LAB_PROXY_DB_PRINCIPAL: "zasp_attack_lab_proxy_runtime",
    ZASP_RUNTIME_GATEWAY_DB_PRINCIPAL: "zasp_gateway_runtime",
    ZASP_RUNTIME_COORDINATOR_DB_PRINCIPAL: "zasp_runtime_coordinator_runtime",
    ZASP_RUNTIME_ARCHIVE_DB_PRINCIPAL: "zasp_runtime_archive_runtime",
    ZASP_RUNTIME_INDEX_DB_PRINCIPAL: "zasp_runtime_index_runtime",
    ZASP_RUNTIME_CORRELATION_DB_PRINCIPAL: "zasp_runtime_correlation_runtime",
    ZASP_RUNTIME_PROJECTION_DB_PRINCIPAL: "zasp_runtime_projection_runtime",
    ZASP_GATEWAY_CONTROL_DB_PRINCIPAL: "zasp_gateway_control_runtime",
    ZASP_SECURITY_AGENT_API_DB_PRINCIPAL: "zasp_security_agent_api_runtime",
    ZASP_SECURITY_AGENT_WORKER_DB_PRINCIPAL: "zasp_security_agent_worker_runtime",
    ZASP_SECURITY_AGENT_ACTION_DB_PRINCIPAL: "zasp_security_agent_action_worker_runtime",
    ZASP_POLICY_DEPLOYMENT_DB_PRINCIPAL: "zasp_policy_deployment_worker_runtime",
  });
  for (const [kind, name, weight] of [["ServiceAccount", "agentsec-migration", "-30"], ["SecretProviderClass", "zasp-production-migration-secrets", "-20"], ["Job", "agentsec-schema-v49", "-10"]]) {
    const resource = one(resources, kind, name);
    assert.equal(resource.metadata.annotations["helm.sh/hook"], "pre-install,pre-upgrade");
    assert.equal(resource.metadata.annotations["helm.sh/hook-weight"], weight);
  }
  assert.equal(one(resources, "Deployment", "agentsec-api").spec.template.metadata.annotations["zasp.io/schema-version"], "49");
  assert.equal(one(resources, "Deployment", "agentsec-api").spec.template.spec.containers[0].env.find(({ name }) => name === "ZASP_EXPECTED_SCHEMA_VERSION").value, "49");
  assert.equal(one(resources, "Deployment", "agentsec-api").spec.template.spec.containers[0].env.find(({ name }) => name === "ZASP_DATABASE_AUTHORITY").value, "zasp_discovery_api");
  const apiSecretProvider = one(resources, "SecretProviderClass", release.secretProviderClass);
  assert.equal(apiSecretProvider.spec.secretObjects[0].data.length, 9);
  assert.match(JSON.stringify(apiSecretProvider), /zasp\/production\/stytch-webhook-secret/);
  assert.match(one(resources, "Deployment", "agentsec-api").spec.template.spec.containers[0].args[0], /export ZASP_STYTCH_WEBHOOK_SECRET="\$\(cat \/var\/run\/secrets\/zasp\/stytch-webhook-secret\)"/);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-migration-secrets").spec.secretObjects[0].data.length, 1);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-worker-secrets").spec.secretObjects[0].data.length, 1);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-scheduler-secrets").spec.secretObjects[0].data.length, 1);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-canary-secrets").spec.secretObjects[0].data.length, 1);
  assert.equal(one(resources, "ServiceAccount", "agentsec-api").metadata.annotations["eks.amazonaws.com/role-arn"], "arn:aws:iam::123456789012:role/zasp-production-api");
  assert.equal(one(resources, "ServiceAccount", "agentsec-migration").metadata.annotations["eks.amazonaws.com/role-arn"], "arn:aws:iam::123456789012:role/zasp-production-migration");
  assert.equal(one(resources, "ServiceAccount", "zasp-discovery-worker").metadata.annotations["eks.amazonaws.com/role-arn"], release.discovery.roleArn);
  assert.equal(one(resources, "ServiceAccount", "zasp-discovery-scheduler").metadata.annotations["eks.amazonaws.com/role-arn"], "arn:aws:iam::123456789012:role/zasp-production-discovery-scheduler");
  const rendered = JSON.stringify(resources);
  assert.match(rendered, /zasp\/production\/postgres-api-dsn/);
  assert.match(rendered, /zasp\/production\/postgres-security-agent-api-dsn/);
  assert.match(one(resources, "Deployment", "agentsec-api").spec.template.spec.containers[0].args[0], /export ZASP_SECURITY_AGENT_POSTGRES_DSN="\$\(cat \/var\/run\/secrets\/zasp\/security-agent-postgres-dsn\)"/);
  assert.match(rendered, /zasp\/production\/postgres-worker-dsn/);
  assert.match(rendered, /zasp\/production\/postgres-scheduler-dsn/);
  assert.match(rendered, /zasp\/production\/postgres-migration-dsn/);
  assert.doesNotMatch(rendered, /zasp\/production\/postgres-dsn"/);
  for (const name of ["agentsec-web", "agentsec-canary"]) {
    assert.equal(one(resources, "ServiceAccount", name).metadata.annotations?.["eks.amazonaws.com/role-arn"], undefined);
  }
});

test("release runs the security agent with one exact database authority", async () => {
  const resources = await renderRelease(release);
  const deployment = one(resources, "Deployment", "agentsec-security-agent");
  const pod = deployment.spec.template.spec;
  const container = pod.containers[0];

  assert.equal(deployment.spec.replicas, 2);
  assert.equal(pod.serviceAccountName, "zasp-security-agent");
  assert.equal(one(resources, "ServiceAccount", "zasp-security-agent").metadata.annotations["eks.amazonaws.com/role-arn"], "arn:aws:iam::123456789012:role/zasp-production-security-agent-worker");
  assert.deepEqual(envOf(deployment), {
    DATABASE_PROVIDER: "neon",
    ZASP_WORKER_MODE: "security-agent",
    ZASP_DATABASE_AUTHORITY: "zasp_security_agent_worker",
    ZASP_WORKER_ID: "fieldRef:metadata.name",
    ZASP_POLL_INTERVAL: "1s",
    ZASP_LEASE_DURATION: "60s",
    ZASP_BATCH_SIZE: "8",
    ZASP_SHUTDOWN_TIMEOUT: "20s",
    ZASP_SECURITY_AGENT_PLANNER_ENDPOINT: "https://openrouter.ai/api/v1/chat/completions",
    ZASP_SECURITY_AGENT_PLANNER_MODEL: "openai/gpt-5-mini",
    ZASP_SECURITY_AGENT_PLANNER_TOKEN_FILE: "/var/run/secrets/zasp-security-agent/openrouter-api-token",
    ZASP_SECURITY_AGENT_PLANNER_TIMEOUT: "10s",
    ZASP_SECURITY_AGENT_PLANNER_MAX_TOKENS: "512",
    ZASP_SECURITY_AGENT_PLANNER_POLICY_VERSION: "security-agent-planner-v1",
  });
  assert.match(container.args[0], /export ZASP_POSTGRES_DSN="\$\(cat \/var\/run\/secrets\/zasp-security-agent\/postgres-dsn\)"/);
  assert.deepEqual(container.volumeMounts, [{ name: "security-agent-secrets", mountPath: "/var/run/secrets/zasp-security-agent", readOnly: true }]);
  const providerClass = one(resources, "SecretProviderClass", "zasp-production-security-agent-secrets");
  assert.equal(providerClass.spec.secretObjects[0].data.length, 1);
  assert.doesNotMatch(JSON.stringify(providerClass.spec.secretObjects), /openrouter-api-token|ZASP_SECURITY_AGENT_PLANNER_TOKEN/);
  assert.match(JSON.stringify(providerClass.spec.parameters), /zasp\/production\/openrouter-security-agent-api-key/);
  assert.match(providerClass.spec.parameters.objects, /objectAlias: openrouter-api-token\n\s+filePermission: "0444"/);
  assert.equal(one(resources, "Service", "agentsec-security-agent").spec.ports[0].port, 8081);
  assert.equal(one(resources, "PodDisruptionBudget", "agentsec-security-agent").spec.minAvailable, 1);
  assert.equal(one(resources, "HorizontalPodAutoscaler", "agentsec-security-agent").spec.maxReplicas, 6);
  assert.equal(one(resources, "ServiceMonitor", "agentsec-security-agent").spec.endpoints[0].path, "/metrics");
  const databasePolicy = one(resources, "NetworkPolicy", "security-agent-database");
  assert.deepEqual(databasePolicy.spec.egress, [{
    to: [{ ipBlock: { cidr: "10.30.0.0/24" } }],
    ports: [{ protocol: "TCP", port: 5432 }],
  }]);
  assert.deepEqual(one(resources, "NetworkPolicy", "security-agent-planner").spec.egress, release.securityAgentPlanner.egressCIDRs.map((cidr) => ({ to: [{ ipBlock: { cidr } }], ports: [{ protocol: "TCP", port: 443 }] })));
  assert.match(JSON.stringify(one(resources, "PrometheusRule", "zasp-production-slos")), /ZaspSecurityAgentUnavailable.*agentsec-security-agent/);
  assert.doesNotMatch(JSON.stringify(deployment), /ZASP_(?:AWS|DISCOVERY|OUTBOX|OPENSEARCH|NEO4J|CONNECTOR|RUNTIME)_/);

  const terraform = await readFile(new URL("../staging/main.tf", import.meta.url), "utf8");
  const policyStart = terraform.indexOf('resource "aws_iam_role_policy" "security_agent_worker"');
  const policy = terraform.slice(policyStart, terraform.indexOf("\nresource ", policyStart + 1));
  assert.match(terraform, /system:serviceaccount:agentsec:zasp-security-agent/);
  assert.match(policy, /postgres-security-agent-worker-dsn/);
  assert.match(policy, /openrouter-security-agent-api-key/);
  assert.match(policy, /secretsmanager:DescribeSecret.*secretsmanager:GetSecretValue/s);
  assert.match(policy, /kms:EncryptionContext:SecretARN/);
  assert.doesNotMatch(policy, /Resource\s*=\s*"\*"|s3:|sqs:|es:|sts:/);
  assert.match(await readFile(new URL("../staging/outputs.tf", import.meta.url), "utf8"), /output "security_agent_worker_role_arn"/);
});

test("release runs temporary policy actions with a separate signing identity", async () => {
  const resources = await renderRelease(release);
  const deployment = one(resources, "Deployment", "agentsec-security-agent-action");
  const pod = deployment.spec.template.spec;
  const container = pod.containers[0];

  assert.equal(deployment.spec.replicas, 2);
  assert.equal(pod.serviceAccountName, "zasp-security-agent-action");
  assert.equal(one(resources, "ServiceAccount", "zasp-security-agent-action").metadata.annotations["eks.amazonaws.com/role-arn"], "arn:aws:iam::123456789012:role/zasp-production-security-agent-action-worker");
  assert.deepEqual(envOf(deployment), {
    DATABASE_PROVIDER: "neon",
    ZASP_WORKER_MODE: "security-agent-action",
    ZASP_DATABASE_AUTHORITY: "zasp_security_agent_action_worker",
    ZASP_WORKER_ID: "fieldRef:metadata.name",
    ZASP_POLL_INTERVAL: "1s",
    ZASP_LEASE_DURATION: "60s",
    ZASP_BATCH_SIZE: "8",
    ZASP_SHUTDOWN_TIMEOUT: "20s",
    ZASP_GATEWAY_SIGNING_KEY_ID: "gateway-key-01",
    ZASP_GATEWAY_SIGNING_PRIVATE_KEY_FILE: "/var/run/secrets/zasp-security-agent-action/gateway-signing-private-key",
  });
  assert.match(container.args[0], /export ZASP_POSTGRES_DSN="\$\(cat \/var\/run\/secrets\/zasp-security-agent-action\/postgres-dsn\)"/);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-security-agent-action-secrets").spec.secretObjects[0].data.length, 2);
  assert.equal(one(resources, "Service", "agentsec-security-agent-action").spec.ports[0].port, 8081);
  assert.equal(one(resources, "PodDisruptionBudget", "agentsec-security-agent-action").spec.minAvailable, 1);
  assert.equal(one(resources, "HorizontalPodAutoscaler", "agentsec-security-agent-action").spec.maxReplicas, 6);
  assert.equal(one(resources, "ServiceMonitor", "agentsec-security-agent-action").spec.endpoints[0].path, "/metrics");
  assert.match(JSON.stringify(one(resources, "PrometheusRule", "zasp-production-slos")), /ZaspSecurityAgentActionUnavailable.*agentsec-security-agent-action/);

  const terraform = await readFile(new URL("../staging/main.tf", import.meta.url), "utf8");
  const policyStart = terraform.indexOf('resource "aws_iam_role_policy" "security_agent_action_worker"');
  const policy = terraform.slice(policyStart, terraform.indexOf("\nresource ", policyStart + 1));
  assert.match(policy, /postgres-security-agent-action-worker-dsn/);
  assert.match(policy, /gateway-policy-signing-private-key/);
  assert.doesNotMatch(policy, /Resource\s*=\s*"\*"|s3:|sqs:|es:|sts:/);
});

test("release deploys the central policy writer with one exact signing identity", async () => {
  const resources = await renderRelease(release);
  const deployment = one(resources, "Deployment", "agentsec-policy-deployment");
  const pod = deployment.spec.template.spec;
  const container = pod.containers[0];

  assert.equal(deployment.spec.replicas, 2);
  assert.equal(pod.serviceAccountName, "zasp-policy-deployment");
  assert.equal(one(resources, "ServiceAccount", "zasp-policy-deployment").metadata.annotations["eks.amazonaws.com/role-arn"], "arn:aws:iam::123456789012:role/zasp-production-policy-deployment-worker");
  assert.deepEqual(envOf(deployment), {
    DATABASE_PROVIDER: "neon",
    ZASP_WORKER_MODE: "policy-deployment",
    ZASP_DATABASE_AUTHORITY: "zasp_policy_deployment_worker",
    ZASP_WORKER_ID: "fieldRef:metadata.name",
    ZASP_POLL_INTERVAL: "1s",
    ZASP_LEASE_DURATION: "60s",
    ZASP_BATCH_SIZE: "8",
    ZASP_SHUTDOWN_TIMEOUT: "20s",
    ZASP_GATEWAY_SIGNING_KEY_ID: "gateway-key-01",
    ZASP_GATEWAY_SIGNING_PRIVATE_KEY_FILE: "/var/run/secrets/zasp-policy-deployment/gateway-signing-private-key",
  });
  assert.match(container.args[0], /export ZASP_POSTGRES_DSN="\$\(cat \/var\/run\/secrets\/zasp-policy-deployment\/postgres-dsn\)"/);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-policy-deployment-secrets").spec.secretObjects[0].data.length, 2);
  assert.equal(one(resources, "Service", "agentsec-policy-deployment").spec.ports[0].port, 8081);
  assert.equal(one(resources, "PodDisruptionBudget", "agentsec-policy-deployment").spec.minAvailable, 1);
  assert.equal(one(resources, "HorizontalPodAutoscaler", "agentsec-policy-deployment").spec.maxReplicas, 6);
  assert.equal(one(resources, "ServiceMonitor", "agentsec-policy-deployment").spec.endpoints[0].path, "/metrics");
  assert.match(JSON.stringify(one(resources, "PrometheusRule", "zasp-production-slos")), /ZaspPolicyDeploymentUnavailable.*agentsec-policy-deployment/);

  const network = one(resources, "NetworkPolicy", "policy-deployment-database");
  assert.deepEqual(network.spec.podSelector.matchLabels, { "app.kubernetes.io/name": "agentsec-policy-deployment" });
  assert.deepEqual(network.spec.egress[0].ports, [{ protocol: "TCP", port: 5432 }]);

  const terraform = await readFile(new URL("../staging/main.tf", import.meta.url), "utf8");
  const policyStart = terraform.indexOf('resource "aws_iam_role_policy" "policy_deployment_worker"');
  const policy = terraform.slice(policyStart, terraform.indexOf("\nresource ", policyStart + 1));
  assert.match(policy, /postgres-policy-deployment-worker-dsn/);
  assert.match(policy, /gateway-policy-signing-private-key/);
  assert.doesNotMatch(policy, /Resource\s*=\s*"\*"|s3:|sqs:|es:|sts:/);
});

test("release applies non-root rollout, zone and host spread, drain, PDB, and default-deny policies", async () => {
  const resources = await renderRelease(release);
  const workloadNames = ["agentsec-api", "agentsec-attack-lab-controller", "agentsec-attack-lab-outbox", "agentsec-attack-lab-proxy", "agentsec-discovery-scheduler", "agentsec-discovery-worker", "agentsec-event-ingest", "agentsec-gateway-control", "agentsec-outbox-publisher", "agentsec-policy-deployment", "agentsec-projection-graph", "agentsec-projection-risk", "agentsec-projection-search", "agentsec-recovery-backup", "agentsec-recovery-backup-outbox", "agentsec-recovery-restore", "agentsec-recovery-restore-outbox", "agentsec-red-team-adapter", "agentsec-red-team-outbox", "agentsec-red-team-worker", "agentsec-runtime-archive", "agentsec-runtime-complete", "agentsec-runtime-coordinator", "agentsec-runtime-correlation", "agentsec-runtime-index", "agentsec-runtime-outbox", "agentsec-runtime-projection", "agentsec-security-agent", "agentsec-security-agent-action", "nango", "otel-collector", "web"];
  assert.deepEqual(resources.filter(({ kind }) => kind === "Deployment").map(({ metadata }) => metadata.name).sort(), workloadNames);
  assert.deepEqual(resources.filter(({ kind }) => kind === "Service").map(({ metadata }) => metadata.name).sort(), workloadNames);
  for (const name of workloadNames) {
    const deployment = one(resources, "Deployment", name);
    assert.deepEqual(deployment.spec.strategy.rollingUpdate, { maxSurge: 1, maxUnavailable: 0 });
    assert.equal(deployment.spec.template.spec.securityContext.seccompProfile.type, "RuntimeDefault");
    if (["agentsec-red-team-adapter", "agentsec-red-team-worker"].includes(name)) assert.equal(deployment.spec.template.spec.containers[0].securityContext.runAsUser, 1000);
    else if (name !== "nango") assert.equal(deployment.spec.template.spec.containers[0].securityContext.runAsUser, 65532);
    else assert.equal(deployment.spec.template.spec.containers[0].securityContext.runAsNonRoot, true);
    assert.equal(deployment.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem, true);
    assert.equal(deployment.spec.template.spec.containers[0].lifecycle.preStop.exec.command.at(-1), "sleep 10");
    if (name !== "web" && name !== "nango" && name !== "otel-collector") {
      const shutdown = deployment.spec.template.spec.containers[0].env.find(({ name: key }) => ["ZASP_SHUTDOWN_TIMEOUT", "ZASP_EVENT_INGEST_SHUTDOWN_TIMEOUT", "ZASP_GATEWAY_CONTROL_SHUTDOWN_TIMEOUT", "ZASP_RED_TEAM_ADAPTER_SHUTDOWN_TIMEOUT", "ZASP_ATTACK_LAB_PROXY_SHUTDOWN_TIMEOUT"].includes(key));
      assert.equal(shutdown.value, name === "agentsec-security-agent" || name === "agentsec-security-agent-action" || name === "agentsec-policy-deployment" || name.startsWith("agentsec-recovery-") ? "20s" : "15s");
      assert.ok(10 + Number.parseInt(shutdown.value, 10) + 5 <= deployment.spec.template.spec.terminationGracePeriodSeconds);
    }
    assert.deepEqual(deployment.spec.template.spec.topologySpreadConstraints.map(({ topologyKey }) => topologyKey), ["topology.kubernetes.io/zone", "kubernetes.io/hostname"]);
    assert.equal(one(resources, "PodDisruptionBudget", name).spec.minAvailable, 1);
  }
  const policies = resources.filter(({ kind }) => kind === "NetworkPolicy");
  assert.ok(policies.some(({ metadata }) => metadata.name === "default-deny"));
  assert.ok(policies.some(({ metadata }) => metadata.name === "web-from-ingress"));
  assert.ok(policies.some(({ metadata }) => metadata.name === "api-from-ingress"));
  assert.ok(policies.some(({ metadata }) => metadata.name === "internal-monitoring"));
  const scheduler = one(resources, "Deployment", "agentsec-discovery-scheduler");
  const schedulerEnv = Object.fromEntries(scheduler.spec.template.spec.containers[0].env.map(({ name, value }) => [name, value]));
  assert.equal(schedulerEnv.ZASP_WORKER_MODE, "scheduler");
  assert.equal(schedulerEnv.ZASP_DATABASE_AUTHORITY, "zasp_discovery_scheduler");
  assert.equal(schedulerEnv.ZASP_DISCOVERY_PARSER_VERSION, release.discovery.parserVersion);
  assert.equal(schedulerEnv.ZASP_DISCOVERY_TOOL_VERSION, release.discovery.toolVersion);
  assert.equal(scheduler.spec.template.spec.containers[0].env.find(({ name }) => name === "ZASP_WORKER_ID").valueFrom.fieldRef.fieldPath, "metadata.name");
  assert.doesNotMatch(JSON.stringify(scheduler), /ZASP_DISCOVERY_QUEUE_URL|ZASP_OPENSEARCH_ENDPOINT|ZASP_NEO4J_URI|ZASP_CONNECTOR_/);
  const search = one(resources, "Deployment", "agentsec-projection-search");
  const searchEnv = Object.fromEntries(search.spec.template.spec.containers[0].env.map(({ name, value }) => [name, value]));
  assert.deepEqual(Object.fromEntries(Object.entries(searchEnv).filter(([name]) => name !== "ZASP_WORKER_ID")), {
    DATABASE_PROVIDER: "neon",
    ZASP_WORKER_MODE: "projection-search", ZASP_DATABASE_AUTHORITY: "zasp_projection_search_worker", ZASP_POLL_INTERVAL: "1s", ZASP_LEASE_DURATION: "30s", ZASP_BATCH_SIZE: "8", ZASP_SHUTDOWN_TIMEOUT: "15s",
    ZASP_AWS_REGION: release.projectionSearch.awsRegion, ZASP_PROJECTION_ROLE_ARN: release.projectionSearch.roleArn, ZASP_PROJECTION_WEB_IDENTITY_TOKEN_FILE: release.projectionSearch.webIdentityTokenFile,
    ZASP_OPENSEARCH_ENDPOINT: release.projectionSearch.endpoint, ZASP_OPENSEARCH_INDEX: release.projectionSearch.index,
  });
  assert.equal(search.spec.template.spec.serviceAccountName, "zasp-projection-search");
  assert.equal(one(resources, "ServiceAccount", "zasp-projection-search").metadata.annotations["eks.amazonaws.com/role-arn"], release.projectionSearch.roleArn);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-projection-search-secrets").spec.secretObjects[0].data.length, 1);
  assert.doesNotMatch(JSON.stringify(search), /ZASP_NEO4J|ZASP_CONNECTOR_|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY/);
  assert.equal(resources.some(({ kind, metadata }) => kind === "Deployment" && metadata?.name === "runtime-gateway"), false);
  assert.deepEqual(one(resources, "Service", "otel-collector").spec.ports.map(({ port }) => port), [4317, 4318, 13133, 8888]);
});

test("release ships the complete v15 runtime data plane behind exact workload authorities", async () => {
  const resources = await renderRelease(release);
  const expected = [
    ["agentsec-event-ingest", "eventIngest", "zasp-runtime-ingest", release.runtime.eventIngestRoleArn],
    ["agentsec-gateway-control", "gatewayControl", "zasp-gateway-control", release.runtime.gatewayControlRoleArn],
    ["agentsec-runtime-outbox", "agentsecWorker", "zasp-runtime-outbox", release.runtime.outboxRoleArn],
    ["agentsec-runtime-coordinator", "agentsecWorker", "zasp-runtime-coordinator", release.runtime.coordinatorRoleArn],
    ["agentsec-runtime-archive", "agentsecWorker", "zasp-runtime-archive", release.runtime.archiveRoleArn],
    ["agentsec-runtime-index", "agentsecWorker", "zasp-runtime-index", release.runtime.indexRoleArn],
    ["agentsec-runtime-correlation", "agentsecWorker", "zasp-runtime-correlation", release.runtime.correlationRoleArn],
    ["agentsec-runtime-projection", "agentsecWorker", "zasp-runtime-projection", release.runtime.projectionRoleArn],
    ["agentsec-runtime-complete", "agentsecWorker", "zasp-runtime-complete", release.runtime.completeRoleArn],
  ];
  for (const [name, imageKey, serviceAccount, roleArn] of expected) {
    const deployment = one(resources, "Deployment", name);
    const pod = deployment.spec.template.spec;
    assert.equal(pod.serviceAccountName, serviceAccount);
    assert.equal(pod.containers[0].image, release.images[imageKey]);
    assert.equal(one(resources, "ServiceAccount", serviceAccount).metadata.annotations?.["eks.amazonaws.com/role-arn"], roleArn);
    assert.equal(pod.automountServiceAccountToken, false);
    assert.equal(pod.containers[0].securityContext.readOnlyRootFilesystem, true);
  }
  const modes = new Map([
    ["agentsec-runtime-outbox", ["runtime-outbox", "zasp_outbox_worker"]],
    ["agentsec-runtime-coordinator", ["runtime-coordinator", "zasp_runtime_coordinator"]],
    ["agentsec-runtime-archive", ["runtime-archive", "zasp_runtime_archive_worker"]],
    ["agentsec-runtime-index", ["runtime-index", "zasp_runtime_index_worker"]],
    ["agentsec-runtime-correlation", ["runtime-correlation", "zasp_runtime_correlation_worker"]],
    ["agentsec-runtime-projection", ["runtime-projection", "zasp_runtime_projection_worker"]],
    ["agentsec-runtime-complete", ["runtime-complete", "zasp_runtime_coordinator"]],
  ]);
  for (const [name, [mode, authority]] of modes) {
    const env = envOf(one(resources, "Deployment", name));
    assert.equal(env.ZASP_WORKER_MODE, mode);
    assert.equal(env.ZASP_DATABASE_AUTHORITY, authority);
    assert.equal(env.AWS_ACCESS_KEY_ID, undefined);
    assert.equal(env.AWS_SECRET_ACCESS_KEY, undefined);
    assert.equal(env.AWS_SESSION_TOKEN, undefined);
  }
  for (const workload of ["agentsec-runtime-correlation", "agentsec-runtime-projection"]) {
    const graphEnv = envOf(one(resources, "Deployment", workload));
    assert.equal(graphEnv.ZASP_PROJECTION_SECRET_PREFIX, release.projectionGraph.secretPrefix);
    assert.equal(graphEnv.ZASP_NEO4J_URI, release.projectionGraph.endpoint);
    assert.equal(graphEnv.ZASP_NEO4J_CREDENTIAL_REFERENCE, release.projectionGraph.credentialReference);
    assert.equal(graphEnv.ZASP_NEO4J_EXPECTED_PRINCIPAL, release.projectionGraph.expectedPrincipal);
    assert.equal(graphEnv.ZASP_NEO4J_EXPECTED_ROLE, release.projectionGraph.expectedRole);
  }
  assert.deepEqual(envOf(one(resources, "Deployment", "agentsec-gateway-control")), {
    DATABASE_PROVIDER: "neon",
    ZASP_GATEWAY_CONTROL_MAX_BODY_BYTES: "65536", ZASP_GATEWAY_CONTROL_OPERATION_TIMEOUT: "5s",
    ZASP_GATEWAY_CONTROL_READINESS_TTL: "30s", ZASP_GATEWAY_CONTROL_SHUTDOWN_TIMEOUT: "15s",
  });
  assert.deepEqual(envOf(one(resources, "Deployment", "agentsec-event-ingest")), {
    DATABASE_PROVIDER: "neon",
    ZASP_AWS_REGION: release.runtime.awsRegion, ZASP_EVENT_INGEST_ROLE_ARN: release.runtime.eventIngestRoleArn,
    ZASP_EVENT_INGEST_WEB_IDENTITY_TOKEN_FILE: release.runtime.webIdentityTokenFile,
    ZASP_RUNTIME_RAW_BUCKET: release.runtime.rawBucket, ZASP_RUNTIME_RAW_BUCKET_OWNER: release.runtime.rawBucketOwner,
    ZASP_EVIDENCE_ENCRYPTION: "aws-kms", ZASP_RUNTIME_RAW_KMS_KEY_ARN: release.runtime.rawKMSKeyArn, ZASP_EVENT_INGEST_MAX_BYTES: "67108864",
    ZASP_EVENT_INGEST_OPERATION_TIMEOUT: "10s", ZASP_EVENT_INGEST_SHUTDOWN_TIMEOUT: "15s",
    ZASP_EVENT_INGEST_RECONCILER_ID: "fieldRef:metadata.name", ZASP_EVENT_INGEST_RECONCILIATION_INTERVAL: "1s",
  });
});

test("release gives the runtime data plane bounded ingress and dependency egress", async () => {
  const resources = await renderRelease(release);
  for (const [policyName, workload] of [["event-ingest-from-ingress", "agentsec-event-ingest"], ["gateway-control-from-ingress", "agentsec-gateway-control"]]) {
    const policy = one(resources, "NetworkPolicy", policyName);
    assert.deepEqual(policy.spec.podSelector.matchLabels, { "app.kubernetes.io/name": workload });
    assert.deepEqual(policy.spec.ingress[0].ports, [{ protocol: "TCP", port: 8080 }]);
  }
  const gateway = one(resources, "NetworkPolicy", "gateway-control-database");
  assert.deepEqual(gateway.spec.egress, [{ to: [{ ipBlock: { cidr: "10.30.0.0/24" } }], ports: [{ protocol: "TCP", port: 5432 }] }]);
  const monitoring = one(resources, "NetworkPolicy", "task6-runtime-monitoring");
  assert.deepEqual(monitoring.spec.podSelector.matchExpressions[0].values.sort(), ["agentsec-event-ingest", "agentsec-gateway-control", "agentsec-runtime-archive", "agentsec-runtime-complete", "agentsec-runtime-coordinator", "agentsec-runtime-correlation", "agentsec-runtime-index", "agentsec-runtime-outbox", "agentsec-runtime-projection"].sort());
  assert.deepEqual(monitoring.spec.ingress[0].ports, [{ protocol: "TCP", port: 8081 }]);
  for (const name of ["event-ingest-dependencies", "runtime-outbox-dependencies", "runtime-coordinator-dependencies", "runtime-stage-dependencies", "runtime-index-dependencies"]) {
    const policy = one(resources, "NetworkPolicy", name);
    const rendered = JSON.stringify(policy);
    assert.doesNotMatch(rendered, /0\.0\.0\.0\/0|::\/0/);
    const cidrs = policy.spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr));
    assert.ok(cidrs.includes("10.30.0.0/24"));
    for (const cidr of release.runtime.egressCIDRs) assert.ok(cidrs.includes(cidr));
    for (const cidr of release.awsS3CIDRs) assert.equal(cidrs.includes(cidr), ["event-ingest-dependencies", "runtime-stage-dependencies", "runtime-index-dependencies"].includes(name));
    assert.equal(cidrs.includes("10.50.0.0/24"), name === "runtime-index-dependencies");
  }
  const correlationGraph = one(resources, "NetworkPolicy", "runtime-correlation-graph");
  assert.deepEqual(correlationGraph.spec.podSelector.matchLabels, { "app.kubernetes.io/name": "agentsec-runtime-correlation" });
  assert.deepEqual(correlationGraph.spec.egress, [{ to: [{ ipBlock: { cidr: release.projectionGraph.endpointCIDR } }], ports: [{ protocol: "TCP", port: 7687 }] }]);
  const riskGraph = one(resources, "NetworkPolicy", "runtime-projection-graph");
  assert.deepEqual(riskGraph.spec.podSelector.matchLabels, { "app.kubernetes.io/name": "agentsec-runtime-projection" });
  assert.deepEqual(riskGraph.spec.egress, [{ to: [{ ipBlock: { cidr: release.projectionGraph.endpointCIDR } }], ports: [{ protocol: "TCP", port: 7687 }] }]);
});

test("release monitors, scales, and independently alerts every runtime workload", async () => {
  const resources = await renderRelease(release);
  const workloads = ["agentsec-event-ingest", "agentsec-gateway-control", "agentsec-runtime-outbox", "agentsec-runtime-coordinator", "agentsec-runtime-archive", "agentsec-runtime-index", "agentsec-runtime-correlation", "agentsec-runtime-projection", "agentsec-runtime-complete"];
  const rules = one(resources, "PrometheusRule", "zasp-production-slos").spec.groups.flatMap(({ rules: groupRules }) => groupRules);
  for (const name of workloads) {
    const hpa = one(resources, "HorizontalPodAutoscaler", name);
    assert.equal(hpa.spec.scaleTargetRef.name, name);
    assert.equal(hpa.spec.minReplicas, 2);
    assert.equal(hpa.spec.maxReplicas, 10);
    assert.deepEqual(one(resources, "ServiceMonitor", name).spec.endpoints, [{ interval: "30s", path: "/metrics", port: "internal", scrapeTimeout: "5s" }]);
    const alert = rules.find(({ labels, expr }) => labels?.workload === name && expr.includes(`deployment="${name}"`));
    assert.ok(alert, `${name} availability alert`);
    assert.match(alert.expr, /absent\(/);
  }
  const readiness = rules.find(({ alert }) => alert === "ZaspTask6RuntimeDependencyNotReady");
  assert.ok(readiness.expr.includes('service=~"agentsec-(event-ingest|gateway-control|runtime-'));
});

test("release mounts distinct risk and graph projections behind exact DB, Neo4j, and schema authorities", async () => {
  const resources = await renderRelease(release);
  const risk = one(resources, "Deployment", "agentsec-projection-risk");
  const riskEnv = Object.fromEntries(risk.spec.template.spec.containers[0].env.map(({ name, value }) => [name, value]));
  assert.deepEqual(Object.fromEntries(Object.entries(riskEnv).filter(([name]) => name !== "ZASP_WORKER_ID")), {
    DATABASE_PROVIDER: "neon",
    ZASP_WORKER_MODE: "projection-risk", ZASP_DATABASE_AUTHORITY: "zasp_projection_risk_worker", ZASP_POLL_INTERVAL: "1s", ZASP_LEASE_DURATION: "30s", ZASP_BATCH_SIZE: "8", ZASP_SHUTDOWN_TIMEOUT: "15s",
  });
  assert.equal(risk.spec.template.spec.serviceAccountName, "zasp-projection-risk");
  assert.doesNotMatch(JSON.stringify(risk), /ZASP_AWS_REGION|ZASP_PROJECTION_ROLE_ARN|ZASP_OPENSEARCH|ZASP_NEO4J|web-identity/);

  const graph = one(resources, "Deployment", "agentsec-projection-graph");
  const graphPod = graph.spec.template.spec;
  const graphEnv = Object.fromEntries(graphPod.containers[0].env.map(({ name, value }) => [name, value]));
  assert.deepEqual(Object.fromEntries(Object.entries(graphEnv).filter(([name]) => name !== "ZASP_WORKER_ID")), {
    DATABASE_PROVIDER: "neon",
    ZASP_WORKER_MODE: "projection-graph", ZASP_DATABASE_AUTHORITY: "zasp_projection_graph_worker", ZASP_POLL_INTERVAL: "1s", ZASP_LEASE_DURATION: "30s", ZASP_BATCH_SIZE: "8", ZASP_SHUTDOWN_TIMEOUT: "15s",
    ZASP_AWS_REGION: release.projectionGraph.awsRegion, ZASP_PROJECTION_ROLE_ARN: release.projectionGraph.roleArn, ZASP_PROJECTION_WEB_IDENTITY_TOKEN_FILE: release.projectionGraph.webIdentityTokenFile,
    ZASP_PROJECTION_SECRET_PREFIX: release.projectionGraph.secretPrefix, ZASP_NEO4J_URI: release.projectionGraph.endpoint, ZASP_NEO4J_CREDENTIAL_REFERENCE: release.projectionGraph.credentialReference,
    ZASP_NEO4J_EXPECTED_PRINCIPAL: release.projectionGraph.expectedPrincipal, ZASP_NEO4J_EXPECTED_ROLE: release.projectionGraph.expectedRole,
  });
  assert.equal(graphPod.serviceAccountName, "zasp-projection-graph");
  assert.equal(one(resources, "ServiceAccount", "zasp-projection-risk").metadata.annotations["eks.amazonaws.com/role-arn"], release.projectionRisk.roleArn);
  assert.equal(one(resources, "ServiceAccount", "zasp-projection-graph").metadata.annotations["eks.amazonaws.com/role-arn"], release.projectionGraph.roleArn);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-projection-risk-secrets").spec.secretObjects[0].data.length, 1);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-projection-graph-secrets").spec.secretObjects[0].data.length, 1);
  assert.equal(resources.some(({ kind, metadata }) => kind === "Job" && metadata.name === "agentsec-neo4j-schema-v1"), false);
  const graphInit = one(resources, "Job", "agentsec-projection-graph-init-v1");
  const searchInit = one(resources, "Job", "agentsec-projection-search-init-v1");
  for (const init of [graphInit, searchInit]) {
    assert.equal(init.metadata.annotations["helm.sh/hook"], "pre-install,pre-upgrade");
    assert.equal(init.metadata.annotations["helm.sh/hook-weight"], "-7");
    assert.equal(init.spec.backoffLimit, 0);
    assert.equal(init.spec.activeDeadlineSeconds, 60);
    assert.equal(init.spec.template.spec.containers[0].image, release.images.agentsecWorker);
    assert.deepEqual(init.spec.template.spec.containers[0].volumeMounts, [{ name: "projection-init-web-identity", mountPath: "/var/run/secrets/eks.amazonaws.com/serviceaccount", readOnly: true }]);
  }
  assert.deepEqual(envOf(graphInit), {
    ZASP_WORKER_MODE: "projection-graph-init", ZASP_AWS_REGION: release.projectionGraph.awsRegion, ZASP_PROJECTION_INIT_ROLE_ARN: release.projectionGraph.initRoleArn,
    ZASP_PROJECTION_INIT_WEB_IDENTITY_TOKEN_FILE: release.projectionGraph.webIdentityTokenFile, ZASP_PROJECTION_INIT_TIMEOUT: "20s",
    ZASP_PROJECTION_SECRET_PREFIX: release.projectionGraph.secretPrefix, ZASP_NEO4J_URI: release.projectionGraph.endpoint, ZASP_NEO4J_SCHEMA_CREDENTIAL_REFERENCE: release.projectionGraph.schemaCredentialReference,
  });
  assert.deepEqual(envOf(searchInit), {
    ZASP_WORKER_MODE: "projection-search-init", ZASP_AWS_REGION: release.projectionSearch.awsRegion, ZASP_PROJECTION_INIT_ROLE_ARN: release.projectionSearch.initRoleArn,
    ZASP_RUNTIME_SESSION_INDEX: "zasp-runtime-sessions-v1",
    ZASP_PROJECTION_INIT_WEB_IDENTITY_TOKEN_FILE: release.projectionSearch.webIdentityTokenFile, ZASP_PROJECTION_INIT_TIMEOUT: "20s",
    ZASP_OPENSEARCH_ENDPOINT: release.projectionSearch.endpoint, ZASP_OPENSEARCH_INDEX: release.projectionSearch.index,
  });
  assert.equal(graphInit.spec.template.spec.serviceAccountName, "agentsec-projection-graph-init");
  assert.equal(searchInit.spec.template.spec.serviceAccountName, "agentsec-projection-search-init");
  assert.notEqual(one(resources, "ServiceAccount", "agentsec-projection-graph-init").metadata.annotations["eks.amazonaws.com/role-arn"], release.projectionGraph.roleArn);
  assert.notEqual(one(resources, "ServiceAccount", "agentsec-projection-search-init").metadata.annotations["eks.amazonaws.com/role-arn"], release.projectionSearch.roleArn);
  for (const name of ["agentsec-projection-risk", "agentsec-projection-graph", "agentsec-projection-search"]) {
    assert.equal(one(resources, "HorizontalPodAutoscaler", name).spec.maxReplicas, 10);
    assert.equal(one(resources, "ServiceMonitor", name).spec.endpoints[0].path, "/metrics");
  }
});

test("release isolates the discovery outbox publisher behind exact DB, queue, and web-identity authority", async () => {
  const resources = await renderRelease(release);
  const deployment = one(resources, "Deployment", "agentsec-outbox-publisher");
  const pod = deployment.spec.template.spec;
  const container = pod.containers[0];
  const env = Object.fromEntries(container.env.map(({ name, value }) => [name, value]));
  assert.deepEqual(Object.fromEntries(Object.entries(env).filter(([name]) => name !== "ZASP_WORKER_ID")), {
    DATABASE_PROVIDER: "neon",
    ZASP_WORKER_MODE: "outbox", ZASP_DATABASE_AUTHORITY: "zasp_outbox_worker", ZASP_POLL_INTERVAL: "1s", ZASP_LEASE_DURATION: "30s", ZASP_BATCH_SIZE: "10", ZASP_SHUTDOWN_TIMEOUT: "15s",
    ZASP_QUEUE_ENCRYPTION: "provider-managed", ZASP_DISCOVERY_QUEUE_URL: release.outbox.queueURL, ZASP_AWS_REGION: release.outbox.awsRegion, ZASP_OUTBOX_ROLE_ARN: release.outbox.roleArn, ZASP_OUTBOX_WEB_IDENTITY_TOKEN_FILE: release.outbox.webIdentityTokenFile,
  });
  assert.equal(pod.serviceAccountName, "zasp-outbox-publisher");
  assert.equal(one(resources, "ServiceAccount", "zasp-outbox-publisher").metadata.annotations["eks.amazonaws.com/role-arn"], release.outbox.roleArn);
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-outbox-secrets").spec.secretObjects[0].data.length, 1);
  assert.equal(container.env.find(({ name }) => name === "ZASP_WORKER_ID").valueFrom.fieldRef.fieldPath, "metadata.name");
  assert.equal(pod.automountServiceAccountToken, false);
  assert.deepEqual(container.volumeMounts.find(({ name }) => name === "outbox-web-identity"), { name: "outbox-web-identity", mountPath: "/var/run/secrets/eks.amazonaws.com/serviceaccount", readOnly: true });
  assert.deepEqual(one(resources, "NetworkPolicy", "outbox-dependencies").spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr)).sort(), ["10.30.0.0/24", ...release.outbox.egressCIDRs].sort());
  assert.doesNotMatch(JSON.stringify(deployment), /AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|ZASP_PROJECTION_|ZASP_CONNECTOR_/);
  assert.equal(one(resources, "HorizontalPodAutoscaler", "agentsec-outbox-publisher").spec.maxReplicas, 6);
  assert.equal(one(resources, "HorizontalPodAutoscaler", "agentsec-discovery-scheduler").spec.maxReplicas, 6);
  assert.equal(one(resources, "ServiceMonitor", "agentsec-outbox-publisher").spec.endpoints[0].path, "/metrics");
  assert.equal(one(resources, "ServiceMonitor", "agentsec-discovery-scheduler").spec.endpoints[0].path, "/metrics");
});

test("release mounts one readiness-gated discovery worker with exact provider and artifact authority", async () => {
  const resources = await renderRelease(release);
  const deployment = one(resources, "Deployment", "agentsec-discovery-worker");
  const pod = deployment.spec.template.spec;
  const container = pod.containers[0];
  const env = Object.fromEntries(container.env.map(({ name, value }) => [name, value]));
  assert.deepEqual(Object.fromEntries(Object.entries(env).filter(([name]) => name !== "ZASP_WORKER_ID")), {
    DATABASE_PROVIDER: "neon",
    ZASP_WORKER_MODE: "discovery", ZASP_DATABASE_AUTHORITY: "zasp_discovery_worker", ZASP_POLL_INTERVAL: "1s", ZASP_LEASE_DURATION: "30s", ZASP_BATCH_SIZE: "8", ZASP_SHUTDOWN_TIMEOUT: "15s",
    ZASP_EVIDENCE_ENCRYPTION: "aws-kms", ZASP_QUEUE_ENCRYPTION: "provider-managed", ZASP_DISCOVERY_QUEUE_URL: release.discovery.queueURL, ZASP_AWS_REGION: release.discovery.awsRegion,
    ZASP_EVIDENCE_BUCKET: release.discovery.evidenceBucket, ZASP_EVIDENCE_BUCKET_OWNER: release.discovery.evidenceBucketOwner, ZASP_EVIDENCE_KMS_KEY_ARN: release.discovery.evidenceKMSKeyArn,
    ZASP_DISCOVERY_ROLE_ARN: release.discovery.roleArn, ZASP_DISCOVERY_WEB_IDENTITY_TOKEN_FILE: release.discovery.webIdentityTokenFile, ZASP_DISCOVERY_SECRET_PREFIX: release.discovery.secretPrefix,
    ZASP_DISCOVERY_AWS_COLLECTOR_VERSION: release.discovery.awsCollectorVersion, ZASP_DISCOVERY_KUBERNETES_COLLECTOR_VERSION: release.discovery.kubernetesCollectorVersion,
    ZASP_DISCOVERY_GITHUB_COLLECTOR_VERSION: release.discovery.githubCollectorVersion, ZASP_DISCOVERY_OKTA_COLLECTOR_VERSION: release.discovery.oktaCollectorVersion,
    ZASP_NANGO_BASE_URL: "http://nango.agentsec.svc.cluster.local:3003", ZASP_NANGO_SERVICE_SECRET_REFERENCE: "ref:nango/service-key-0001", ZASP_NANGO_ENVIRONMENT: "prod",
    ZASP_DISCOVERY_PARSER_VERSION: release.discovery.parserVersion, ZASP_DISCOVERY_TOOL_VERSION: release.discovery.toolVersion,
    ZASP_KUBERNETES_EGRESS_CIDRS: release.connectorEgressCIDRs.kubernetes.join(","),
    ZASP_GITHUB_APP_ID: release.discovery.githubAppID, ZASP_GITHUB_PRIVATE_KEY_REFERENCE: release.discovery.githubPrivateKeyReference,
    ZASP_OKTA_CLIENT_ID: release.discovery.oktaClientID, ZASP_OKTA_CLIENT_SECRET_REFERENCE: release.discovery.oktaClientSecretReference,
    ZASP_PROVIDER_TIMEOUT: release.discovery.providerTimeout, ZASP_DISCOVERY_READINESS_TIMEOUT: release.discovery.readinessTimeout,
  });
  // The optional Microsoft and Salesforce collectors are off in a release
  // that does not name them: neither the worker nor the API receives a version.
  for (const workload of resources.filter(({ kind }) => ["Deployment", "Job", "CronJob"].includes(kind))) {
    assert.doesNotMatch(JSON.stringify(workload), /ZASP_DISCOVERY_(?:MICROSOFT|SALESFORCE)_COLLECTOR_VERSION/, workload.metadata.name);
  }
  assert.equal(pod.serviceAccountName, "zasp-discovery-worker");
  assert.equal(pod.automountServiceAccountToken, false);
  assert.equal(container.env.find(({ name }) => name === "ZASP_WORKER_ID").valueFrom.fieldRef.fieldPath, "metadata.name");
  assert.deepEqual(container.volumeMounts.find(({ name }) => name === "discovery-web-identity"), { name: "discovery-web-identity", mountPath: "/var/run/secrets/eks.amazonaws.com/serviceaccount", readOnly: true });
  assert.deepEqual(pod.volumes.find(({ name }) => name === "discovery-web-identity").projected.sources, [{ serviceAccountToken: { audience: "sts.amazonaws.com", expirationSeconds: 900, path: "token" } }]);
  assert.deepEqual(container.volumeMounts.find(({ name }) => name === "nango-service-key"), {
    name: "nango-service-key", mountPath: "/var/run/secrets/zasp-nango", readOnly: true,
  });
  assert.deepEqual(pod.volumes.find(({ name }) => name === "nango-service-key"), {
    name: "nango-service-key",
    secret: { secretName: release.nango.storageSecretName, defaultMode: 288, items: [{ key: "service-key", path: "service-key", mode: 288 }] },
  });
  assert.equal(one(resources, "SecretProviderClass", "zasp-production-worker-secrets").spec.secretObjects[0].data.length, 1);
  assert.deepEqual(one(resources, "NetworkPolicy", "discovery-worker-dependencies").spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr)).sort(), ["10.30.0.0/24", ...Object.values(release.connectorEgressCIDRs).flat(), ...release.awsS3CIDRs].sort());
  const hpa = one(resources, "HorizontalPodAutoscaler", "agentsec-discovery-worker");
  assert.equal(hpa.spec.minReplicas, 2);
  assert.equal(hpa.spec.maxReplicas, 10);
  assert.equal(hpa.spec.scaleTargetRef.name, "agentsec-discovery-worker");
  assert.doesNotMatch(JSON.stringify(deployment), /AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|AWS_SESSION_TOKEN|ZASP_CONNECTOR_|ZASP_OUTBOX_|ZASP_PROJECTION_/);
});

test("release isolates the red team outbox runner and tenant target adapter", async () => {
  const resources = await renderRelease(release);
  const deployments = ["agentsec-red-team-outbox", "agentsec-red-team-worker", "agentsec-red-team-adapter"].map((name) => one(resources, "Deployment", name));
  assert.deepEqual(deployments.map(({ spec }) => spec.template.spec.serviceAccountName), ["zasp-red-team-outbox", "zasp-red-team-worker", "zasp-red-team-adapter"]);
  assert.deepEqual(deployments.map(({ spec }) => spec.template.spec.automountServiceAccountToken), [false, false, false]);
  for (const [index, deployment] of deployments.entries()) {
    const pod = deployment.spec.template.spec;
    const materializer = pod.initContainers.find(({ name }) => name === "materialize-red-team-authority");
    assert.ok(materializer);
    assert.equal(materializer.securityContext.runAsUser, index === 0 ? 65532 : 1000);
    assert.equal(materializer.securityContext.runAsNonRoot, true);
    assert.deepEqual(materializer.securityContext.capabilities, { drop: ["ALL"] });
    assert.ok(materializer.volumeMounts.some(({ name, mountPath, readOnly }) => name === "secrets-source" && mountPath === "/source" && readOnly));
    assert.ok(materializer.volumeMounts.some(({ name, mountPath }) => name === "secrets" && mountPath === "/config"));
    assert.equal(pod.containers[0].volumeMounts.some(({ name }) => name === "secrets-source"), false);
    assert.deepEqual(pod.volumes.find(({ name }) => name === "secrets").emptyDir, { medium: "Memory", sizeLimit: "256Ki" });
    assert.equal(pod.volumes.find(({ name }) => name === "secrets-source").csi.driver, "secrets-store.csi.k8s.io");
    assert.doesNotMatch(materializer.args[0], /chown/);
    assert.match(materializer.args[0], /chmod 0400/);
  }

  const outboxEnv = Object.fromEntries(deployments[0].spec.template.spec.containers[0].env.map(({ name, value }) => [name, value]));
  assert.equal(outboxEnv.ZASP_WORKER_MODE, "red-team-outbox");
  assert.equal(outboxEnv.ZASP_DATABASE_AUTHORITY, "zasp_red_team_outbox_worker");
  for (const [name, expectsS3] of [["agentsec-red-team-outbox-dependencies", false], ["agentsec-red-team-worker-dependencies", true], ["agentsec-red-team-adapter-dependencies", false]]) {
    const cidrs = one(resources, "NetworkPolicy", name).spec.egress.flatMap(({ to }) => to.flatMap(({ ipBlock }) => ipBlock ? [ipBlock.cidr] : []));
    for (const cidr of release.awsS3CIDRs) assert.equal(cidrs.includes(cidr), expectsS3, `${name} ${cidr}`);
  }

  const runner = deployments[1].spec.template.spec;
  const runnerEnv = Object.fromEntries(runner.containers[0].env.map(({ name, value }) => [name, value]));
  assert.equal(runnerEnv.ZASP_WORKER_MODE, "red-team");
  assert.equal(runnerEnv.ZASP_RED_TEAM_RUNNER_IMAGE, runner.containers[0].image);
  assert.equal(runnerEnv.ZASP_DATABASE_AUTHORITY, "zasp_red_team_worker");
  assert.equal(runnerEnv.ZASP_RED_TEAM_TARGET_ENDPOINT, "https://agentsec-red-team-adapter.agentsec.svc.cluster.local/v1/evaluate");
  assert.equal(runnerEnv.ZASP_RED_TEAM_TARGET_CA_FILE, "/var/run/secrets/zasp-red-team/adapter-ca.crt");
  assert.ok(runner.containers[0].volumeMounts.some(({ mountPath, readOnly }) => mountPath === "/var/run/secrets/zasp-red-team" && readOnly));

  const adapter = deployments[2].spec.template.spec;
  const adapterContainer = adapter.containers[0];
  const adapterEnv = Object.fromEntries(adapterContainer.env.map(({ name, value }) => [name, value]));
  assert.deepEqual(adapterContainer.command, ["/bin/sh", "-ec"]);
  assert.match(adapterContainer.args[0], /exec \/app\/red-team-adapter/);
  assert.equal(adapterEnv.ZASP_DATABASE_AUTHORITY, "zasp_red_team_adapter");
  assert.equal(adapterEnv.ZASP_RED_TEAM_ADAPTER_TOKEN_FILE, "/var/run/secrets/zasp/red-team-adapter/token");
  assert.equal(adapterEnv.ZASP_RED_TEAM_ADAPTER_TLS_CERT_FILE, "/var/run/secrets/zasp/red-team-adapter-tls/tls.crt");
  assert.equal(adapterEnv.ZASP_RED_TEAM_ADAPTER_TLS_KEY_FILE, "/var/run/secrets/zasp/red-team-adapter-tls/tls.key");
  const workerProvider = one(resources, "SecretProviderClass", "zasp-production-red-team-worker-secrets");
  assert.match(workerProvider.spec.parameters.objects, /objectAlias: adapter-ca\.crt[\s\S]*filePermission: "0444"/);
  for (const name of ["zasp-production-red-team-outbox-secrets", "zasp-production-red-team-worker-secrets", "zasp-production-red-team-adapter-secrets"]) {
    assert.equal(one(resources, "SecretProviderClass", name).spec.secretObjects, undefined);
  }
  assert.match(runner.initContainers[0].args[0], /adapter-token.*adapter-ca\.crt/);
  assert.match(adapter.initContainers[0].args[0], /adapter-token.*tls\.crt.*tls\.key/);

  const adapterService = one(resources, "Service", "agentsec-red-team-adapter");
  assert.equal(adapterService.spec.type, "ClusterIP");
  assert.deepEqual(adapterService.spec.ports, [
    { name: "target", port: 443, targetPort: "target", protocol: "TCP" },
    { name: "internal", port: 8081, targetPort: "internal", protocol: "TCP" },
  ]);
  assert.equal(resources.filter((resource) => resource.kind === "Ingress" && JSON.stringify(resource).includes("red-team")).length, 0);
  for (const name of ["agentsec-red-team-outbox", "agentsec-red-team-worker", "agentsec-red-team-adapter"]) {
    assert.equal(one(resources, "PodDisruptionBudget", name).spec.minAvailable, 1);
    assert.equal(one(resources, "HorizontalPodAutoscaler", name).spec.minReplicas, 2);
    assert.equal(one(resources, "ServiceMonitor", name).spec.endpoints[0].path, "/metrics");
  }
  const alerts = new Map(one(resources, "PrometheusRule", "zasp-production-slos").spec.groups.flatMap(({ rules }) => rules).map((rule) => [rule.alert, rule.expr]));
  assert.match(alerts.get("ZaspRedTeamOutboxUnavailable"), /agentsec-red-team-outbox/);
  assert.match(alerts.get("ZaspRedTeamWorkerUnavailable"), /agentsec-red-team-worker/);
  assert.match(alerts.get("ZaspRedTeamAdapterUnavailable"), /agentsec-red-team-adapter/);
  assert.ok(alerts.get("ZaspRedTeamDependencyNotReady").includes('service=~"agentsec-red-team-(outbox|worker|adapter)"'));
});

test("release isolates Attack Lab execution behind a proxy-only Fargate authority", async () => {
  const resources = await renderRelease(release);
  const controller = one(resources, "Deployment", "agentsec-attack-lab-controller");
  const outbox = one(resources, "Deployment", "agentsec-attack-lab-outbox");
  const proxy = one(resources, "Deployment", "agentsec-attack-lab-proxy");
  assert.equal(controller.spec.template.spec.serviceAccountName, "zasp-attack-lab-controller");
  assert.equal(outbox.spec.template.spec.serviceAccountName, "zasp-attack-lab-outbox");
  assert.equal(proxy.spec.template.spec.serviceAccountName, "zasp-attack-lab-proxy");
  const controllerEnv = envOf(controller);
  assert.equal(controllerEnv.ZASP_WORKER_MODE, "attack-lab-controller");
  assert.equal(controllerEnv.ZASP_ATTACK_LAB_QUEUE_URL, release.attackLab.queueURL);
  assert.equal(controllerEnv.ZASP_ATTACK_LAB_NAMESPACE, "zasp-attack-lab");
  assert.equal(controllerEnv.ZASP_ATTACK_LAB_RUNNER_IMAGE, release.images.attackLabRunner);
  assert.equal(controllerEnv.ZASP_ATTACK_LAB_RUNNER_TEST_ROLE_ARN, release.attackLab.runnerTestRoleArn);
  assert.equal(controllerEnv.ZASP_ATTACK_LAB_SECURITY_GROUP_ID, release.attackLab.securityGroupID);
  assert.equal(controllerEnv.ZASP_ATTACK_LAB_PROXY_ENDPOINT, "https://agentsec-attack-lab-proxy.agentsec.svc.cluster.local/v1/egress");
  assert.equal(controller.spec.template.spec.automountServiceAccountToken, false);
  assert.ok(controller.spec.template.spec.volumes.some(({ name, projected }) => name === "kubernetes-api" && projected.sources.some(({ serviceAccountToken }) => serviceAccountToken?.audience === "https://kubernetes.default.svc")));

  const runnerAccount = one(resources, "ServiceAccount", "agentsec-attack-lab-runner");
  assert.equal(runnerAccount.metadata.namespace, "zasp-attack-lab");
  assert.deepEqual(runnerAccount.metadata.labels, { "zasp.io/execution": "attack-lab" });
  assert.deepEqual(runnerAccount.metadata.annotations, { "eks.amazonaws.com/role-arn": release.attackLab.runnerTestRoleArn });
  assert.equal(runnerAccount.automountServiceAccountToken, false);
  assert.equal(one(resources, "Namespace", "zasp-attack-lab").metadata.labels["zasp.io/execution"], "attack-lab");

  const runnerPolicy = one(resources, "SecurityGroupPolicy", "agentsec-attack-lab-egress");
  assert.equal(runnerPolicy.metadata.namespace, "zasp-attack-lab");
  assert.deepEqual(runnerPolicy.spec.podSelector, { matchLabels: { "zasp.io/execution": "attack-lab" } });
  assert.deepEqual(runnerPolicy.spec.securityGroups.groupIds, [release.attackLab.securityGroupID]);
  assert.deepEqual(one(resources, "SecurityGroupPolicy", "agentsec-attack-lab-proxy").spec.securityGroups.groupIds, [release.attackLab.proxySecurityGroupID]);

  const runEgress = one(resources, "NetworkPolicy", "attack-lab-runner-egress");
  assert.equal(runEgress.metadata.namespace, "zasp-attack-lab");
  assert.equal(JSON.stringify(runEgress.spec.egress).includes("0.0.0.0/0"), false);
  assert.ok(JSON.stringify(runEgress.spec.egress).includes("agentsec-attack-lab-proxy"));
  for (const [name, expectsS3] of [["agentsec-attack-lab-controller-dependencies", true], ["agentsec-attack-lab-outbox-dependencies", false], ["agentsec-attack-lab-proxy-dependencies", false]]) {
    const cidrs = one(resources, "NetworkPolicy", name).spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr));
    for (const cidr of release.awsS3CIDRs) assert.equal(cidrs.includes(cidr), expectsS3, `${name} ${cidr}`);
  }
  const defaultDeny = one(resources, "NetworkPolicy", "attack-lab-default-deny");
  assert.deepEqual(defaultDeny.spec.podSelector, {});
  assert.deepEqual(defaultDeny.spec.policyTypes, ["Ingress", "Egress"]);

  const role = one(resources, "Role", "agentsec-attack-lab-controller");
  assert.equal(role.metadata.namespace, "zasp-attack-lab");
  assert.deepEqual(role.rules.find(({ resources: names }) => names.includes("jobs")).verbs, ["create", "get", "delete"]);
  assert.deepEqual(role.rules.find(({ resources: names }) => names.includes("securitygrouppolicies")).verbs, ["get"]);
  assert.equal(resources.some(({ kind, metadata }) => kind === "RoleBinding" && metadata?.name === "agentsec-attack-lab-runner"), false);

  const proxyContainer = proxy.spec.template.spec.containers.find(({ name }) => name === "proxy");
  assert.deepEqual(proxyContainer.command, ["/app/agentsec-attack-lab-proxy"]);
  assert.equal(envOf(proxy).ZASP_ATTACK_LAB_READINESS_CREDENTIAL_REFERENCE, release.attackLab.readinessCredentialReference);
  assert.equal(one(resources, "Service", "agentsec-attack-lab-proxy").spec.ports.find(({ name }) => name === "proxy").port, 443);
  for (const name of ["agentsec-attack-lab-controller", "agentsec-attack-lab-outbox", "agentsec-attack-lab-proxy"]) {
    assert.equal(one(resources, "PodDisruptionBudget", name).spec.minAvailable, 1);
    assert.equal(one(resources, "HorizontalPodAutoscaler", name).spec.minReplicas, 2);
    assert.equal(one(resources, "ServiceMonitor", name).spec.endpoints[0].path, "/metrics");
  }
  const alerts = new Map(one(resources, "PrometheusRule", "zasp-production-slos").spec.groups.flatMap(({ rules }) => rules).map((rule) => [rule.alert, rule.expr]));
  assert.match(alerts.get("ZaspAttackLabControllerUnavailable"), /agentsec-attack-lab-controller/);
  assert.match(alerts.get("ZaspAttackLabOutboxUnavailable"), /agentsec-attack-lab-outbox/);
  assert.match(alerts.get("ZaspAttackLabProxyUnavailable"), /agentsec-attack-lab-proxy/);
  assert.match(alerts.get("ZaspAttackLabDependencyNotReady"), /agentsec-attack-lab-\(controller\|outbox\|proxy\)/);
  const trust = one(resources, "ConfigMap", "agentsec-attack-lab-proxy-ca");
  assert.equal(trust.metadata.namespace, "zasp-attack-lab");
  assert.match(trust.data["proxy-ca.crt"], /^-----BEGIN CERTIFICATE-----/);

  const migration = one(resources, "Job", "agentsec-schema-v49");
  assert.equal(envOf(migration).ZASP_ATTACK_LAB_CONTROLLER_DB_PRINCIPAL, "zasp_attack_lab_controller_runtime");
  assert.equal(envOf(migration).ZASP_ATTACK_LAB_OUTBOX_DB_PRINCIPAL, "zasp_attack_lab_outbox_runtime");
  assert.equal(envOf(migration).ZASP_ATTACK_LAB_PROXY_DB_PRINCIPAL, "zasp_attack_lab_proxy_runtime");

  const [workerDockerfile, runnerDockerfile] = await Promise.all([
    readFile(new URL("./worker.Dockerfile", import.meta.url), "utf8"),
    readFile(new URL("./attack-lab-runner.Dockerfile", import.meta.url), "utf8"),
  ]);
  assert.match(workerDockerfile, /go build[^\n]+-o \/out\/agentsec-attack-lab-proxy \.\/attack-lab-proxy/);
  assert.doesNotMatch(workerDockerfile, /agentsec-attack-lab-runner/);
  assert.match(runnerDockerfile, /go build[^\n]+-o \/out\/agentsec-attack-lab-runner \.\/attack-lab-runner/);
  assert.match(runnerDockerfile, /COPY --from=build --chown=65532:65532 \/out\/agentsec-attack-lab-runner \.\//);
  assert.doesNotMatch(runnerDockerfile, /agentsec-worker|agentsec-attack-lab-proxy|prowler|scoutsuite/);
});

test("release gives only API an explicit connector identity, reference-only config, and bounded provider egress", async () => {
  const resources = await renderRelease(release);
  const api = one(resources, "Deployment", "agentsec-api");
  const pod = api.spec.template.spec;
  const container = pod.containers[0];
  const env = Object.fromEntries(container.env.map(({ name, value }) => [name, value]));
  assert.deepEqual(Object.fromEntries(Object.entries(env).filter(([name]) => name.startsWith("ZASP_CONNECTOR_") || name.startsWith("ZASP_GITHUB_") || name.startsWith("ZASP_OKTA_") || name === "ZASP_AWS_CUSTOMER_ROLE_PREFIXES" || name === "ZASP_AWS_CUSTOMER_ROLE_ARNS" || name === "ZASP_KUBERNETES_EGRESS_CIDRS")), {
    ZASP_CONNECTOR_AWS_REGION: release.connectors.awsRegion,
    ZASP_CONNECTOR_ROLE_ARN: release.connectors.roleArn,
    ZASP_CONNECTOR_WEB_IDENTITY_TOKEN_FILE: release.connectors.webIdentityTokenFile,
    ZASP_CONNECTOR_KMS_KEY_ARN: release.connectors.kmsKeyArn,
    ZASP_CONNECTOR_SECRET_PREFIX: release.connectors.secretPrefix,
    ZASP_AWS_CUSTOMER_ROLE_PREFIXES: JSON.stringify(release.connectors.awsCustomerRolePrefixes),
    ZASP_AWS_CUSTOMER_ROLE_ARNS: JSON.stringify(release.connectors.awsCustomerRoleARNs),
    ZASP_KUBERNETES_EGRESS_CIDRS: release.connectorEgressCIDRs.kubernetes.join(","),
    ZASP_GITHUB_CLIENT_ID: release.connectors.githubClientID,
    ZASP_GITHUB_CLIENT_SECRET_REFERENCE: release.connectors.githubClientSecretReference,
    ZASP_GITHUB_APP_ID: release.connectors.githubAppID,
    ZASP_GITHUB_PRIVATE_KEY_REFERENCE: release.connectors.githubPrivateKeyReference,
    ZASP_OKTA_CLIENT_ID: release.connectors.oktaClientID,
    ZASP_OKTA_CLIENT_SECRET_REFERENCE: release.connectors.oktaClientSecretReference,
  });
	assert.deepEqual(Object.fromEntries(Object.entries(env).filter(([name]) => name.startsWith("ZASP_NANGO_"))), {
		ZASP_NANGO_BASE_URL: "http://nango.agentsec.svc.cluster.local:3003",
		ZASP_NANGO_SERVICE_SECRET_REFERENCE: "ref:nango/service-key-0001",
		ZASP_NANGO_ENVIRONMENT: "prod",
	});
	assert.deepEqual(Object.fromEntries(Object.entries(env).filter(([name]) => name.startsWith("ZASP_POLICY_HISTORY_"))), {
		ZASP_POLICY_HISTORY_ENDPOINT: release.runtime.openSearchEndpoint,
		ZASP_POLICY_HISTORY_INDEX: "zasp-runtime-events-v1",
	});
  for (const ambient of ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE", "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_REGION"]) assert.equal(Object.hasOwn(env, ambient), false, ambient);
  assert.equal(pod.automountServiceAccountToken, false);
  assert.deepEqual(container.volumeMounts.find(({ name }) => name === "connector-web-identity"), {
    name: "connector-web-identity",
    mountPath: "/var/run/secrets/eks.amazonaws.com/serviceaccount",
    readOnly: true,
  });
  assert.deepEqual(pod.volumes.find(({ name }) => name === "connector-web-identity"), {
    name: "connector-web-identity",
    projected: {
      defaultMode: 256,
      sources: [{ serviceAccountToken: { audience: "sts.amazonaws.com", expirationSeconds: 900, path: "token" } }],
    },
  });
	assert.deepEqual(container.volumeMounts.find(({ name }) => name === "nango-service-key"), { name: "nango-service-key", mountPath: "/var/run/secrets/zasp-nango", readOnly: true });
	assert.deepEqual(pod.volumes.find(({ name }) => name === "nango-service-key"), {
		name: "nango-service-key",
		secret: { secretName: release.nango.storageSecretName, defaultMode: 288, items: [{ key: "service-key", path: "service-key", mode: 288 }] },
	});
  for (const account of resources.filter(({ kind }) => kind === "ServiceAccount")) {
    assert.doesNotMatch(JSON.stringify(account.metadata.annotations ?? {}), new RegExp(release.connectors.roleArn.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")), account.metadata.name);
  }
  for (const workload of resources.filter(({ kind }) => ["Deployment", "Job", "CronJob"].includes(kind))) {
    if (workload.metadata.name === "agentsec-api") continue;
    assert.doesNotMatch(JSON.stringify(workload), /connector-web-identity|ZASP_CONNECTOR_/, workload.metadata.name);
    if (workload.metadata.name !== "agentsec-discovery-worker") assert.doesNotMatch(JSON.stringify(workload), /ZASP_GITHUB_|ZASP_OKTA_/, workload.metadata.name);
  }

  const connectorEgress = one(resources, "NetworkPolicy", "api-connector-egress");
  assert.deepEqual(connectorEgress.spec.podSelector.matchLabels, { "app.kubernetes.io/name": "agentsec-api" });
  assert.equal(connectorEgress.metadata.annotations["zasp.io/network-policy-boundary"], "native-cidr-snapshot");
  assert.deepEqual(connectorEgress.spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr)).sort(), [
    ...release.connectorEgressCIDRs.aws,
    ...release.connectorEgressCIDRs.github,
    ...release.connectorEgressCIDRs.okta,
    ...release.connectorEgressCIDRs.kubernetes,
		...release.findingTicketEgressCIDRs,
  ].sort());
  assert.ok(connectorEgress.spec.egress.every(({ ports }) => JSON.stringify(ports) === JSON.stringify([{ protocol: "TCP", port: 443 }])));
  assert.doesNotMatch(JSON.stringify(connectorEgress), /0\.0\.0\.0\/0|::\/0/);
	const apiDependencies = one(resources, "NetworkPolicy", "api-dependencies");
	assert.ok(apiDependencies.spec.egress.some(({ to, ports }) => to?.[0]?.ipBlock?.cidr === "10.50.0.0/24" && ports?.[0]?.port === 443));

  const rendered = JSON.stringify(resources);
  for (const workload of resources.filter(({ kind, metadata }) => ["Deployment", "Job", "CronJob"].includes(kind) && !["agentsec-api", "agentsec-discovery-worker", "nango", "nango-migrate"].includes(metadata.name))) assert.doesNotMatch(JSON.stringify(workload), /NANGO_/);
  assert.equal(resources.filter(({ kind }) => kind === "Deployment").some(({ metadata }) => /nango-(?:runner|persist|orchestrat|functions|webhooks|jobs)/i.test(metadata.name)), false);
  assert.doesNotMatch(rendered, /github-client-secret-value|okta-client-secret-value/);
  assert.equal(one(resources, "SecretProviderClass", release.secretProviderClass).spec.secretObjects[0].data.length, 9);
});

test("release gives finding tickets exact API-only webhook egress and secret-read authority", async () => {
	const findingTicketEgressCIDRs = ["192.0.2.64/28"];
	const resources = await renderRelease({ ...release, findingTicketEgressCIDRs });
	const api = one(resources, "Deployment", "agentsec-api");
	const env = envOf(api);
	assert.equal(env.ZASP_FINDING_TICKET_EGRESS_CIDRS, findingTicketEgressCIDRs.join(","));
	const egress = one(resources, "NetworkPolicy", "api-connector-egress");
	assert.deepEqual(egress.spec.egress.flatMap(({ to }) => to.map(({ ipBlock }) => ipBlock.cidr)).sort(), [
		...Object.values(release.connectorEgressCIDRs).flat(),
		...findingTicketEgressCIDRs,
	].sort());
	for (const workload of resources.filter(({ kind, metadata }) => ["Deployment", "Job", "CronJob"].includes(kind) && metadata.name !== "agentsec-api")) {
		assert.doesNotMatch(JSON.stringify(workload), /ZASP_FINDING_TICKET_EGRESS_CIDRS/);
	}
	const terraform = await readFile(new URL("../staging/main.tf", import.meta.url), "utf8");
	assert.match(terraform, /secret:\$\{local\.connector_secret_root\}\/webhook\/\*/);
	assert.match(terraform, /kms:EncryptionContext:SecretARN[\s\S]*connector_secret_root[\s\S]*webhook\/\*/);
	const runtime = await readFile(new URL("../../services/platform/agentsec-api/production_runtime.go", import.meta.url), "utf8");
	assert.match(runtime, /NewApprovalNotificationPostgresRepository\(tracedSecurityAgentDatabase\)/);
	assert.match(runtime, /NewApprovalNotificationReconciler[\s\S]*Repository: approvalNotificationRepository[\s\S]*Secrets: ticketSecrets[\s\S]*Webhook: ticketWebhook/);
	assert.match(runtime, /lifecycleWorkers = append\(lifecycleWorkers, approvalNotificationReconciler\.Run\)/);
	assert.match(runtime, /approvalNotificationLifecycleReady\(probe, approvalNotificationRepository\.ReadyApprovalNotifications, approvalNotificationReconciler\)/);
	assert.match(runtime, /approvalNotificationLifecycleReady\(ctx, approvalNotificationRepository\.ReadyApprovalNotifications, approvalNotificationReconciler\)/);
	const approvalRuntime = await readFile(new URL("../../services/platform/agentsec-api/approval_maintenance_runtime.go", import.meta.url), "utf8");
	assert.match(approvalRuntime, /func approvalNotificationLifecycleReady\([\s\S]*metadata\(ctx\) != nil \|\| !r\.Ready\(\) \|\| ctx\.Err\(\) != nil/);
	assert.match(runtime, /selectApprovalNotificationLifecycle\(config,[\s\S]*newRuntimeApprovalMaintenance\(ctx, config, authorizer, ticketSecrets, ticketWebhook, workerOwner\)[\s\S]*NewApprovalNotificationReconciler/);
	assert.match(approvalRuntime, /chosen := legacy[\s\S]*if c\.ApprovalMaintenancePostgresDSN != "" \{\s*chosen = native/);
	const webhook = await readFile(new URL("../../services/platform/apiserver/finding_ticket_webhook.go", import.meta.url), "utf8");
	assert.match(webhook, /DeliverApprovalNotification[\s\S]*security_agent\.approval_required[\s\S]*X-Zasp-Signature/);
});

test("release renders read-only synthetic and exact SLO budgets without credential values", async () => {
  const resources = await renderRelease(release);
  const canary = one(resources, "CronJob", "production-readonly-canary");
  assert.equal(canary.spec.concurrencyPolicy, "Forbid");
  assert.equal(canary.spec.jobTemplate.spec.activeDeadlineSeconds, 60);
  const container = canary.spec.jobTemplate.spec.template.spec.containers[0];
  assert.equal(canary.spec.jobTemplate.spec.template.spec.serviceAccountName, "agentsec-canary");
  assert.match(container.args[0], /\/sign-in/);
  assert.match(container.args[0], /\/api\/v1\/home\/summary/);
  assert.deepEqual(container.env[1].valueFrom.secretKeyRef, { name: "zasp-canary-secrets", key: "ZASP_CANARY_READ_TOKEN" });
  assert.doesNotMatch(JSON.stringify(canary), /Bearer [A-Za-z0-9_-]{16}/);
  const monitor = one(resources, "ServiceMonitor", "agentsec-api");
  assert.deepEqual(monitor.spec.endpoints, [{ interval: "30s", path: "/metrics", port: "internal", scrapeTimeout: "5s" }]);
  const rules = one(resources, "PrometheusRule", "zasp-production-slos");
  const rendered = JSON.stringify(rules);
  for (const budget of ["0.01", "0.5", "ZaspAPIErrorBudgetBurn", "ZaspAPIReadLatencyBudget", "ZaspAPIMutationLatencyBudget", "ZaspWebUnavailable", "ZaspAPIUnavailable", "ZaspDiscoveryWorkerUnavailable"]) assert.match(rendered, new RegExp(budget));
  const discoveryMonitor = one(resources, "ServiceMonitor", "agentsec-discovery-worker");
  assert.deepEqual(discoveryMonitor.spec.endpoints, [{ interval: "30s", path: "/metrics", port: "internal", scrapeTimeout: "5s" }]);
  assert.match(rendered, /zasp_http_slo_request_duration_seconds_bucket/);
  assert.doesNotMatch(rendered, /http_server_request_duration_seconds_bucket/);
  const errorBudget = rules.spec.groups.flatMap(({ rules: groupRules }) => groupRules).find(({ alert }) => alert === "ZaspAPIErrorBudgetBurn");
  assert.match(errorBudget.expr, /zasp_http_slo_requests_total/);
  assert.doesNotMatch(errorBudget.expr, /clamp_min/);
  assert.match(errorBudget.expr, /sum\(rate\(zasp_http_slo_requests_total\[5m\]\)\) > 0/);
  for (const [alert, workload] of [
    ["ZaspWebUnavailable", "web"],
    ["ZaspAPIUnavailable", "agentsec-api"],
    ["ZaspDiscoverySchedulerUnavailable", "agentsec-discovery-scheduler"],
    ["ZaspDiscoveryWorkerUnavailable", "agentsec-discovery-worker"],
    ["ZaspSecurityAgentUnavailable", "agentsec-security-agent"],
    ["ZaspSecurityAgentActionUnavailable", "agentsec-security-agent-action"],
    ["ZaspPolicyDeploymentUnavailable", "agentsec-policy-deployment"],
    ["ZaspOutboxPublisherUnavailable", "agentsec-outbox-publisher"],
    ["ZaspProjectionRiskUnavailable", "agentsec-projection-risk"],
    ["ZaspProjectionGraphUnavailable", "agentsec-projection-graph"],
    ["ZaspProjectionSearchUnavailable", "agentsec-projection-search"],
  ]) {
    const availability = rules.spec.groups.flatMap(({ rules: groupRules }) => groupRules).find((rule) => rule.alert === alert);
    assert.match(availability.expr, new RegExp(`deployment="${workload}"`));
    assert.match(availability.expr, /absent\(/);
  }
  for (const [alert, metric] of [
    ["ZaspTask4WorkerDependencyNotReady", 'agentsec_ready{namespace="agentsec",service=~"agentsec-(discovery-(scheduler|worker)|security-agent(-action)?|policy-deployment|outbox-publisher|projection-(risk|graph|search))"} == 0'],
    ["ZaspProjectionBacklogAge", "zasp_worker_projection_backlog_age_seconds"],
    ["ZaspWorkerLeaseLoss", "zasp_worker_lease_loss_total"],
    ["ZaspWorkerExhaustion", "zasp_worker_exhaustion_total"],
  ]) {
    const rule = rules.spec.groups.flatMap(({ rules: groupRules }) => groupRules).find((candidate) => candidate.alert === alert);
    assert.ok(rule.expr.includes(metric));
  }
  for (const [alert, service] of [
    ["ZaspProjectionRiskDriverNotReady", "agentsec-projection-risk"],
    ["ZaspProjectionGraphDriverNotReady", "agentsec-projection-graph"],
    ["ZaspProjectionSearchDriverNotReady", "agentsec-projection-search"],
  ]) {
    const rule = rules.spec.groups.flatMap(({ rules: groupRules }) => groupRules).find((candidate) => candidate.alert === alert);
    assert.equal(rule.expr, `zasp_worker_driver_ready{service="${service}"} == 0 or absent(zasp_worker_driver_ready{service="${service}"})`);
  }
});

test("release rejects unpinned images and hostile public identifiers", async () => {
  await assert.doesNotReject(() => renderRelease({ ...release, connectors: { ...release.connectors, kmsKeyArn: "arn:aws:kms:us-west-2:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab" } }));
  await assert.rejects(() => renderRelease({ ...release, host: "app.zasp.example\nmalicious: true" }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, images: { ...release.images, web: "zasp/web:latest" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, discovery: { ...release.discovery, parserVersion: "parser-v1" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, discovery: { ...release.discovery, roleArn: release.outbox.roleArn } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, projectionSearch: { ...release.projectionSearch, roleArn: "arn:aws:iam::210987654321:role/zasp-production-projection-search", initRoleArn: "arn:aws:iam::210987654321:role/zasp-production-projection-search-init" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectors: { ...release.connectors, roleArn: "arn:aws:iam::210987654321:role/zasp-production-api-connectors", kmsKeyArn: "arn:aws:kms:us-west-2:210987654321:key/11111111-1111-4111-8111-111111111111" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, discovery: { ...release.discovery, queueURL: "https://sqs.us-east-1.amazonaws.com/123456789012/agentsec-discovery-jobs" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, discovery: { ...release.discovery, secretPrefix: release.connectors.secretPrefix } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, discovery: { ...release.discovery, githubAppID: "654321" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, redTeam: { ...release.redTeam, targetAllowedCIDRs: ["10.40.0.0/24"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, redTeam: { ...release.redTeam, targetAllowedCIDRs: ["0.0.0.0/1"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, redTeam: { ...release.redTeam, targetAllowedCIDRs: ["192.0.2.0/24", "192.0.2.0/25"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, redTeam: { ...release.redTeam, egressCIDRs: ["203.0.113.0/28"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, redTeam: { ...release.redTeam, egressCIDRs: ["10.0.0.0/8"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, awsS3CIDRs: [] }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, awsS3CIDRs: ["10.40.0.0/24"] }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, awsS3CIDRs: ["52.92.128.0/17", "52.92.128.0/18"] }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, awsS3CIDRs: ["0.0.0.0/1", "128.0.0.0/1"] }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, projectionRisk: { roleArn: release.projectionGraph.roleArn } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, projectionGraph: { ...release.projectionGraph, credentialReference: "ref:neo4j/runtime" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, projectionGraph: { ...release.projectionGraph, schemaCredentialReference: release.projectionGraph.credentialReference } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, projectionGraph: { ...release.projectionGraph, initRoleArn: release.projectionGraph.roleArn } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, projectionGraph: { ...release.projectionGraph, expectedRole: "admin" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, projectionSearch: { ...release.projectionSearch, initRoleArn: release.projectionSearch.roleArn } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, projectionGraph: { ...release.projectionGraph, endpoint: "neo4j://neo4j.internal.example:7687" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, tlsSecretName: "" }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectors: { ...release.connectors, roleArn: "arn:aws:iam::123456789012:role/zasp-production-api" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectors: { ...release.connectors, webIdentityTokenFile: "/tmp/token" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectors: { ...release.connectors, githubClientSecretReference: "raw-secret" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectors: { ...release.connectors, awsCustomerRolePrefixes: ["arn:aws:iam::123456789012:role/*"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectors: { ...release.connectors, awsCustomerRolePrefixes: [release.connectors.awsCustomerRolePrefixes[0], release.connectors.awsCustomerRolePrefixes[0]] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectors: { ...release.connectors, awsCustomerRoleARNs: ["arn:aws:iam::333333333333:role/zasp-reference/unprovisioned"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectors: { ...release.connectors, awsCustomerRolePrefixes: Array.from({ length: 65 }, (_, index) => `arn:aws:iam::${String(index + 1).padStart(12, "0")}:role/zasp-reference/`) } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectorEgressCIDRs: { ...release.connectorEgressCIDRs, github: ["0.0.0.0/0"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectorEgressCIDRs: { ...release.connectorEgressCIDRs, okta: [] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, connectorEgressCIDRs: { ...release.connectorEgressCIDRs, kubernetes: [] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, storageSecretName: "" } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, databaseEgressCIDRs: ["0.0.0.0/0"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, databaseEgressCIDRs: ["10.0.0.0/8"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, databaseEgressCIDRs: ["172.16.0.0/12"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, databaseEgressCIDRs: ["192.168.0.0/16"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, databaseEgressCIDRs: ["203.0.113.32/28"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, providerEgressCIDRs: release.nango.databaseEgressCIDRs } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, providerEgressCIDRs: ["0.0.0.0/1", "128.0.0.0/1"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, providerEgressCIDRs: ["10.40.0.0/24"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, providerEgressCIDRs: ["192.0.2.0/24", "192.0.2.0/25"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, databaseEgressCIDRs: ["10.30.0.0/24", "10.30.0.0/25"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, nango: { ...release.nango, ambient: true } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, telemetry: { backend: "none", endpoint: "https://otlp.nr-data.net", authSecretName: "", egressCIDRs: [] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, telemetry: { backend: "grafana", endpoint: "https://example.com/otlp", authSecretName: "otel-grafana", egressCIDRs: ["192.0.2.16/28"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, telemetry: { backend: "grafana", endpoint: "https://otlp-gateway-prod-us-west-0.grafana.net/otlp", authSecretName: release.nango.storageSecretName, egressCIDRs: ["192.0.2.16/28"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, telemetry: { backend: "grafana", endpoint: "https://otlp-gateway-prod-us-west-0.grafana.net/otlp", authSecretName: "otel-grafana", egressCIDRs: ["0.0.0.0/1", "128.0.0.0/1"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, telemetry: { backend: "grafana", endpoint: "https://otlp-gateway-prod-us-west-0.grafana.net/otlp", authSecretName: "otel-grafana", egressCIDRs: ["10.40.0.0/24"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, telemetry: { backend: "grafana", endpoint: "https://otlp-gateway-prod-us-west-0.grafana.net/otlp", authSecretName: "otel-grafana", egressCIDRs: ["192.0.2.0/24", "192.0.2.0/25"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, telemetry: { backend: "newrelic", endpoint: "https://otlp-gateway-prod-us-west-0.grafana.net/otlp", authSecretName: "otel-newrelic", egressCIDRs: ["198.51.100.16/28"] } }), /release rejected/);
  await assert.rejects(() => renderRelease({ ...release, telemetry: { backend: "newrelic", endpoint: "https://otlp.nr-data.net", authSecretName: "otel-newrelic", egressCIDRs: [] } }), /release rejected/);
});

test("terraform binds each shipped secret consumer to one exact least-privilege IRSA role", async () => {
  const [terraform, variables, outputs] = await Promise.all([
    readFile(new URL("../staging/main.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/variables.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/outputs.tf", import.meta.url), "utf8"),
  ]);
  assert.doesNotMatch(terraform, /aws_iam_role"\s+"product"|system:serviceaccount:agentsec:agentsec-product/);
  assert.doesNotMatch(terraform, /Principal\s*=\s*\{\s*AWS\s*=\s*aws_iam_role\.api\.arn/);
  for (const [role, account, secret] of [
    ["api", "agentsec-api", "api_secret_names"],
    ["worker", "zasp-discovery-worker", "postgres-worker-dsn"],
    ["scheduler", "zasp-discovery-scheduler", "postgres-scheduler-dsn"],
    ["outbox", "zasp-outbox-publisher", "postgres-outbox-worker-dsn"],
    ["projection_risk", "zasp-projection-risk", "postgres-projection-risk-dsn"],
    ["projection_graph", "zasp-projection-graph", "postgres-projection-graph-dsn"],
    ["projection_search", "zasp-projection-search", "postgres-projection-search-dsn"],
    ["projection_graph_init", "agentsec-projection-graph-init", "neo4j_projection_schema"],
    ["projection_search_init", "agentsec-projection-search-init", "zasp-inventory-v1/_mapping"],
    ["migration", "agentsec-migration", "postgres-migration-dsn"],
    ["canary_secret_sync", "agentsec-canary-secret-sync", "canary-read-token"],
  ]) {
    assert.match(terraform, new RegExp(`resource "aws_iam_role" "${role}"`));
    assert.match(terraform, new RegExp(`system:serviceaccount:agentsec:${account}`));
    assert.match(terraform, new RegExp(secret));
  }
  for (const policy of ["api", "scheduler", "migration", "canary_secret_sync"]) {
    const block = terraform.slice(terraform.indexOf(`resource "aws_iam_role_policy" "${policy}"`));
    assert.match(block.slice(0, block.indexOf("\n}\n") + 3), /secretsmanager:DescribeSecret.*secretsmanager:GetSecretValue/s);
    assert.doesNotMatch(block.slice(0, block.indexOf("\n}\n") + 3), /s3:|sqs:|es:|kms:Encrypt|kms:GenerateDataKey/);
  }
  const workerPolicyStart = terraform.indexOf('resource "aws_iam_role_policy" "worker"');
  const workerPolicy = terraform.slice(workerPolicyStart, terraform.indexOf("\nresource ", workerPolicyStart + 1));
  for (const action of ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility", "sqs:GetQueueAttributes", "s3:PutObject", "s3:GetObject", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration", "kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey", "secretsmanager:GetSecretValue", "sts:AssumeRole", "sts:GetCallerIdentity"]) assert.match(workerPolicy, new RegExp(action.replace(":", "\\:")));
  assert.match(workerPolicy, /aws_sqs_queue\.work\["discovery-jobs"\]\.arn/);
  assert.match(workerPolicy, /aws_s3_bucket\.evidence\.arn/);
  assert.match(workerPolicy, /aws_kms_key\.staging\.arn/);
  assert.match(workerPolicy, /aws_kms_key\.connector_oauth\.arn/);
  assert.match(workerPolicy, /connector_provider\["github_app_private_key"\]/);
  assert.match(workerPolicy, /connector_provider\["okta_client_secret"\]/);
  assert.doesNotMatch(workerPolicy, /connector_provider\["github_client_secret"\]/);
  assert.doesNotMatch(workerPolicy, /sqs:SendMessage|sqs:\*|s3:\*|secretsmanager:CreateSecret|secretsmanager:DeleteSecret|Action\s*=\s*\[[^\]]*"sqs:[^\]]*\][\s\S]{0,200}?Resource\s*=\s*"\*"/);
  const projectionPolicyStart = terraform.indexOf('resource "aws_iam_role_policy" "projection_search"');
  const projectionPolicy = terraform.slice(projectionPolicyStart, terraform.indexOf("\nresource ", projectionPolicyStart + 1));
  assert.match(projectionPolicy, /secretsmanager:DescribeSecret.*secretsmanager:GetSecretValue/s);
  assert.match(projectionPolicy, /es:ESHttpGet.*es:ESHttpPost.*es:ESHttpPut/s);
  for (const path of ["_mapping", "_zasp_schema_v1", "active_", "_bulk", "_mget", "_search", "_delete_by_query"]) assert.match(projectionPolicy, new RegExp(path));
  assert.match(projectionPolicy, /aws_opensearch_domain\.events\.arn/);
  assert.doesNotMatch(projectionPolicy, /es:\*|Action\s*=\s*\[[^\]]*"es:[^\]]*\][^}]{0,200}?Resource\s*=\s*"\*"|s3:|sqs:/);
  const graphPolicyStart = terraform.indexOf('resource "aws_iam_role_policy" "projection_graph"');
  const graphPolicy = terraform.slice(graphPolicyStart, terraform.indexOf("\nresource ", graphPolicyStart + 1));
  assert.match(graphPolicy, /postgres-projection-graph-dsn/);
  assert.match(graphPolicy, /aws_secretsmanager_secret\.neo4j_projection_runtime\.arn/);
  assert.match(graphPolicy, /sts:GetCallerIdentity/);
  assert.doesNotMatch(graphPolicy, /aws_secretsmanager_secret\.neo4j_projection_schema\.arn|s3:|sqs:|es:/);
  const schemaPolicyStart = terraform.indexOf('resource "aws_iam_role_policy" "projection_graph_init"');
  const schemaPolicy = terraform.slice(schemaPolicyStart, terraform.indexOf("\nresource ", schemaPolicyStart + 1));
  assert.match(schemaPolicy, /aws_secretsmanager_secret\.neo4j_projection_schema\.arn/);
  assert.match(schemaPolicy, /sts:GetCallerIdentity/);
  assert.doesNotMatch(schemaPolicy, /neo4j_projection_runtime|postgres-|s3:|sqs:|es:/);
  const searchInitPolicyStart = terraform.indexOf('resource "aws_iam_role_policy" "projection_search_init"');
  const searchInitPolicy = terraform.slice(searchInitPolicyStart, terraform.indexOf("\nresource ", searchInitPolicyStart + 1));
  assert.match(searchInitPolicy, /es:ESHttpGet.*_mapping.*_zasp_schema_v1/s);
  assert.match(searchInitPolicy, /es:ESHttpPut.*zasp-inventory-v1.*_zasp_schema_v1/s);
  assert.doesNotMatch(searchInitPolicy, /_bulk|_mget|_delete_by_query|secretsmanager:|s3:|sqs:/);
  const outboxPolicyStart = terraform.indexOf('resource "aws_iam_role_policy" "outbox"');
  const outboxPolicy = terraform.slice(outboxPolicyStart, terraform.indexOf("\nresource ", outboxPolicyStart + 1));
  assert.match(outboxPolicy, /sqs:SendMessage.*sqs:GetQueueAttributes/s);
  assert.match(outboxPolicy, /aws_sqs_queue\.work\["discovery-jobs"\]\.arn/);
  assert.match(outboxPolicy, /kms:ViaService[\s\S]*sqs\.\$\{var\.region\}\.amazonaws\.com/);
  assert.match(outboxPolicy, /kms:EncryptionContext:aws:sqs:arn/);
  assert.doesNotMatch(outboxPolicy, /kms:EncryptionContext:aws:sqs:queue-arn/);
  assert.doesNotMatch(outboxPolicy, /sqs:\*|Resource\s*=\s*"\*"|sqs:ReceiveMessage|sqs:DeleteMessage/);
  const apiSecrets = terraform.slice(terraform.indexOf("api_secret_names"), terraform.indexOf("queue_contract"));
  assert.match(apiSecrets, /postgres-api-dsn/);
  assert.match(apiSecrets, /postgres-security-agent-api-dsn/);
  assert.match(apiSecrets, /stytch-webhook-secret/);
  assert.doesNotMatch(apiSecrets, /postgres-worker-dsn|postgres-security-agent-worker-dsn|postgres-migration-dsn/);
  assert.match(terraform, /database_principals\s*=\s*\{/);
  for (const principal of ["migration", "api", "security_agent_api", "security_agent_worker", "discovery_worker", "runtime_ingest", "runtime_worker", "outbox_worker", "runtime_gateway", "discovery_scheduler", "projection_risk", "projection_graph", "projection_search"]) {
    assert.match(terraform, new RegExp(`${principal}\\s*=\\s*var\\.database_principals`));
  }
  assert.match(terraform, /postgres-security-agent-api-dsn/);
  assert.match(terraform, /postgres-security-agent-worker-dsn/);
  assert.match(terraform, /DatabasePrincipal/);
  assert.match(variables, /variable "discovery_implementation_versions"/);
  for (const version of ["parser", "tool", "aws_collector", "kubernetes_collector", "github_collector", "okta_collector"]) assert.match(variables, new RegExp(`${version}\\s*=\\s*string`));
  assert.match(variables, /variable "neo4j_endpoint"[\s\S]*neo4j\\\\\+s/);
  assert.match(variables, /variable "neo4j_endpoint_cidr"/);
  for (const output of ["discovery_runtime_config", "projection_risk_role_arn", "projection_graph_runtime_config", "projection_graph_init_authority", "projection_search_init_authority"]) assert.match(outputs, new RegExp(`output "${output}"`));
  for (const env of ["ZASP_DISCOVERY_AWS_COLLECTOR_VERSION", "ZASP_DISCOVERY_KUBERNETES_COLLECTOR_VERSION", "ZASP_DISCOVERY_GITHUB_COLLECTOR_VERSION", "ZASP_DISCOVERY_OKTA_COLLECTOR_VERSION", "ZASP_NEO4J_CREDENTIAL_REFERENCE"]) assert.match(outputs, new RegExp(env));
  // The two optional providers are an output only while enabled, and no
  // release value sets them: they are disabled by default.
  assert.match(variables, /variable "discovery_optional_providers"[\s\S]*?default = \{\}/);
  for (const env of ["ZASP_DISCOVERY_MICROSOFT_COLLECTOR_VERSION", "ZASP_DISCOVERY_SALESFORCE_COLLECTOR_VERSION"]) assert.match(outputs, new RegExp(`${env}\\s+= var\\.discovery_optional_providers\\.[a-z]+_collector`));
  assert.match(outputs, /\} : name => version if version != ""/);
  assert.doesNotMatch(outputs, /neo4j.*(?:password|credential_value)|github.*private_key_value|okta.*secret_value/i);
});

test("terraform isolates connector mutation and reference authorization behind one API-only web-identity role", async () => {
  const [terraform, variables, outputs] = await Promise.all([
    readFile(new URL("../staging/main.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/variables.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/outputs.tf", import.meta.url), "utf8"),
  ]);
  for (const resource of [
    'resource "aws_kms_key" "connector_oauth"',
    'resource "aws_kms_alias" "connector_oauth"',
    'resource "aws_secretsmanager_secret" "connector_provider"',
    'resource "aws_secretsmanager_secret" "connector_reference"',
    'resource "aws_iam_role" "api_connectors"',
    'resource "aws_iam_role_policy" "api_connectors"',
  ]) assert.match(terraform, new RegExp(resource.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  for (const [key, suffix, credentialClass] of [
    ["github_client_secret", "github/client-secret", "github_oauth_client_secret"],
    ["github_app_private_key", "github/app-private-key", "github_app_private_key"],
    ["okta_client_secret", "okta/client-secret", "okta_oauth_client_secret"],
  ]) {
    assert.match(terraform, new RegExp(`${key}\\s*=\\s*\\{[\\s\\S]*?name\\s*=\\s*"\\$\\{local\\.connector_secret_root\\}/${suffix}"[\\s\\S]*?credential_class\\s*=\\s*"${credentialClass}"`));
  }
  assert.match(terraform, /tags\s*=\s*\{ CredentialClass = each\.value\.credential_class \}/);
  const role = terraform.slice(terraform.indexOf('resource "aws_iam_role" "api_connectors"'), terraform.indexOf('resource "aws_iam_role_policy" "api_connectors"'));
  assert.match(role, /system:serviceaccount:agentsec:agentsec-api/);
  assert.match(role, /sts:AssumeRoleWithWebIdentity/);
  const policyStart = terraform.indexOf('resource "aws_iam_role_policy" "api_connectors"');
  const policy = terraform.slice(policyStart, terraform.indexOf("\nresource ", policyStart + 1));
  const actions = [...policy.matchAll(/Action\s*=\s*\[([\s\S]*?)\]/g)].flatMap(([, list]) => [...list.matchAll(/"([^"]+)"/g)].map(([, action]) => action)).sort();
  assert.deepEqual(actions, ["es:ESHttpGet", "es:ESHttpPost", "kms:Decrypt", "kms:Decrypt", "kms:GenerateDataKey", "secretsmanager:CreateSecret", "secretsmanager:DeleteSecret", "secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue", "secretsmanager:GetSecretValue", "secretsmanager:GetSecretValue", "secretsmanager:GetSecretValue", "sts:AssumeRole"].sort());
	assert.match(policy, /Action\s*=\s*\["es:ESHttpGet"\][\s\S]*zasp-runtime-events-v1\/_mapping[\s\S]*zasp-runtime-events-v1\/_doc\/_zasp_schema_v1/);
	assert.match(policy, /Action\s*=\s*\["es:ESHttpPost"\][\s\S]*zasp-runtime-events-v1\/_search/);
	assert.doesNotMatch(policy, /es:ESHttp(?:Delete|Patch|Put)/);
  assert.match(policy, /Action\s*=\s*\["secretsmanager:GetSecretValue"\][\s\S]*?Resource\s*=\s*\[for secret in aws_secretsmanager_secret\.connector_provider : secret\.arn\]/);
  assert.doesNotMatch(policy, /secret:\$\{local\.connector_secret_root\}\/github\/\*/);
  assert.doesNotMatch(policy, /secret:\$\{local\.connector_secret_root\}\/okta\/\*/);
  assert.match(policy, /Action\s*=\s*\["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue"\][\s\S]*?Resource\s*=\s*\[for secret in aws_secretsmanager_secret\.connector_reference : secret\.arn\]/);
  assert.match(policy, /Action\s*=\s*\["sts:AssumeRole"\][\s\S]*?Resource\s*=\s*var\.aws_reference_role_arns/);
  assert.match(policy, /kms:EncryptionContext:SecretARN/);
  for (const namespace of [
    "secret:${local.connector_secret_prefix}/*",
    "secret:${local.connector_secret_root}/github/effect-manifest/*",
    "secret:${local.connector_secret_root}/github/effect-outcome/*",
    "secret:${local.connector_secret_root}/github/revoked-installation/*",
    "secret:${local.connector_secret_root}/okta/effect-manifest/*",
    "secret:${local.connector_secret_root}/okta/effect-access/*",
    "secret:${local.connector_secret_root}/okta/effect-outcome/*",
    "secret:${local.connector_secret_root}/okta/refresh/*",
    "secret:${local.connector_secret_root}/okta/revoked-refresh/*",
		"secret:${local.connector_secret_root}/webhook/*",
  ]) assert.match(policy, new RegExp(namespace.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(policy, /aws_kms_key\.connector_oauth\.arn/);
  assert.match(terraform, /connector_secret_root\s*=\s*"\$\{var\.cluster_name\}\/connectors"/);
  assert.match(terraform, /connector_secret_prefix\s*=\s*"\$\{local\.connector_secret_root\}\/oauth"/);
  for (const name of ["api", "migration", "canary_secret_sync"]) {
    const start = terraform.indexOf(`resource "aws_iam_role_policy" "${name}"`);
    const block = terraform.slice(start, terraform.indexOf("\nresource ", start + 1));
    assert.doesNotMatch(block, /aws_kms_key\.connector_oauth\.arn|connector_secret_prefix|connector_secret_root/, name);
  }
  assert.match(variables, /variable "connector_client_ids"/);
  assert.match(variables, /variable "aws_reference_role_prefixes"/);
  assert.match(variables, /variable "aws_reference_role_arns"/);
  assert.match(variables, /variable "connector_reference_ids"/);
  assert.match(outputs, /output "connector_role_arn"/);
  assert.match(outputs, /output "connector_kms_key_arn"/);
  assert.match(outputs, /output "connector_secret_prefix"/);
  assert.match(outputs, /output "connector_runtime_config"/);
  for (const name of ["ZASP_CONNECTOR_AWS_REGION", "ZASP_CONNECTOR_ROLE_ARN", "ZASP_CONNECTOR_WEB_IDENTITY_TOKEN_FILE", "ZASP_CONNECTOR_KMS_KEY_ARN", "ZASP_CONNECTOR_SECRET_PREFIX", "ZASP_POLICY_HISTORY_ENDPOINT", "ZASP_POLICY_HISTORY_INDEX", "ZASP_AWS_CUSTOMER_ROLE_PREFIXES", "ZASP_AWS_CUSTOMER_ROLE_ARNS", "ZASP_KUBERNETES_EGRESS_CIDRS", "ZASP_FINDING_TICKET_EGRESS_CIDRS", "ZASP_GITHUB_CLIENT_ID", "ZASP_GITHUB_CLIENT_SECRET_REFERENCE", "ZASP_GITHUB_APP_ID", "ZASP_GITHUB_PRIVATE_KEY_REFERENCE", "ZASP_OKTA_CLIENT_ID", "ZASP_OKTA_CLIENT_SECRET_REFERENCE"]) assert.match(outputs, new RegExp(name));
  assert.doesNotMatch(terraform, /aws_secretsmanager_secret_version|secret_string|secret_binary/i);
});

test("terraform isolates red team queue evidence and target credentials behind three identities", async () => {
  const [terraform, variables, outputs] = await Promise.all([
    readFile(new URL("../staging/main.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/variables.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/outputs.tf", import.meta.url), "utf8"),
  ]);
  for (const resource of [
    'resource "aws_kms_key" "red_team"',
    'resource "aws_s3_bucket" "red_team_evidence"',
    'resource "aws_s3_bucket_public_access_block" "red_team_evidence"',
    'resource "aws_s3_bucket_versioning" "red_team_evidence"',
    'resource "aws_s3_bucket_server_side_encryption_configuration" "red_team_evidence"',
    'resource "aws_iam_role" "red_team"',
    'resource "aws_iam_role_policy" "red_team"',
  ]) assert.match(terraform, new RegExp(resource.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(terraform, /"red-team-tests"\s*=\s*\{ visibility = 900, max_receive = 5, schema = "agentsec\.red-team-tests\.v1" \}/);
  const managedQueue = 'local.queue_encryption[each.key] == "provider-managed"';
  const expectedKey = [
    `${managedQueue} ? null`,
    'each.key == "red-team-tests" ? aws_kms_key.red_team.arn',
    'each.key == "attack-lab-jobs" ? aws_kms_key.attack_lab.arn',
    "aws_kms_key.staging.arn",
  ].join(" : ");
  for (const name of ["work", "dead_letter"]) {
    const block = terraform.match(new RegExp(`^resource "aws_sqs_queue" "${name}" \\{[\\s\\S]*?^\\}`, "m"))?.[0];
    assert.ok(block, `missing queue resource: ${name}`);
    assert.equal(block.match(/^ +kms_master_key_id\s*= (.+)$/m)?.[1], expectedKey, `${name} KMS key selection`);
    assert.equal(block.match(/^ +sqs_managed_sse_enabled\s*= (.+)$/m)?.[1], `${managedQueue} ? true : null`, `${name} SSE-SQS selection`);
  }
  for (const [key, account, secret] of [
    ["outbox", "zasp-red-team-outbox", "postgres-red-team-outbox-dsn"],
    ["worker", "zasp-red-team-worker", "postgres-red-team-worker-dsn"],
    ["adapter", "zasp-red-team-adapter", "postgres-red-team-adapter-dsn"],
  ]) assert.match(terraform, new RegExp(`${key}\\s*=\\s*\\{[\\s\\S]*?principal\\s*=\\s*"system:serviceaccount:agentsec:${account}"[\\s\\S]*?database_secret\\s*=\\s*"${secret}"`));
  const policyStart = terraform.indexOf('resource "aws_iam_role_policy" "red_team"');
  const policy = terraform.slice(policyStart, terraform.indexOf("\nresource ", policyStart + 1));
  for (const action of ["sqs:SendMessage", "sqs:ReceiveMessage", "s3:PutObject", "secretsmanager:GetSecretValue"]) assert.match(policy, new RegExp(action));
  assert.match(policy, /aws_sqs_queue\.work\["red-team-tests"\]\.arn/);
  assert.match(policy, /aws_s3_bucket\.red_team_evidence\.arn/);
  assert.match(policy, /secret:zasp\/red-team\/targets\/\*/);
  assert.doesNotMatch(policy, /"(?:s3|sqs|secretsmanager):\*"/);
  for (const principal of ["red_team_outbox_worker", "red_team_worker", "red_team_adapter"]) {
    assert.match(variables, new RegExp(`${principal}\\s*=\\s*string`));
    assert.match(terraform, new RegExp(`${principal}\\s*=\\s*var\\.database_principals\\.${principal}`));
  }
  assert.match(outputs, /output "red_team_release_authority"/);
  for (const name of ["queue_url", "evidence_bucket", "evidence_kms_key_arn", "outbox_role_arn", "worker_role_arn", "adapter_role_arn"]) assert.match(outputs, new RegExp(`${name}\\s*=`));
});

test("terraform isolates Attack Lab queue evidence proxy and runner pod networks", async () => {
  const [terraform, variables, outputs] = await Promise.all([
    readFile(new URL("../staging/main.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/variables.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/outputs.tf", import.meta.url), "utf8"),
  ]);
  for (const resource of [
    'resource "aws_kms_key" "attack_lab"',
    'resource "aws_s3_bucket" "attack_lab_evidence"',
    'resource "aws_s3_bucket_public_access_block" "attack_lab_evidence"',
    'resource "aws_s3_bucket_versioning" "attack_lab_evidence"',
    'resource "aws_s3_bucket_server_side_encryption_configuration" "attack_lab_evidence"',
    'resource "aws_s3_bucket_policy" "attack_lab_evidence"',
    'resource "aws_iam_role" "attack_lab"',
    'resource "aws_iam_role_policy" "attack_lab"',
    'resource "aws_eks_addon" "vpc_cni"',
    'resource "aws_iam_role_policy_attachment" "eks_vpc_resource_controller"',
    'resource "aws_security_group" "attack_lab_proxy"',
    'resource "aws_security_group" "attack_lab_ecr_endpoints"',
    'resource "aws_vpc_security_group_ingress_rule" "attack_lab_proxy_internal"',
    'resource "aws_vpc_security_group_egress_rule" "attack_lab_runner_ecr"',
    'resource "aws_vpc_security_group_egress_rule" "attack_lab_runner_s3"',
    'resource "aws_vpc_security_group_egress_rule" "attack_lab_runner_control_plane"',
    'resource "aws_vpc_security_group_ingress_rule" "attack_lab_runner_kubelet"',
  ]) assert.match(terraform, new RegExp(resource.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(terraform, /"attack-lab-jobs"\s*=\s*\{ visibility = 60, max_receive = 5, schema = "agentsec\.attack-lab-jobs\.v1" \}/);
  assert.match(terraform, /ENABLE_POD_ENI\s*=\s*"true"/);
  assert.match(terraform, /POD_SECURITY_GROUP_ENFORCING_MODE\s*=\s*"strict"/);
  assert.match(terraform, /addon_version\s*=\s*var\.vpc_cni_addon_version/);
  assert.match(terraform, /resource "aws_eks_cluster" "staging"[\s\S]*?version\s*=\s*var\.eks_kubernetes_version/);
  assert.match(terraform, /policy_arn\s*=\s*"arn:\$\{local\.partition\}:iam::aws:policy\/AmazonEKSVPCResourceController"/);
  assert.match(terraform, /aws:SourceArn[\s\S]*?arn:\$\{local\.partition\}:eks:\$\{var\.region\}:\$\{var\.account_id\}:fargateprofile\/\$\{var\.cluster_name\}\/\*[\s\S]*?aws:SourceAccount[\s\S]*?var\.account_id/);
  assert.match(terraform, /resource "aws_eks_fargate_profile" "attack_lab"[\s\S]*?depends_on\s*=\s*\[[\s\S]*?aws_eks_addon\.vpc_cni,[\s\S]*?aws_iam_role_policy_attachment\.eks_vpc_resource_controller,[\s\S]*?aws_iam_role_policy_attachment\.attack_lab_pod,[\s\S]*?\]/);
  assert.match(terraform, /toset\(\["ecr\.api", "ecr\.dkr", "kms", "logs", "secretsmanager", "sqs", "sts"\]\)/);
  assert.match(terraform, /resource "aws_vpc_endpoint" "s3"[\s\S]*?route_table_ids\s*=\s*\[aws_vpc\.staging\.main_route_table_id\]/);
  assert.match(terraform, /contains\(\["ecr\.api", "ecr\.dkr"\], each\.value\)\s*\?\s*\[[\s\S]*?aws_security_group\.vpc_endpoints\.id,[\s\S]*?aws_security_group\.attack_lab_ecr_endpoints\.id,[\s\S]*?\]\s*:\s*\[aws_security_group\.vpc_endpoints\.id\]/);
  for (const [key, account, secret] of [
    ["controller", "zasp-attack-lab-controller", "postgres-attack-lab-controller-dsn"],
    ["outbox", "zasp-attack-lab-outbox", "postgres-attack-lab-outbox-dsn"],
    ["proxy", "zasp-attack-lab-proxy", "postgres-attack-lab-proxy-dsn"],
  ]) assert.match(terraform, new RegExp(`${key}\\s*=\\s*\\{[\\s\\S]*?principal\\s*=\\s*"system:serviceaccount:agentsec:${account}"[\\s\\S]*?database_secret\\s*=\\s*"${secret}"`));
  const policyStart = terraform.indexOf('resource "aws_iam_role_policy" "attack_lab"');
  const policy = terraform.slice(policyStart, terraform.indexOf("\nresource ", policyStart + 1));
  for (const action of ["sqs:SendMessage", "sqs:ReceiveMessage", "s3:PutObject", "secretsmanager:GetSecretValue"]) assert.match(policy, new RegExp(action));
  assert.match(policy, /aws_sqs_queue\.work\["attack-lab-jobs"\]\.arn/);
  assert.match(policy, /aws_s3_bucket\.attack_lab_evidence\.arn/);
  assert.doesNotMatch(policy, /"(?:s3|sqs|secretsmanager):\*"/);
  const runnerGroup = terraform.slice(terraform.indexOf('resource "aws_security_group" "attack_lab"'), terraform.indexOf("\nresource ", terraform.indexOf('resource "aws_security_group" "attack_lab"') + 1));
  assert.doesNotMatch(runnerGroup, /cidr_blocks\s*=\s*\[aws_vpc\.staging\.cidr_block\]/);
  assert.ok(/resource "aws_vpc_security_group_egress_rule" "attack_lab_runner_proxy"[\s\S]*?referenced_security_group_id\s*=\s*aws_security_group\.attack_lab_proxy\.id[\s\S]*?from_port\s*=\s*local\.attack_lab_network\.rules\.proxy\.port/.test(terraform));
  assert.match(terraform, /referenced_security_group_id\s*=\s*aws_security_group\.attack_lab\.id[\s\S]*?from_port\s*=\s*8443[\s\S]*?to_port\s*=\s*8443/);
  assert.match(terraform, /security_group_id\s*=\s*aws_security_group\.attack_lab_proxy\.id[\s\S]*?referenced_security_group_id\s*=\s*aws_eks_cluster\.staging\.vpc_config\[0\]\.cluster_security_group_id[\s\S]*?from_port\s*=\s*8081[\s\S]*?to_port\s*=\s*8081/);
  assert.ok(/resource "aws_vpc_security_group_egress_rule" "attack_lab_runner_s3"[\s\S]*?prefix_list_id\s*=\s*aws_vpc_endpoint\.attack_lab_s3\.prefix_list_id[\s\S]*?from_port\s*=\s*local\.attack_lab_network\.rules\.s3\.port/.test(terraform));
  assert.ok(/resource "aws_vpc_security_group_egress_rule" "attack_lab_runner_control_plane"[\s\S]*?referenced_security_group_id\s*=\s*aws_eks_cluster\.staging\.vpc_config\[0\]\.cluster_security_group_id[\s\S]*?from_port\s*=\s*local\.attack_lab_network\.rules\.control_plane\.port/.test(terraform));
  assert.match(terraform, /resource "aws_vpc_security_group_ingress_rule" "attack_lab_runner_kubelet"[\s\S]*?referenced_security_group_id\s*=\s*aws_eks_cluster\.staging\.vpc_config\[0\]\.cluster_security_group_id[\s\S]*?from_port\s*=\s*10250[\s\S]*?to_port\s*=\s*10250/);
  assert.match(terraform, /for_each\s*=\s*toset\(var\.attack_lab_target_egress_cidrs\)/);
  for (const principal of ["attack_lab_controller", "attack_lab_outbox", "attack_lab_proxy"]) {
    assert.match(variables, new RegExp(`${principal}\\s*=\\s*string`));
    assert.match(terraform, new RegExp(`${principal}\\s*=\\s*var\\.database_principals\\.${principal}`));
  }
  assert.match(variables, /variable "vpc_cni_addon_version"/);
  assert.match(variables, /variable "eks_kubernetes_version"[\s\S]*?default\s*=\s*"1\.34"/);
  assert.match(variables, /variable "vpc_cni_addon_version"[\s\S]*?default\s*=\s*"v1\.22\.4-eksbuild\.3"/);
  assert.match(variables, /variable "attack_lab_target_egress_cidrs"/);
  assert.match(outputs, /output "s3_cidr_snapshot"[\s\S]*?sort\(aws_vpc_endpoint\.s3\.cidr_blocks\)/);
  assert.match(outputs, /output "attack_lab_release_authority"/);
  for (const name of ["queue_url", "evidence_bucket", "evidence_kms_key_arn", "controller_role_arn", "outbox_role_arn", "proxy_role_arn", "security_group_id", "proxy_security_group_id"]) assert.match(outputs, new RegExp(`${name}\\s*=`));
});

test("terraform provisions the exact encrypted v15 runtime plane and isolated identities", async () => {
  const [terraform, variables, outputs] = await Promise.all([
    readFile(new URL("../staging/main.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/variables.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/outputs.tf", import.meta.url), "utf8"),
  ]);
  for (const resource of [
    'resource "aws_kms_key" "runtime_raw"',
    'resource "aws_s3_bucket" "runtime_raw"',
    'resource "aws_s3_bucket_public_access_block" "runtime_raw"',
    'resource "aws_s3_bucket_versioning" "runtime_raw"',
    'resource "aws_s3_bucket_server_side_encryption_configuration" "runtime_raw"',
    'resource "aws_s3_bucket_lifecycle_configuration" "runtime_raw"',
    'resource "aws_iam_role" "runtime"',
    'resource "aws_iam_role_policy" "runtime"',
  ]) assert.match(terraform, new RegExp(resource.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")));
  assert.match(terraform, /runtime-events\s*=\s*\{ visibility = 120, max_receive = 5, schema = "agentsec\.runtime-events\.v1" \}/);
  assert.match(terraform, /runtime_raw_bucket_name\s*=\s*"zasp-runtime-raw-\$\{md5\(var\.account_id\)\}"/);
  assert.match(terraform, /versioning_configuration \{ status = "Enabled" \}/);
  assert.match(terraform, /kms_master_key_id = var\.evidence_encryption == "aws-kms" \? aws_kms_key\.runtime_raw\.arn : null/);
  for (const [key, account, secret] of [
    ["ingest", "zasp-runtime-ingest", "postgres-runtime-ingest-dsn"],
    ["gateway_control", "zasp-gateway-control", "postgres-gateway-control-dsn"],
    ["outbox", "zasp-runtime-outbox", "postgres-outbox-worker-dsn"],
    ["coordinator", "zasp-runtime-coordinator", "postgres-runtime-coordinator-dsn"],
    ["archive", "zasp-runtime-archive", "postgres-runtime-archive-dsn"],
    ["index", "zasp-runtime-index", "postgres-runtime-index-dsn"],
    ["correlation", "zasp-runtime-correlation", "postgres-runtime-correlation-dsn"],
    ["projection", "zasp-runtime-projection", "postgres-runtime-projection-dsn"],
    ["complete", "zasp-runtime-complete", "postgres-runtime-coordinator-dsn"],
  ]) {
    assert.match(terraform, new RegExp(`${key}\\s*=\\s*\\{[\\s\\S]*?principal\\s*=\\s*"system:serviceaccount:agentsec:${account}"[\\s\\S]*?database_secret\\s*=\\s*"${secret}"`));
  }
  const runtimePolicy = terraform.slice(terraform.indexOf('resource "aws_iam_role_policy" "runtime"'), terraform.indexOf("\nresource ", terraform.indexOf('resource "aws_iam_role_policy" "runtime"') + 1));
  for (const action of ["secretsmanager:DescribeSecret", "secretsmanager:GetSecretValue", "sts:GetCallerIdentity", "sqs:SendMessage", "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility", "sqs:GetQueueAttributes", "s3:PutObject", "s3:GetObject", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration", "kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey", "es:ESHttpGet", "es:ESHttpPost", "es:ESHttpPut"]) assert.match(runtimePolicy, new RegExp(action.replace(":", "\\:")));
  assert.match(runtimePolicy, /aws_sqs_queue\.work\["runtime-events"\]\.arn/);
  assert.match(runtimePolicy, /aws_s3_bucket\.runtime_raw\.arn/);
  assert.match(runtimePolicy, /aws_opensearch_domain\.events\.arn/);
  assert.match(runtimePolicy, /contains\(\["correlation", "projection"\], each\.key\)[\s\S]*?aws_secretsmanager_secret\.neo4j_projection_runtime\.arn/);
  assert.doesNotMatch(runtimePolicy, /"(?:s3|sqs|es):\*"/);
  for (const principal of ["runtime_coordinator", "runtime_archive", "runtime_index", "runtime_correlation", "runtime_projection", "gateway_control"]) {
    assert.match(variables, new RegExp(`${principal}\\s*=\\s*string`));
    assert.match(terraform, new RegExp(`${principal}\\s*=\\s*var\\.database_principals\\.${principal}`));
  }
  assert.match(outputs, /output "runtime_release_authority"/);
  for (const name of ["queue_url", "raw_bucket", "raw_kms_key_arn", "opensearch_endpoint", "ingest_role_arn", "gateway_control_role_arn", "outbox_role_arn", "coordinator_role_arn", "archive_role_arn", "index_role_arn", "correlation_role_arn", "projection_role_arn", "complete_role_arn"]) assert.match(outputs, new RegExp(`${name}\\s*=`));
  assert.doesNotMatch(terraform, /aws_secretsmanager_secret_version|secret_string|secret_binary/i);
});

test("production recovery renders isolated inert workers and least-privilege cloud authority", async () => {
  const resources = await renderRelease(release);
  const expected = new Map([
    ["agentsec-recovery-backup-outbox", ["zasp-recovery-backup-outbox", "recovery-outbox"]],
    ["agentsec-recovery-restore-outbox", ["zasp-recovery-restore-outbox", "recovery-outbox"]],
    ["agentsec-recovery-backup", ["zasp-recovery-backup", "recovery"]],
    ["agentsec-recovery-restore", ["zasp-recovery-restore", "recovery"]],
  ]);
  for (const [name, [serviceAccount, mode]] of expected) {
    const deployment = one(resources, "Deployment", name);
    const env = envOf(deployment);
    assert.equal(deployment.spec.replicas, 2, `${name} is promoted only by the explicit recovery canary input`);
    assert.equal(deployment.spec.template.spec.serviceAccountName, serviceAccount);
    assert.equal(deployment.spec.template.spec.automountServiceAccountToken, false);
    assert.equal(env.ZASP_WORKER_MODE, mode);
    assert.equal(env.ZASP_AWS_REGION, release.recovery.awsRegion);
    if (mode === "recovery") {
      assert.equal(env.ZASP_EVIDENCE_BUCKET, release.recovery.evidenceBucket);
      assert.equal(env.ZASP_EVIDENCE_KMS_KEY_ARN, release.recovery.evidenceKMSKeyArn);
      assert.equal(env.ZASP_RECOVERY_QUEUE_URL, name.endsWith("backup") ? release.recovery.backupQueueURL : release.recovery.restoreQueueURL);
    } else {
      assert.equal(env.ZASP_EVIDENCE_BUCKET, undefined);
      assert.equal(env.ZASP_EVIDENCE_KMS_KEY_ARN, undefined);
    }
    assert.equal(resources.some(({ kind, metadata }) => kind === "Ingress" && metadata?.name === name), false);
    one(resources, "PodDisruptionBudget", name);
    one(resources, "HorizontalPodAutoscaler", name);
    one(resources, "Service", name);
    one(resources, "ServiceMonitor", name);
  }
  const restore = envOf(one(resources, "Deployment", "agentsec-recovery-restore"));
  assert.equal(restore.ZASP_RECOVERY_NEON_SECRET_REFERENCE, "ref:neon/project-api-key");
  assert.equal(restore.ZASP_RECOVERY_KUBERNETES_ENDPOINT, "https://kubernetes.default.svc");
  assert.equal(restore.ZASP_RECOVERY_RUNNER_SERVICE_ACCOUNT, "agentsec-recovery-runner");
  assert.equal(resources.some(({ kind, metadata }) => kind === "ServiceAccount" && metadata?.name === "agentsec-recovery-runner"), false);
  const controllerRole = one(resources, "ClusterRole", "agentsec-recovery-controller");
  assert.deepEqual(controllerRole.rules.map(({ resources: names, resourceNames, verbs }) => [names, resourceNames ?? [], verbs]), [
    [["namespaces"], [], ["create", "get", "delete"]],
    [["rolebindings"], [], ["create", "get"]],
    [["clusterroles"], ["agentsec-recovery-namespace-operator"], ["bind"]],
  ]);
  const namespaceRole = one(resources, "ClusterRole", "agentsec-recovery-namespace-operator");
  assert.deepEqual(namespaceRole.rules.map(({ resources: names, verbs }) => [names, verbs]), [
    [["serviceaccounts"], ["create", "get"]],
    [["jobs"], ["create", "get"]],
    [["pods"], ["list"]],
    [["secrets"], ["create", "get"]],
    [["networkpolicies"], ["create", "get"]],
  ]);
  assert.equal(one(resources, "ClusterRoleBinding", "agentsec-recovery-controller").subjects[0].name, "zasp-recovery-restore");
  const admission = one(resources, "ValidatingAdmissionPolicy", "agentsec-recovery-namespace-fence");
  assert.equal(admission.spec.failurePolicy, "Fail");
  assert.match(JSON.stringify(admission.spec), /system:serviceaccount:agentsec:zasp-recovery-restore/);
  assert.ok(JSON.stringify(admission.spec).includes("^zasp-recovery-[a-f0-9]{32}$"));
  assert.match(JSON.stringify(admission.spec), /agentsec-recovery-namespace-operator/);
  assert.deepEqual(one(resources, "ValidatingAdmissionPolicyBinding", "agentsec-recovery-namespace-fence").spec.validationActions, ["Deny"]);

  const [terraform, outputs] = await Promise.all([
    readFile(new URL("../staging/main.tf", import.meta.url), "utf8"),
    readFile(new URL("../staging/outputs.tf", import.meta.url), "utf8"),
  ]);
  assert.match(terraform, /"recovery-backup-jobs"\s*=\s*\{ visibility = 30, max_receive = 100, schema = "agentsec\.recovery-backup-jobs\.v1" \}/);
  assert.match(terraform, /"recovery-restore-jobs"\s*=\s*\{ visibility = 30, max_receive = 100, schema = "agentsec\.recovery-restore-jobs\.v1" \}/);
  assert.match(terraform, /maxReceiveCount\s*=\s*each\.value\.max_receive/);
  assert.match(terraform, /resource "aws_kms_key" "recovery_signing"[\s\S]*?key_usage\s*=\s*"SIGN_VERIFY"[\s\S]*?customer_master_key_spec\s*=\s*"ECC_NIST_P256"/);
  assert.match(terraform, /recovery_backup_outbox[\s\S]*?system:serviceaccount:agentsec:zasp-recovery-backup-outbox/);
  assert.match(terraform, /recovery_restore_outbox[\s\S]*?system:serviceaccount:agentsec:zasp-recovery-restore-outbox/);
  assert.match(terraform, /recovery_backup[\s\S]*?system:serviceaccount:agentsec:zasp-recovery-backup/);
  assert.match(terraform, /recovery_restore[\s\S]*?system:serviceaccount:agentsec:zasp-recovery-restore/);
  const policyStart = terraform.indexOf('resource "aws_iam_role_policy" "recovery"');
  const policy = terraform.slice(policyStart, terraform.indexOf("\nresource ", policyStart + 1));
  for (const action of ["sqs:SendMessage", "sqs:GetQueueAttributes", "sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility", "s3:GetObject", "s3:PutObject", "kms:Sign", "kms:Verify", "secretsmanager:GetSecretValue"]) assert.match(policy, new RegExp(action.replace(":", "\\:")));
  assert.doesNotMatch(policy, /"(?:s3|sqs|kms|secretsmanager):\*"/);
  assert.match(outputs, /output "recovery_release_authority"/);
  assert.match(outputs, /backup_queue_url\s*=/);
  assert.match(outputs, /restore_queue_url\s*=/);
  assert.match(outputs, /signing_kms_key_arn\s*=/);

  const monitoring = await readFile(new URL("../staging/product/templates/monitoring.yaml", import.meta.url), "utf8");
  for (const alert of ["ZaspRecoveryUnavailable", "ZaspRecoveryDriverNotReady", "ZaspRecoveryQueueAge", "ZaspRecoveryHoldTooOld", "ZaspRecoveryExhaustion", "ZaspRecoveryLeaseLoss", "ZaspRecoveryCleanupFailure"]) assert.match(monitoring, new RegExp(alert));
  assert.match(monitoring, /count\(count by \(service\) \(agentsec_ready\{namespace="\{\{ \.Release\.Namespace \}\}",service=~"agentsec-recovery-\(backup\|restore\)\(-outbox\)\?"\}\)\) < 4/);
  assert.match(monitoring, /count\(count by \(service\) \(zasp_recovery_driver_ready\{namespace="\{\{ \.Release\.Namespace \}\}",service=~"agentsec-recovery-\(backup\|restore\)"\}\)\) < 2/);
});

function one(resources, kind, name) {
  const found = resources.filter((resource) => resource.kind === kind && resource.metadata?.name === name);
  assert.equal(found.length, 1, `${kind}/${name} count`);
  return found[0];
}

function envOf(workload) {
  return Object.fromEntries(workload.spec.template.spec.containers[0].env.map(({ name, value, valueFrom }) => [name, value ?? "fieldRef:" + valueFrom?.fieldRef?.fieldPath]));
}


test("API build dependency stage resolves its copied local health module", async () => {
  const launch = goTestRuntime();
  const env = { ...launch.env, GOWORK: "off" };
  const version = await exec(launch.executable, ["env", "GOVERSION"], { env, timeout: 10000, maxBuffer: 4096 });
  requireGoTestVersion(version.stdout);
  assert.equal(version.stderr, "");
  const repository = new URL("../../", import.meta.url);
  const dockerfile = await readFile(new URL("./api.Dockerfile", import.meta.url), "utf8");
  const directory = await mkdtemp(path.join(tmpdir(), "zasp-api-module-layout-"));
  let workdir;
  try {
    // Materialize the actual pre-download COPY instructions, without building an image.
    for (const line of dockerfile.split("\n")) {
      if (line.startsWith("RUN ")) {
        assert.equal(line, "RUN go mod download");
        break;
      }
      if (line.startsWith("WORKDIR ")) {
        const containerPath = line.slice("WORKDIR ".length);
        assert.ok(["/src", "/src/platform"].includes(containerPath));
        workdir = path.join(directory, containerPath);
        await mkdir(workdir, { recursive: true });
      }
      if (line.startsWith("COPY ")) {
        assert.ok(workdir);
        const fields = line.slice("COPY ".length).split(" ");
        const destination = fields.pop();
        const target = destination.startsWith("/") ? path.join(directory, destination) : path.join(workdir, destination);
        assert.ok(target.startsWith(directory + path.sep));
        await mkdir(target, { recursive: true });
        for (const source of fields) {
          assert.ok(["services/platform/go.mod", "services/platform/go.sum", "services/health"].includes(source));
          const input = new URL(source, repository);
          await cp(input, source === "services/health" ? target : path.join(target, path.basename(source)), { recursive: source === "services/health" });
        }
      }
    }
    const before = await Promise.all(["go.mod", "go.sum"].map((name) => readFile(path.join(workdir, name))));
    const { stdout } = await exec(launch.executable, ["list", "-mod=readonly", "-m", "-f", "{{.Path}} {{if .Replace}}{{.Replace.Dir}}{{end}}", "all"], {
      cwd: workdir, env, timeout: 30000,
    });
    const health = stdout.split("\n").filter((line) => line.startsWith("github.com/zasp-ai/zasp-sec/services/health "));
    assert.deepEqual(health, [`github.com/zasp-ai/zasp-sec/services/health ${path.join(directory, "src/health")}`]);
    assert.deepEqual(await readFile(path.join(directory, "src/health/go.mod")), await readFile(new URL("services/health/go.mod", repository)));
    assert.deepEqual(await Promise.all(["go.mod", "go.sum"].map((name) => readFile(path.join(workdir, name)))), before);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("release selects SSE-S3 only on the discovery and recovery evidence workloads", async () => {
  const values = structuredClone(release);
  for (const profile of [values.discovery, values.recovery]) {
    profile.evidenceEncryption = "provider-managed";
    profile.evidenceKMSKeyArn = "";
  }
  const resources = await renderRelease(values);
  const selected = resources.filter(r => r.kind === "Deployment" && r.spec.template.spec.containers[0].env?.some(e => e.name === "ZASP_EVIDENCE_ENCRYPTION" && e.value === "provider-managed"));
  assert.deepEqual(selected.map(r => r.metadata.name).sort(), ["agentsec-discovery-worker", "agentsec-recovery-backup", "agentsec-recovery-restore"]);
  for (const r of selected) assert.equal(envOf(r).ZASP_EVIDENCE_KMS_KEY_ARN, "");
  values.recovery.evidenceEncryption = "aws-kms";
  await assert.rejects(renderRelease(values), /release rejected/);
  values.discovery.evidenceEncryption = values.recovery.evidenceEncryption = "plaintext";
  await assert.rejects(renderRelease(values), /release rejected/);
});

test("release projects OpenBao tokens into only the four authorized workloads", async () => {
  const values = structuredClone(release);
  const cfg = {
    connectorSecretsProvider: "openbao", recoverySigningProvider: "openbao",
    namespace: "bao-system", kvMount: "connector-kv", transitKey: "1876a280-89c6-4aa4-aac0-ac263a11056a",
  };
  values.connectors.kmsKeyArn = "";
  const resources = await renderRelease(values, { schemaVersion: 49, openbaoClients: cfg });
  const clients = new Map([
    ["agentsec-api", "api"], ["agentsec-discovery-worker", "discovery"],
    ["agentsec-recovery-backup", "backup"], ["agentsec-recovery-restore", "restore"],
  ]);
  const selected = resources.filter(r => r.kind === "Deployment" && r.spec.template.metadata.labels["zasp.io/openbao-client"] === "true");
  assert.deepEqual(selected.map(r => r.metadata.name).sort(), [...clients.keys()].sort());
  for (const deployment of resources.filter(r => r.kind === "Deployment")) {
    const pod = deployment.spec.template.spec;
    const role = clients.get(deployment.metadata.name);
    if (!role) {
      assert.equal(pod.volumes?.some(v => v.name.startsWith("openbao-")) ?? false, false);
      assert.equal(pod.initContainers?.some(c => c.name === "prepare-openbao-credentials") ?? false, false);
      continue;
    }
    const [app] = pod.containers;
    const prep = pod.initContainers.find(c => c.name === "prepare-openbao-credentials");
    assert.equal(prep.image, app.image);
    assert.equal(prep.securityContext.runAsUser, 65532);
    assert.equal(prep.securityContext.allowPrivilegeEscalation, false);
    assert.equal(prep.securityContext.readOnlyRootFilesystem, true);
    assert.deepEqual(prep.securityContext.capabilities.drop, ["ALL"]);
    assert.deepEqual(prep.volumeMounts.map(v => v.name).sort(), ["openbao-private", "openbao-source"]);
    const source = pod.volumes.find(v => v.name === "openbao-source").projected;
    assert.equal(source.defaultMode, 0o440);
    assert.deepEqual(source.sources, [
      { secret: { name: `zasp-openbao-${role}`, items: [{ key: "token", path: "token" }] } },
      { configMap: { name: "zasp-openbao-ca", items: [{ key: "ca.crt", path: "ca.crt" }] } },
    ]);
    assert.equal(pod.volumes.find(v => v.name === "openbao-private").emptyDir.medium, "Memory");
    assert.deepEqual(app.volumeMounts.filter(v => v.name.startsWith("openbao-")), [
      { name: "openbao-private", mountPath: "/run/zasp-openbao", subPath: "private", readOnly: true },
    ]);
    const env = envOf(deployment);
    assert.equal(env.ZASP_OPENBAO_ADDR, "https://openbao.bao-system.svc:8200");
    assert.equal(env.ZASP_OPENBAO_TOKEN_FILE, "/run/zasp-openbao/token");
    assert.equal(env.ZASP_OPENBAO_CA_FILE, "/run/zasp-openbao/ca.crt");
    if (role === "api" || role === "discovery") {
      assert.equal(env.ZASP_OPENBAO_KV_MOUNT, cfg.kvMount);
      assert.equal(env.ZASP_CONNECTOR_SECRETS_PROVIDER, "openbao");
      assert.equal(env.ZASP_CONNECTOR_KMS_KEY_ARN, undefined);
      assert.equal(env.ZASP_OPENBAO_TRANSIT_KEY, undefined);
    } else {
      assert.equal(env.ZASP_OPENBAO_TRANSIT_KEY, cfg.transitKey);
      assert.equal(env.ZASP_RECOVERY_SIGNING_PROVIDER, "openbao");
      assert.equal(env.ZASP_RECOVERY_SIGNING_KMS_KEY_ARN, role === "restore" ? values.recovery.signingKMSKeyArn : undefined);
      assert.equal(env.ZASP_OPENBAO_KV_MOUNT, undefined);
    }
  }
  const prep = one(resources, "Deployment", "agentsec-api").spec.template.spec.initContainers.find(c => c.name === "prepare-openbao-credentials");
  const temp = await mkdtemp(path.join(tmpdir(), "zasp-openbao-projection-"));
  try {
    const source = path.join(temp, "source");
    const staging = path.join(temp, "staging");
    await Promise.all([mkdir(source), mkdir(staging)]);
    await writeFile(path.join(source, "ca.crt"), "fixture CA");
    const script = prep.args[0].replaceAll("/source/", source + "/").replaceAll("/staging/", staging + "/");
    for (const token of ["original-fixture", "rotated-fixture"]) {
      await writeFile(path.join(source, "token"), token);
      await exec(prep.command[0], [...prep.command.slice(1), script]);
      assert.equal(await readFile(path.join(staging, "private/token"), "utf8"), token);
      assert.equal((await stat(path.join(staging, "private"))).mode & 0o777, 0o700);
      for (const file of ["token", "ca.crt"]) assert.equal((await stat(path.join(staging, "private", file))).mode & 0o777, 0o400);
    }
  } finally {
    await rm(temp, { force: true, recursive: true });
  }
  const policy = one(resources, "NetworkPolicy", "zasp-openbao-client-egress").spec;
  assert.deepEqual(policy.podSelector.matchLabels, { "zasp.io/openbao-client": "true" });
  assert.deepEqual(policy.egress, [{ to: [{
    namespaceSelector: { matchLabels: { "kubernetes.io/metadata.name": "bao-system" } },
    podSelector: { matchLabels: { "app.kubernetes.io/name": "openbao" } },
  }], ports: [{ port: 8200, protocol: "TCP" }] }]);
  for (const invalid of [
    { namespace: "agentsec" }, { namespace: "x/../../etc" }, { kvMount: "secret/other" },
    { transitKey: "alias/unpinned" }, { connectorSecretsProvider: "aws-secrets-manager" },
    { recoverySigningProvider: "invalid" }, { token: "never-render" },
  ]) await assert.rejects(renderRelease(values, { schemaVersion: 49, openbaoClients: { ...cfg, ...invalid } }), /release rejected/);
});

test("release projects OpenBao restore verifier after a signing rollback", async () => {
  const resources = await renderRelease(release, { schemaVersion: 49, openbaoClients: {
    namespace: "bao-system", transitKey: "1876a280-89c6-4aa4-aac0-ac263a11056a",
  } });
  const selected = resources.filter(r => r.kind === "Deployment" && r.spec.template.metadata.labels["zasp.io/openbao-client"] === "true");
  assert.deepEqual(selected.map(r => r.metadata.name), ["agentsec-recovery-restore"]);
  assert.equal(envOf(selected[0]).ZASP_RECOVERY_SIGNING_PROVIDER, "aws-kms");
  assert.equal(envOf(selected[0]).ZASP_RECOVERY_SIGNING_KMS_KEY_ARN, release.recovery.signingKMSKeyArn);
  const backup = envOf(one(resources, "Deployment", "agentsec-recovery-backup"));
  assert.equal(backup.ZASP_OPENBAO_TOKEN_FILE, undefined);
  assert.equal(backup.ZASP_RECOVERY_SIGNING_KMS_KEY_ARN, release.recovery.signingKMSKeyArn);
});

const runtimeReaders = ["archive", "index", "session-index-v2", "correlation", "projection"];
const openbaoClients = {
  namespace: "openbao-system", secretsProvider: "openbao", appKvMount: "zasp-app",
  connectorSecretsProvider: "openbao", kvMount: "zasp-kv",
  recoverySigningProvider: "openbao", transitKey: "00000000-0000-4000-8000-000000000001",
  transitMount: "transit", encryptionKey: "zasp-runtime-cache",
};

function managedRelease() {
  const current = structuredClone(release);
  for (const group of [current.discovery, current.recovery, current.redTeam, current.attackLab]) {
    group.evidenceEncryption = "provider-managed";
    group.evidenceKMSKeyArn = "";
  }
  current.runtime.rawEncryption = "provider-managed";
  current.runtime.rawKMSKeyArn = "";
  current.recovery.signingKMSKeyArn = "";
  current.connectors.kmsKeyArn = "";
  return current;
}

test("release projects OpenBao startup secrets per workload and grants Transit only to sensor readers", async () => {
  const settings = { ...openbaoClients };
  const pending = renderRelease(managedRelease(), { ...canonicalRuntimeFixture(), openbaoClients: settings });
  settings.appKvMount = "outside";
  const resources = await pending;
  const providers = resources.filter(r => r.kind === "SecretProviderClass");
  assert.ok(providers.length > 20);
  for (const { metadata, spec } of providers) {
    assert.equal(spec.provider, "openbao");
    assert.equal(spec.parameters.roleName, metadata.name);
    for (const { objectName, secretPath } of load(spec.parameters.objects)) {
      assert.equal(secretPath, `zasp-app/data/startup/${metadata.name}/${objectName}`);
    }
  }
  const consumers = [], publishers = [];
  for (const resource of resources.filter(r => r.kind === "Deployment" && r.spec.template.spec.containers[0].env)) {
    const env = envOf(resource), name = resource.metadata.name;
    const reader = runtimeReaders.some(stage => name === "agentsec-runtime-" + stage);
    assert.equal(env.ZASP_OPENBAO_ENCRYPTION_KEY, reader ? "zasp-runtime-cache" : undefined, name);
    assert.equal(env.ZASP_OPENBAO_TRANSIT_MOUNT, reader ? "transit" : undefined, name);
    if (reader) assert.equal(env.ZASP_OPENBAO_ADDR, "https://openbao.openbao-system.svc:8200");
    if (env.ZASP_OPENBAO_KV_MOUNT) assert.ok(["agentsec-api", "agentsec-discovery-worker"].includes(name));
    if (env.ZASP_EVIDENCE_ENCRYPTION === "provider-managed") consumers.push(name);
    if (env.ZASP_QUEUE_ENCRYPTION === "provider-managed") publishers.push(name);
    assert.ok(Object.entries(env).every(([key, value]) => !key.endsWith("_KMS_KEY_ARN") || !value), name);
  }
  assert.deepEqual(consumers.sort(), [
    "attack-lab-controller", "red-team-worker", "discovery-worker", "event-ingest", "security-agent",
    "recovery-backup", "recovery-restore", "runtime-complete", ...runtimeReaders.map(stage => "runtime-" + stage),
  ].map(name => "agentsec-" + name).sort());
  assert.deepEqual(publishers.sort(), [
    "attack-lab-outbox", "attack-lab-controller", "red-team-outbox", "red-team-worker",
    "runtime-outbox", "runtime-coordinator", "discovery-worker", "outbox-publisher",
    "recovery-backup-outbox", "recovery-restore-outbox", "recovery-backup", "recovery-restore",
  ].map(name => "agentsec-" + name).sort());
  const api = envOf(one(resources, "Deployment", "agentsec-api"));
  assert.equal(api.ZASP_SECRETS_PROVIDER, "openbao");
  assert.equal(api.ZASP_OPENBAO_APP_KV_MOUNT, "zasp-app");
  assert.equal(api.ZASP_OPENBAO_KV_MOUNT, "zasp-kv");
  assert.equal(envOf(one(resources, "Deployment", "agentsec-recovery-backup")).ZASP_RECOVERY_SIGNING_PROVIDER, "openbao");
});

test("explicit queue encryption allows customer KMS for queues, storage and sensor cache independently", async () => {
  const current = structuredClone(release);
  const cacheKey = current.runtime.cacheKMSKeyArn = "arn:aws:kms:us-west-2:123456789012:key/aabbccdd-1111-4111-8111-111111111111";
  const resources = await renderRelease(current, { ...canonicalRuntimeFixture(), queueEncryption: "aws-kms" });
  for (const stage of [...runtimeReaders, "complete", "outbox", "coordinator"]) {
    const env = envOf(one(resources, "Deployment", "agentsec-runtime-" + stage));
    assert.equal(env.ZASP_RUNTIME_CACHE_KMS_KEY_ARN, runtimeReaders.includes(stage) ? cacheKey : undefined);
    if (["outbox", "coordinator"].includes(stage)) assert.equal(env.ZASP_QUEUE_ENCRYPTION, "aws-kms");
    else assert.equal(env.ZASP_EVIDENCE_ENCRYPTION, "aws-kms");
  }
  await assert.rejects(renderRelease(current, { ...canonicalRuntimeFixture(), openbaoClients }), /runtime cache requires|release rejected/);
  current.runtime.cacheKMSKeyArn = cacheKey.replace("123456789012", "987654321098");
  assert.throws(() => hostedReleaseInputs(current, canonicalRuntimeFixture()), /release rejected/);
  assert.throws(() => hostedReleaseInputs(release, { ...canonicalRuntimeFixture(), queueEncryption: "none" }), /release rejected/);
});
