import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnOwnedCommand } from "../../scripts/owned-command.mjs";
import { createOwnedBrowserPostgres } from "../../scripts/owned-browser-postgres.mjs";
import { goTestRuntime, requireGoTestVersion } from "./go-test-runtime.mjs";

export const webhookAuthorityTests = Object.freeze([
  "TestSecurityAgentWebhookReleaseCyclePostgres",
  "TestSecurityAgentWebhookAuthorityPostgres",
  "TestSecurityAgentWebhookApprovalPostgres",
  "TestSecurityAgentWebhookIdempotencyPostgres",
  "TestSecurityAgentWebhookLeasePostgres",
  "TestSecurityAgentWebhookPrior57ExistingTestPostgres",
  "TestSecurityAgentWebhookPrior57AttackLabPostgres",
  "TestSecurityAgentWebhookPrior58ExistingTestPostgres",
  "TestSecurityAgentWebhookPrior58AttackLabPostgres",
  "TestSecurityAgentWebhookCandidate59ExistingTestPostgres",
  "TestSecurityAgentWebhookCandidate59AttackLabPostgres",
]);

export function validateWebhookTestEvents(raw, names) {
  const events = raw.trim().split("\n").filter(Boolean).map(line => JSON.parse(line));
  assert.ok(events.length > 0, "no Go test events");
  assert.ok(!events.some(e => e.Action === "skip"), "unexpected Go test skip");
  for (const name of names) {
    assert.equal(events.filter(e => e.Test === name && e.Action === "run").length, 1, `missing or repeated test ${name}`);
    assert.equal(events.filter(e => e.Test === name && e.Action === "pass").length, 1, `test failed: ${name}`);
  }
  assert.ok(!events.some(e => e.Action === "fail"), "Go tests failed");
  return events;
}

export async function runWebhookRuntime(args = process.argv.slice(2)) {
  assert.deepEqual(args, ["--group", "authority"], "select --group authority");
  await runWebhookTests(webhookAuthorityTests);
}

export async function runWebhookTests(tests, { durable = false } = {}) {
  assert.ok(tests.every(name => webhookAuthorityTests.includes(name)));
  assert.equal(new Set(tests).size, tests.length);
  if (!tests.length) return;
  const root = fileURLToPath(new URL("../../", import.meta.url));
  const platform = path.join(root, "services/platform");
  const output = await mkdtemp(path.join(tmpdir(), "zasp-webhook-authority-"));
  const runtime = goTestRuntime();
  const childEnv = { ...runtime.env };
  if (durable) {
    // Retain the shard's compiled worker fixtures when running individual Go tests.
    for (const key of ["ZASP_RECONCILE_CLIENT_BINARY", "ZASP_ATTACK_LAB_TASK2_WORKER_BINARY", "ZASP_ACTION_RECOVERY_WORKER_BINARY"]) {
      if (process.env[key]) childEnv[key] = process.env[key];
    }
  }
  const active = new Set();
  let postgres;
  let cancelled = false;
  function checkActive() {
    if (cancelled) throw new Error("Webhook PostgreSQL verification interrupted");
  }
  async function command(executable, argv, env = runtime.env, cwd = platform, timeout = 120000) {
    checkActive();
    const owned = spawnOwnedCommand(executable, argv, { cwd, env });
    active.add(owned);
    const timer = setTimeout(() => void owned.stop(), timeout);
    try {
      const result = await owned.completed;
      assert.equal(result.status, 0, `${executable} failed: ${result.stderr || result.stdout}`);
      return result.stdout;
    } finally { clearTimeout(timer); active.delete(owned); }
  }
  const stop = async () => {
    await Promise.all([...active].map(p => p.stop()));
    if (postgres) await postgres.stop();
  };
  const interrupted = () => {
    cancelled = true;
    void stop().finally(() => { process.exitCode = 1; });
  };
  process.once("SIGINT", interrupted); process.once("SIGTERM", interrupted);
  console.log(`WEBHOOK_EVIDENCE ${output}`);
  try {
    requireGoTestVersion(await command(runtime.executable, ["env", "GOVERSION"]));
    const image = "postgres@sha256:80630f83606d8db77d30b3851b16a9f78be2d0d4dda6f7b82a1fdca5ebe3acba";
    if (durable) await command("docker", ["pull", image]);
    const architecture = (await command("docker", ["image", "inspect", image, "--format", "{{.Architecture}}"])).trim();
    assert.ok(["amd64", "arm64"].includes(architecture));
    const relay = path.join(output, "postgres-relay"), binary = path.join(output, "apiserver.test");
    await command(runtime.executable, ["build", "-o", relay, "./internal/ownedpgrelay"], { ...runtime.env, GOOS: "linux", GOARCH: architecture, CGO_ENABLED: "0" });
    const buildFlags = durable ? ["-race"] : [];
    await command(runtime.executable, ["test", ...buildFlags, "-c", "-o", binary, "./apiserver"]);
    const failures = [];
    for (const name of tests) {
      const listener = net.createServer();
      await new Promise((resolve, reject) => { listener.once("error", reject); listener.listen(0, "127.0.0.1", resolve); });
      const port = listener.address().port;
      await new Promise(resolve => listener.close(resolve));
      checkActive();
      postgres = createOwnedBrowserPostgres({ port, isolatedRelay: relay });
      await postgres.start();
      checkActive();
      console.log(`WEBHOOK_CONTAINER ${postgres.containerID} network=none test=${name}`);
      // The approval suite installs once, then exercises 18 independently bounded cases.
      const timeout = name === "TestSecurityAgentWebhookApprovalPostgres" ? "15m" : "180s";
      const owned = spawnOwnedCommand(runtime.executable, ["tool", "test2json", "-t", "-p", "apiserver", binary, `-test.run=^${name}$`, "-test.v", `-test.timeout=${timeout}`], {
        cwd: path.join(platform, "apiserver"), env: { ...childEnv, ZASP_WEBHOOK_TEST_PORT: String(port), ZASP_WEBHOOK_TEST_CONTAINER: postgres.containerID },
      });
      active.add(owned);
      const result = await owned.completed;
      active.delete(owned);
      await writeFile(path.join(output, `${name}.jsonl`), result.stdout, { mode: 0o600 });
      await writeFile(path.join(output, `${name}.stderr`), result.stderr, { mode: 0o600 });
      process.stdout.write(result.stdout);
      try {
        validateWebhookTestEvents(result.stdout, [name]);
        assert.equal(result.status, 0);
      } catch (error) {
        failures.push(new Error(name, { cause: error }));
      }
      await postgres.stop(); postgres = undefined;
    }
    if (failures.length) throw new AggregateError(failures, "Webhook PostgreSQL verification failed");
  } finally {
    await stop();
    process.removeListener("SIGINT", interrupted); process.removeListener("SIGTERM", interrupted);
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runWebhookRuntime().catch(error => { console.error(error); process.exitCode = 1; });
}
