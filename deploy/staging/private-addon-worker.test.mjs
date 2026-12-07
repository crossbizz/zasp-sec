import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { load, loadAll } from "js-yaml";

const source = name => readFile(new URL("./product/" + name, import.meta.url), "utf8");

test("private upload grants and the ingress allow exactly the configured worker origin", async t => {
  const chart = await mkdtemp(join(tmpdir(), "zasp-private-worker-ingress-"));
  t.after(() => rm(chart, { recursive: true, force: true }));
  await mkdir(join(chart, "templates"));
  await writeFile(join(chart, "Chart.yaml"), await source("Chart.yaml"));
  for (const file of ["_private-addon-worker.tpl", "ingress.yaml"]) await writeFile(join(chart, "templates", file), await source("templates/" + file));
  const base = load(await source("values.yaml"));
  Object.assign(base.ingress, { host: "ui.test.invalid", tlsSecretName: "ui-cert" });
  base.global.publicOrigin = "https://ui.test.invalid";
  const valuesFile = join(chart, "values.json");
  async function renderIngress(worker, posthog = base.posthog, name = "zasp-product") {
    await writeFile(valuesFile, JSON.stringify({ ...base, privateAddonWorker: worker, posthog }));
    const { stdout } = await promisify(execFile)("helm", ["template", "private-pilot", chart, "-f", valuesFile]);
    return loadAll(stdout).find(item => item?.metadata?.name === name);
  }
  const snippet = "nginx.ingress.kubernetes.io/configuration-snippet";
  const render = async (worker, posthog) => (await renderIngress(worker, posthog)).metadata.annotations[snippet];
  assert.match(await render(base.privateAddonWorker), /connect-src 'self';/);
  const id = "pid_11111111-2222-4333-8444-555555555555";
  const scope = [id,id,id].join("/");
  const cfg = {scope, origin: "https://worker.test.invalid:8443", resultCredentialID: id};
  assert.match(await render(cfg), /connect-src 'self' https:\/\/worker\.test\.invalid:8443;/);
  const browser = {...base.posthog, host: "https://eu.i.posthog.com", browserEnabled: true};
  assert.match(await render(cfg, browser), /connect-src 'self' https:\/\/worker\.test\.invalid:8443;/);
  const enabled = {...browser, enabled: true};
  const csp = await render(cfg, enabled);
  assert.match(csp, /connect-src 'self' https:\/\/worker\.test\.invalid:8443 https:\/\/eu\.i\.posthog\.com https:\/\/eu-assets\.i\.posthog\.com;/);
  assert.doesNotMatch(csp, /worker-src|blob:/);
  assert.doesNotMatch(csp, /script-src[^;]*posthog/);
  const callback = await renderIngress(cfg, enabled, "zasp-discovery-callback");
  const callbackHeaders = callback.metadata.annotations;
  assert.equal(callbackHeaders["nginx.ingress.kubernetes.io/enable-access-log"], "false");
  assert.match(callbackHeaders[snippet], /connect-src 'self';/);
  assert.match(callbackHeaders[snippet], /Referrer-Policy "no-referrer" always;/);
  assert.deepEqual(callback.spec.rules[0].http.paths.map(({ path, pathType }) => [path, pathType]), [["/auth/discovery/callback", "Exact"]]);
  const replayOff = await render(base.privateAddonWorker, {...enabled, replaySampleRate: 0, host: "https://analytics.test.invalid:8443"});
  assert.match(replayOff, /connect-src 'self' https:\/\/analytics\.test\.invalid:8443;/);
  assert.doesNotMatch(replayOff, /worker-src|blob:/);
  for (const host of ["http://example.test", "https://*.example.test", "https://example.test:65536", "https://example.test/path", "https://example.test; https://another.test"]) {
    await assert.rejects(render(cfg, {...enabled, host}), /posthog\.host/);
  }
  for (const invalid of [{origin:"https://*.test.invalid"}, {origin:"https://worker.test.invalid/path"}, {origin:"https://worker.test.invalid:65536"}, {scope:""}, {resultCredentialID:"invalid"}, {retained:"false"}]) {
    await assert.rejects(render({...cfg,...invalid}), /privateAddonWorker/);
  }
  const workload = await source("templates/workloads.yaml");
  assert.match(workload,/with include "zasp\.privateAddonWorker\.origin" \$root[\s\S]*?ZASP_PRIVATE_ADDON_WORKER_ORIGIN[\s\S]*?ZASP_PRIVATE_ADDON_WORKER_SCOPE/);
});
