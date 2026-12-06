import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

const files = pathname => readFile(new URL(pathname, import.meta.url), "utf8");

test("the managed MCP issuer and roster runner are opt-in and have distinct authority", async () => {
  const [template, image, api] = await Promise.all([
    files("../staging/product/templates/managed-endpoint-mcp.yaml"),
    files("./control-plane.Dockerfile"),
    files("../staging/product/templates/workloads.yaml"),
  ]);
  const [issuer, roster] = template.split("kind: CronJob");
  assert.ok(roster);
  assert.match(issuer, /eq .Values.global.environment "staging"/);
  assert.match(issuer, /endpoint-mcp-issuer/);
  assert.match(issuer, /ZASP_ENDPOINT_MCP_ISSUER_DSN/);
  assert.match(issuer, /ZASP_OPENBAO_TOKEN_FILE/);
  assert.doesNotMatch(issuer, /CLIENT_SECRET|zasp-managed-enrollment/);
  assert.match(roster, /concurrencyPolicy: Forbid/);
  assert.match(roster, /endpoint-mdm-roster/);
  assert.match(roster, /ZASP_ENDPOINT_MDM_ROSTER_CLIENT_SECRET/);
  assert.doesNotMatch(roster, /ZASP_OPENBAO_TOKEN_FILE|ZASP_ENDPOINT_MCP_TRANSIT_KEY/);
  assert.match(api, /ZASP_MANAGED_ENROLLMENT_KEY_FILE/);
  assert.doesNotMatch(api, /ZASP_ENDPOINT_MCP_TRANSIT_KEY/);
  assert.match(image, /\.\/cmd\/endpoint-mcp-issuer/);
  assert.match(image, /\.\/cmd\/endpoint-mdm-roster/);
});

test("Helm renders staging-only workloads without sharing issuer and roster credentials", async t => {
  const helm = process.env.ZASP_TEST_HELM ?? "helm";
  if (spawnSync(helm, ["version", "--short"]).error?.code === "ENOENT") {
    t.skip("requires Helm");
    return;
  }
  const dir = await mkdtemp(join(tmpdir(), "zasp-mcp-chart-"));
  t.after(() => rm(dir, {recursive: true, force: true}));
  await mkdir(join(dir, "templates"));
  await writeFile(join(dir, "Chart.yaml"), "apiVersion: v2\nname: managed-mcp-fixture\nversion: 0.1.0\n");
  await Promise.all(["managed-endpoint-mcp.yaml", "_openbao-clients.tpl", "_baseline-schema.tpl"].map(async name => {
    await writeFile(join(dir, "templates", name), await files(`../staging/product/templates/${name}`));
  }));
  const args = ["template", "managed-mcp", dir, "--namespace", "pilot", "-f", join(dir, "values.json")];
  const values = {
    profile: "saas", global: {environment: "staging"}, schema: {install: "baseline"}, database: {provider: "postgres"}, postgres: {},
    managedEndpointMCP: {enabled: false, image: `example.invalid/endpoint@sha256:${"e".repeat(64)}`,
      enrollmentSecret: "enrollment-verifier", openbaoNamespace: "pilot-bao", databaseCIDRs: ["192.0.2.2/32"], databasePort: 5432,
      issuer: {databaseSecret: "issuer-db", organization: "org", workspace: "ws", environment: "env", cohort: "test", publicKey: "sample-key", transitKey: "sample-key", transitVersion: "1"},
      roster: {enabled: true, secret: "roster-db-and-provider", providerCIDRs: ["192.0.2.3/32"], deployment: "sample-deployment", provider: "jamf", tenant: "jamf.example.invalid", group: "123", clientID: "sample-client"}},
  };
  const run = async () => {
    await writeFile(join(dir, "values.json"), JSON.stringify(values));
    return spawnSync(helm, args, {encoding: "utf8"});
  };
  let result = await run();
  assert.equal(result.status, 0, result.stderr);
  assert.equal(result.stdout.trim(), "");
  values.managedEndpointMCP.enabled = true;
  result = await run();
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /name: endpoint-mcp-issuer/);
  assert.match(result.stdout, /name: endpoint-mdm-roster/);
  assert.match(result.stdout, /zasp-openbao-endpoint-mcp-issuer/);
  assert.match(result.stdout, /zasp\.io\/openbao-client: "true"/);
  assert.match(result.stdout, /192\.0\.2\.3\/32/);
  values.global.environment = "production";
  result = await run();
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /requires a staging deployment/);
});
