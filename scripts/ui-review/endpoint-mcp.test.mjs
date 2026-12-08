import assert from "node:assert/strict";
import test from "node:test";
import { bootstrap, fixture, id, pageOf } from "./fixtures.mjs";
import { assertBluePrimaryAction } from "./shell-audit.mjs";

const origin = new URL(process.env.ZASP_UI_REVIEW_ORIGIN || "http://localhost:3077").origin;
const cohort = "jamf-pilot";
const tool = "mcp__records__UpdateRecord";
const adapter = "macos_claude_mcp";
const device = id(701);
const coverage_digest = "a".repeat(64);
const at = "2026-12-05T19:00:00Z";
const intentPath = `/api/v1/endpoint-mcp/cohorts/${cohort}/tool-policy`;
const selector = { client: "claude_code", adapter, tool };

test("the visual review fixtures serve scoped managed endpoint reads", () => {
  const fallbacks = [];
  const read = path => fixture(new URL(path, origin), fallback => fallbacks.push(fallback));
  const usage = read("/api/v1/endpoint-mcp/usage?limit=50");
  const legacyDevice = read(`/api/v1/devices/${device}/mcp-usage?limit=50`);
  const managedDevice = read(`/api/v1/devices/${id(703)}/mcp-usage?limit=50`);
  const deployments = read("/api/v1/device-enrollments/managed/deployments");
  const policy = read("/api/v1/endpoint-mcp/cohorts/Jamf-pilot/tool-policy");
  assert.deepEqual(fallbacks, []);
  assert.equal(usage.next_after, null);
  assert.equal(usage.items[0].used, 1);
  assert.equal(usage.coverage.expected, 2);
  assert.equal(legacyDevice.device_id, device);
  assert.equal(legacyDevice.mcp_policy, null);
  assert.equal(legacyDevice.health, null);
  assert.equal(managedDevice.items[0].tool, usage.items[0].tool);
  assert.equal(managedDevice.mcp_policy.state, "applied");
  assert.equal(managedDevice.health.client_status, "active");
  assert.equal(deployments.items[0].provider, "jamf");
  assert.equal(deployments.items[0].roster_status, "fresh");
  assert.equal(policy.devices[0].device_id, managedDevice.device_id);
});

test("managed MCP console shows scoped use, conflicts, refreshed acknowledgment and exact removal in Chromium", { timeout: 120_000 }, async () => {
  assert(["127.0.0.1", "localhost"].includes(new URL(origin).hostname), "Browser fixture requires a loopback web app");
  const { chromium } = await import(process.env.ZASP_PLAYWRIGHT_MODULE || "playwright-core");
  const browser = await chromium.launch({ executablePath: process.env.ZASP_CHROMIUM || "/usr/bin/chromium", headless: true, args: ["--no-sandbox"] });
  const mutations = [];
  const failures = [];
  let revision = 0;
  let acknowledged = 0;
  let rules = [];
  function deviceStatus() {
    return { device_id: device, desired_revision: revision, delivered_revision: acknowledged,
      delivered_intent_revision: acknowledged, delivered_at: acknowledged ? at : null, acknowledged_revision: acknowledged,
      acknowledged_intent_revision: acknowledged, acknowledged_at: acknowledged ? at : null, expires_at: null,
      state: revision === 0 ? "unpublished" : acknowledged === revision ? "applied" : "pending_delivery", last_attempt_at: null, next_retry_at: null,
      last_error_code: null };
  }
  function policy() {
    return { cohort, adapter, revision, rules, devices: [deviceStatus()], device_count: 1, unsupported_device_count: 0,
      offline_device_count: 0, coverage_digest };
  }
  const item = { ...selector, selector_id: "b".repeat(64), cohort, origin_scope: "all_matching_aliases", configured: 0,
    attempts: 2, used: 1, succeeded: 1, failed: 0, unknown: 1, denied: 0, would_block: 0, device_count: 1, device_ids: [device],
    last_observed_at: at, source_classes: ["client_reported"], transports: ["unknown"], server_aliases: ["records"] };
  const deployment = { id: id(702), cohort, provider: "jamf", provider_tenant: "staging", provider_group: "42", roster_status: "fresh",
    roster_version: 1, roster_refreshed_at: at, assigned_count: 1, retired_count: 0 };

  async function browserContext(admin, foreign = false) {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    const identity = { ...bootstrap, permissions: admin ? bootstrap.permissions : ["view"],
      ...(foreign && {
        organization_id: id(201), workspace_id: id(202), environment_id: id(203), correlation_id: id(204),
        principal: { ...bootstrap.principal, id: id(204), organization_id: id(201), organization_reference: "foreign-ui-review", member_reference: "foreign-reviewer" },
      }) };
    const scope = `${identity.organization_id}/${identity.workspace_id}/${identity.environment_id}`;
    await context.route("**/*", async route => {
      const request = route.request(), url = new URL(request.url());
      if (url.origin !== origin) return route.abort();
      if (!url.pathname.startsWith("/api/v1/")) return route.continue();
      const reply = (json, status = 200, headers = {}) => route.fulfill({ json, status, headers: { "Cache-Control": "no-store", ...headers } });
      if (url.pathname === "/api/v1/session/bootstrap") return reply(identity);
      if (url.pathname === "/api/v1/organization/plan") {
        assert.equal(request.headers()["x-zasp-expected-scope"], scope);
        return reply({ ...fixture(url), organization_id: identity.organization_id });
      }
      if (url.pathname === "/api/v1/workflow-mutation-receipts") return reply({ items: [] });
      if (url.pathname === "/api/v1/endpoint-mcp/usage") {
        assert.equal(request.headers()["x-zasp-expected-scope"], scope);
        return reply({ items: foreign ? [] : [item], next_after: null, coverage: { expected: foreign ? 0 : 1, online: foreign ? 0 : 1, stale: 0,
          active: foreign ? 0 : 1, client_pending: 0, unsupported: 0, degraded: 0, queued_events: 0, dropped_receipts: 0 } });
      }
      if (url.pathname === intentPath && request.method() === "PUT") {
        assert(admin && !foreign);
        assert.equal(request.headers()["x-zasp-expected-scope"], scope);
        assert.equal(request.headers()["x-csrf-token"], bootstrap.csrf_token);
        assert.equal(request.headers()["x-zasp-fresh-auth"], "confirmed");
        assert.match(request.headers()["idempotency-key"], /^endpoint-mcp-/);
        const body = request.postDataJSON();
        mutations.push(body);
        if (body.expected_revision !== revision) return reply({ code: "version_conflict", message: "Changed", correlation_id: id(4), retryable: false }, 409);
        assert.equal(body.coverage_digest, coverage_digest);
        revision++;
        rules = body.action === "block" ? [{ ...selector, mode: body.mode }] : [];
        return reply({ ...policy(), audit_id: id(703) }, 200, { "X-Audit-ID": id(703) });
      }
      if (url.pathname === intentPath) return reply(policy());
      if (url.pathname === "/api/v1/device-enrollments/managed/deployments") return reply({ items: [deployment] });
      if (url.pathname === `/api/v1/devices/${device}/mcp-usage`) return reply({ device_id: device, cohort, next_after: null, mcp_policy: deviceStatus(), health: null,
        items: [{ ...selector, credential_generation: 1, call_id: "c".repeat(64), attempted_at: at, completed_at: null,
          outcome: "unknown", verdict: "deny", policy_revision: acknowledged, destination_effect: "unknown", source_class: "client_reported", server_alias: "records", transport: "unknown" }] });
      if (url.pathname === `/api/v1/devices/${device}`) return reply({ id: device, cohort, state: "active", version: 1,
        credential_generation: 1, connection: "online", last_seen: at, policy_revision: 0, reported_policy_revision: 0,
        acknowledged: false, queued_receipts: 0, dropped_receipts: 0, reported_adapter: "macos_claude_pretool_v2",
        observation_count: 0, inventory_partitions: 0, partition_summaries: [], recent_observations: [] });
      if (url.pathname === "/api/v1/devices") return reply({ items: [], next_after_id: null, counts: { expected: 1, online: 1, enrolled: 1, acknowledged: 0 } });
      return reply(pageOf([]));
    });
    context.on("page", page => page.on("pageerror", error => failures.push(error.message)));
    return context;
  }

  async function openUsage(page) {
    assert((await page.goto(`${origin}/inventory/tools`, { waitUntil: "commit", timeout: 60_000 }))?.ok());
    await page.getByRole("tab", { name: "Endpoint usage" }).click();
  }

  async function review(page) {
    await page.getByRole("button", { name: "Review policy" }).click();
    const dialog = page.getByRole("dialog", { name: "Review endpoint MCP policy" });
    await dialog.getByText(/Every origin configured with this exact alias/).waitFor();
    return dialog;
  }

  try {
    const admin = await browserContext(true);
    const first = await admin.newPage(), competing = await admin.newPage();
    assert((await first.goto(`${origin}/integrations/sensors?tab=devices`, { waitUntil: "commit", timeout: 60_000 }))?.ok());
    await first.getByRole("heading", { name: "Managed deployments" }).waitFor();
    await first.getByRole("table", { name: "Managed endpoint deployments" }).getByText(cohort).waitFor();

    await openUsage(first);
    await assertBluePrimaryAction(first.getByRole("button", { name: "Apply filters", exact: true }), "Endpoint usage Apply filters");
    await first.getByText("1 (1 succeeded, 0 failed)").waitFor();
    const evidenceFilter = first.getByRole("combobox", { name: "Evidence on this page" });
    await evidenceFilter.selectOption({ label: "Configured reports" });
    await first.getByText(/Configured tool listings are unavailable from the current Claude Code hooks/).waitFor();
    await first.getByText("No configured tool reports in this view.").waitFor();
    await evidenceFilter.selectOption("all");
    const firstReview = await review(first);
    await openUsage(competing);
    const staleReview = await review(competing);
    await staleReview.getByText(/Desired intent revision 0/).waitFor();

    await firstReview.getByLabel("Policy mode").selectOption("enforce");
    await firstReview.getByRole("button", { name: "Publish block" }).click();
    await firstReview.getByText(/Block revision 1 queued/).waitFor();
    await staleReview.getByRole("button", { name: "Publish block" }).click();
    await staleReview.getByText(/Policy or device coverage changed/).waitFor();
    await staleReview.getByText(/Desired intent revision 1/).waitFor();
    assert.equal(revision, 1);

    await openUsage(first);
    const refreshed = await review(first);
    await refreshed.getByText("pending delivery", { exact: true }).waitFor();
    acknowledged = 1;
    await refreshed.getByRole("button", { name: "Refresh policy status" }).click();
    await refreshed.getByText("Acknowledged revision 1").waitFor();
    await refreshed.getByRole("button", { name: "Remove block" }).click();
    await refreshed.getByText(/Removal revision 2 queued/).waitFor();
    await refreshed.getByRole("table", { name: "Cohort policy delivery" }).getByRole("link", { name: device }).click();
    const evidence = first.getByRole("region", { name: "Device MCP usage" });
    await evidence.getByText("Acknowledged revision 1").waitFor();
    await evidence.getByText("Denied before dispatch").waitFor();
    assert.equal(await evidence.getByRole("row", { name: /UpdateRecord/ }).getByText("Unknown", { exact: true }).count(), 2);
    assert.deepEqual(mutations, [
      { ...selector, expected_revision: 0, coverage_digest, action: "block", mode: "enforce" },
      { ...selector, expected_revision: 0, coverage_digest, action: "block", mode: "monitor" },
      { ...selector, expected_revision: 1, coverage_digest, action: "remove_block" },
    ]);

    const viewer = await (await browserContext(false)).newPage();
    await openUsage(viewer);
    const viewerReview = await review(viewer);
    await viewerReview.getByText(/Desired intent revision 2/).waitFor();
    assert.equal(await viewerReview.getByRole("button", { name: "Publish block" }).count(), 0);
    const foreign = await (await browserContext(false, true)).newPage();
    await openUsage(foreign);
    await foreign.getByText("No managed endpoint MCP calls in the last 30 days.").waitFor();
    assert.equal(await foreign.getByText(tool).count(), 0);
    assert.deepEqual(failures, []);
  } finally {
    await browser.close();
  }
});
