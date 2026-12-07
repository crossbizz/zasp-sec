import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const organization = "pid_10000001-0000-4000-8000-000000000001";
const workspace = "pid_10000002-0000-4000-8000-000000000002";
const environment = "pid_10000003-0000-4000-8000-000000000003";
const actor = "pid_10000004-0000-4000-8000-000000000004";
const integration = "pid_94000001-0000-4000-8000-000000000001";
const snapshot = "pid_97000001-0000-4000-8000-000000000001";
const sync = "pid_97000002-0000-4000-8000-000000000001";
const artifact = "pid_97000003-0000-4000-8000-000000000001";
const scope = [organization, workspace, environment].join("/");
const scopeSQL = [organization, workspace, environment].map(id => "'" + id + "'").join(",");
const recordCount = 5000;
const pageSize = 100;

function fixtureID(kind, number) {
  const hex = number.toString(16);
  return `pid_${kind}${hex.padStart(6, "0")}-0000-4000-8000-${hex.padStart(12, "0")}`;
}

// Seed the canonical shapes without invoking external connector or storage work.
async function seed(sql) {
  await sql(`BEGIN;
SELECT public.zasp_inventory_scope_state(${scopeSQL});
CREATE TEMP TABLE v10_scale_seed ON COMMIT DROP AS
SELECT n, ('pid_a1'||lpad(to_hex(n),6,'0')||'-0000-4000-8000-'||lpad(to_hex(n),12,'0')) entity_id,
 ('pid_a2'||lpad(to_hex(n),6,'0')||'-0000-4000-8000-'||lpad(to_hex(n),12,'0')) evidence_id,
 ('pid_a3'||lpad(to_hex(n),6,'0')||'-0000-4000-8000-'||lpad(to_hex(n),12,'0')) finding_id,
 'Scale fixture agent '||lpad(n::text,4,'0') agent_name,
 'Scale fixture finding '||lpad(n::text,4,'0') finding_name,
 'github:repository:'||n::text||':agent_project' native_id,
 jsonb_build_object('name','example/scale-'||lpad(n::text,4,'0'),'owner','example','repository','scale-'||lpad(n::text,4,'0'),'installation_id',42) stable_fields,
 '{"discovery":{"method":"inferred","platform":"github_repository","signals":["manifest:mcp_config"]}}'::jsonb attributes
FROM generate_series(1,${recordCount}) n;
INSERT INTO public.zasp_discovery_syncs(organization_id,workspace_id,environment_id,id,integration_id,idempotency_key,request_digest,trigger_kind,principal_id,parser_version,tool_version)
VALUES(${scopeSQL},'${sync}','${integration}','v10-paid-scale-fixture-sync',decode(repeat('ab',32),'hex'),'manual','${actor}','parser_v1','tool_v1');
INSERT INTO public.zasp_discovery_snapshots(organization_id,workspace_id,environment_id,id,integration_id,sync_id,generation,source,manifest_reference,manifest_checksum,state,candidate_digest,apply_result,complete,is_last_good,collected_at,committed_at)
VALUES(${scopeSQL},'${snapshot}','${integration}','${sync}',1,'github','s3://zasp-local-fixture/v10-scale/manifest.json',decode(repeat('ab',32),'hex'),'complete',decode(repeat('ab',32),'hex'),'{}',true,true,transaction_timestamp(),transaction_timestamp());
INSERT INTO public.zasp_inventory_entities(organization_id,workspace_id,environment_id,id,kind,display_name,stable_fields,state,first_seen_at,last_seen_at,version,
 product_kind,confidence_basis_points,winning_evidence_id,winning_snapshot_id,winning_generation,observed_at,fresh_until,projection_version,
 winning_integration_id,winning_provider,winning_source,winning_source_native_id,winning_identity_rule,winning_source_projection,winning_attributes)
 SELECT ${scopeSQL},entity_id,'agent',agent_name,stable_fields,'active',transaction_timestamp(),transaction_timestamp(),1,
 'agent',6000,evidence_id,'${snapshot}',1,transaction_timestamp(),transaction_timestamp()+interval '1 day',1,
 '${integration}','github','github',native_id,1,1,attributes
 FROM v10_scale_seed ORDER BY n;
INSERT INTO public.zasp_inventory_evidence(organization_id,workspace_id,environment_id,id,integration_id,snapshot_id,entity_id,object_reference,checksum,media_type,schema_version,parser_version,collected_at,source,generation,artifact_reference,artifact_key,artifact_version_id,size_bytes,tool_version)
 SELECT ${scopeSQL},evidence_id,'${integration}','${snapshot}',entity_id,'s3://zasp-local-fixture/v10-scale/'||n::text||'.json',digest(convert_to(n::text,'UTF8'),'sha256'),'application/json','raw_v1','parser_v1',transaction_timestamp(),'github',1,'${artifact}','v10-scale/'||n::text||'.json','fixture-'||n::text,128,'tool_v1'
 FROM v10_scale_seed ORDER BY n;
INSERT INTO public.zasp_inventory_source_observations(organization_id,workspace_id,environment_id,integration_id,source,entity_id,source_native_id,snapshot_id,source_state,attributes,first_seen_at,last_seen_at,provider,source_kind,display_name,stable_fields,identity_namespace,product_kind,generation,content_digest,evidence_id,confidence_basis_points,observed_at,fresh_until,identity_rule_version,identity_priority,source_projection_version)
 SELECT ${scopeSQL},'${integration}','github',entity_id,native_id,'${snapshot}','present',attributes,transaction_timestamp(),transaction_timestamp(),'github','github_agent_project',agent_name,stable_fields,'github_agent_project','agent',1,
 digest(convert_to(native_id,'UTF8'),'sha256'),evidence_id,6000,transaction_timestamp(),transaction_timestamp()+interval '1 day',1,120,1
 FROM v10_scale_seed ORDER BY n;
INSERT INTO public.zasp_risk_findings(organization_id,workspace_id,environment_id,id,source,title,severity,status,agent_id,created_at,updated_at)
 SELECT ${scopeSQL},finding_id,'posture',finding_name,'high','open',entity_id,transaction_timestamp(),transaction_timestamp()
 FROM v10_scale_seed ORDER BY n;
INSERT INTO public.zasp_risk_finding_evidence(organization_id,workspace_id,environment_id,finding_id,position,evidence_id)
 SELECT ${scopeSQL},finding_id,1,evidence_id FROM v10_scale_seed ORDER BY n;
COMMIT;`, 120_000);
  const witness = await sql(`SELECT json_build_object(
  'agents', (SELECT count(*) FROM public.zasp_inventory_entities
    WHERE (organization_id, workspace_id, environment_id) = (${scopeSQL})
      AND product_kind = 'agent' AND state = 'active'),
  'linked_findings', (SELECT count(*) FROM public.zasp_risk_findings f
    JOIN public.zasp_inventory_entities a
      ON (a.organization_id, a.workspace_id, a.environment_id, a.id) = (f.organization_id, f.workspace_id, f.environment_id, f.agent_id)
    WHERE (f.organization_id, f.workspace_id, f.environment_id) = (${scopeSQL}) AND f.status = 'open'),
  'phase', public.zasp_inventory_scope_state(${scopeSQL})->>'phase'
)`);
  const result = JSON.parse(witness);
  assert.deepEqual(result, { agents: recordCount, linked_findings: recordCount, phase: "cutover" });
  return result;
}

async function evaluate(cdp, expression) {
  const result = await cdp.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  return result.exceptionDetails ? undefined : result.result?.value;
}

async function eventually(check, message, timeout = 45_000) {
  const deadline = performance.now() + timeout;
  do {
    const result = await check();
    if (result) return result;
    await delay(125);
  } while (performance.now() < deadline);
  throw new Error(message);
}

function displayState(cdp, states, timeout) {
  return eventually(() => evaluate(cdp, `(() => {
    const text = document.body?.innerText ?? "";
    return ${JSON.stringify(states)}.find(state => text.includes(state));
  })()`), "the browser did not reach a settled state", timeout);
}

async function click(cdp, label, parent = "body") {
  await eventually(() => evaluate(cdp, `(() => {
    const parent = document.querySelector(${JSON.stringify(parent)});
    const control = Array.from(parent?.querySelectorAll("button,a") ?? []).find(element =>
      !element.disabled && (element.getAttribute("aria-label") === ${JSON.stringify(label)} ||
      element.textContent.trim() === ${JSON.stringify(label)}));
    if (!control || (control.matches("button") && !Object.keys(control).some(key => key.startsWith("__reactProps$")))) return false;
    control.click();
    return true;
  })()`), "the browser did not expose the requested control");
}

async function search(cdp, label, value) {
  await eventually(() => evaluate(cdp, `(() => {
    const input = [...document.querySelectorAll("input")].find(element =>
      element.getAttribute("aria-label") === ${JSON.stringify(label)});
    if (!input || !Object.keys(input).some(key => key.startsWith("__reactProps$"))) return false;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, ${JSON.stringify(value)});
    input.dispatchEvent(new Event("input", { bubbles: true }));
    return true;
  })()`), "the browser did not expose the requested filter");
}

function waitForDrawer(cdp, title) {
  const selector = `[role="dialog"][aria-label=${JSON.stringify(title)}]`;
  return eventually(() => evaluate(cdp, `Boolean(document.querySelector(${JSON.stringify(selector)}))`),
    "the browser did not open the requested detail drawer");
}

async function read(cdp, requestPath) {
  const response = await evaluate(cdp, `(async () => {
    try {
      const response = await fetch(${JSON.stringify(requestPath)}, {
        headers: { "X-Zasp-Expected-Scope": ${JSON.stringify(scope)} },
        cache: "no-store",
        signal: AbortSignal.timeout(15_000),
      });
      if (!response.ok) return { status: response.status };
      return { status: response.status, data: await response.json() };
    } catch {
      return { status: null };
    }
  })()`);
  return response ?? { status: null };
}

async function checkCollection(cdp, endpoint, pagesToCheck, checkItem) {
  const ids = new Set();
  let cursor;
  let firstPageMs;
  const totalPages = recordCount / pageSize;
  for (let page = 1; page <= pagesToCheck; page++) {
    const query = new URLSearchParams({ limit: String(pageSize) });
    if (cursor) query.set("cursor", cursor);
    const started = performance.now();
    const { status, data } = await read(cdp, `${endpoint}?${query}`);
    if (page === 1) firstPageMs = Math.round(performance.now() - started);
    if (status !== 200) return { status, failedPage: page, verified: ids.size, firstPageMs };
    assert.equal(data.items.length, pageSize);
    for (const item of data.items) {
      checkItem(item);
      assert.equal(ids.has(item.id), false, "duplicate record across pages");
      ids.add(item.id);
    }
    const hasMore = page < totalPages;
    assert.equal(data.page_info.has_more, hasMore);
    assert.equal(Boolean(data.page_info.next_cursor), hasMore);
    if (hasMore) assert.notEqual(data.page_info.next_cursor, cursor);
    cursor = data.page_info.next_cursor;
  }
  assert.equal(ids.size, pagesToCheck * pageSize);
  return { status: 200, verified: ids.size, pages: pagesToCheck, firstPageMs };
}

export async function runMountedInventoryScaleJourney({ cdp, publicOrigin, sql, project, browserConsoleErrors }) {
  const evidence = await mkdtemp(path.join(os.tmpdir(), "zasp-v10-scale-evidence-"));
  const started = performance.now();
  const results = { probes: {} };
  const failed = [];
  const agent = fixtureID("a1", recordCount);
  const finding = fixtureID("a3", recordCount);
  const agentName = `Scale fixture agent ${recordCount}`;
  const findingTitle = `Scale fixture finding ${recordCount}`;
  const move = location => cdp.send("Page.navigate", { url: publicOrigin + location });
  const capture = async name => {
    const image = await cdp.send("Page.captureScreenshot", { format: "png" });
    await writeFile(path.join(evidence, `${name}.png`), Buffer.from(image.data, "base64"), { flag: "wx", mode: 0o600 });
  };
  const probe = async (name, check) => {
    const began = performance.now();
    let result;
    try {
      result = await check();
    } catch (error) {
      result = { passed: false, failure: error instanceof assert.AssertionError ? "assertion_failed" : "probe_incomplete" };
    }
    if (!result.passed) failed.push(name);
    results.probes[name] = { ...result, elapsedMs: Math.round(performance.now() - began) };
    console.log("Paid inventory scale probe", name, JSON.stringify(results.probes[name]));
  };

  try {
    results.seal = await sql("SELECT zasp_baseline.state()->>'artifact', zasp_baseline.state()->>'intact'");
    assert.match(results.seal, /^[0-9a-f]{64}\|true$/);
    results.seal = results.seal.split("|")[0];
    results.seed = await seed(sql);
    await project(organization);

    await cdp.send("Emulation.setDeviceMetricsOverride", { width: 1366, height: 900, mobile: false, deviceScaleFactor: 1 });
    await move("/api/v1/session/start?return_to=%2Fadministration%2Fplan");
    await eventually(async () => {
      const { cookies } = await cdp.send("Network.getCookies", { urls: [publicOrigin] });
      return cookies.some(cookie => cookie.name === "__Host-zasp_session" && cookie.secure && cookie.httpOnly);
    }, "pinned browser sign-in did not establish a session", 25_000);
    await project(organization);
    await displayState(cdp, ["Startup"]);
    const plan = await read(cdp, "/api/v1/organization/plan");
    assert.equal(plan.status, 200);
    assert.equal(plan.data.organization_id, organization);
    assert.equal(plan.data.tier, "startup");
    results.tier = plan.data.tier;

    await probe("agent_detail", async () => {
      const { status, data } = await read(cdp, `/api/v1/agents/${agent}`);
      return { status, passed: status === 200 && data.summary.name === agentName && data.evidence.length === 1 };
    });
    await probe("finding_detail", async () => {
      const { status, data } = await read(cdp, `/api/v1/findings/${finding}`);
      return { status, passed: status === 200 && data.agent_id === agent && data.evidence_ids.length === 1 };
    });
    await probe("agents_api", async () => {
      const result = await checkCollection(cdp, "/api/v1/agents", recordCount / pageSize, item => {
        assert.equal(item.kind, "agent");
        assert.match(item.name, /^Scale fixture agent [0-9]{4}$/);
        const number = Number(item.name.slice(-4));
        assert.ok(number >= 1 && number <= recordCount);
        assert.equal(item.id, fixtureID("a1", number));
      });
      return { ...result, passed: result.status === 200 };
    });
    await probe("findings_api", async () => {
      const result = await checkCollection(cdp, "/api/v1/findings", 2, item => {
        assert.equal(item.status, "open");
        assert.match(item.title, /^Scale fixture finding [0-9]{4}$/);
        const number = Number(item.title.slice(-4));
        assert.ok(number >= 1 && number <= recordCount);
        assert.equal(item.id, fixtureID("a3", number));
        assert.equal(item.agent_id, fixtureID("a1", number));
        assert.deepEqual(item.evidence_ids, [fixtureID("a2", number)]);
      });
      return { ...result, passed: result.status === 200 };
    });
    await probe("grouped_findings_api", async () => {
      const { status, data } = await read(cdp, "/api/v1/findings?view=all&limit=25");
      if (status !== 200) return { status, passed: false };
      assert.equal(data.summary.total_groups, recordCount);
      assert.equal(data.summary.filtered_groups, recordCount);
      assert.equal(data.items.length, 25);
      assert.ok(data.page_info.has_more && data.page_info.next_cursor);
      const query = new URLSearchParams({ view: "all", q: findingTitle, limit: "25" });
      const filtered = await read(cdp, `/api/v1/findings?${query}`);
      if (filtered.status !== 200) return { status, filteredStatus: filtered.status, passed: false };
      assert.equal(filtered.data.summary.filtered_groups, 1);
      assert.equal(filtered.data.items.length, 1);
      assert.equal(filtered.data.items[0].id, finding);
      assert.equal(filtered.data.items[0].agent_id, agent);
      return { status, groups: data.summary.total_groups, matchingGroups: 1, passed: true };
    });
    await probe("agents_ui", async () => {
      await move("/discovery/assets");
      const first = "Scale fixture agent 0001";
      const errors = ["Inventory could not be loaded", "Inventory is unavailable in this scope", "Product API unavailable", "Authorization rejected"];
      const initialState = await displayState(cdp, [first, ...errors]);
      await capture("agents");
      if (initialState !== first) return { state: initialState, passed: false };
      await click(cdp, "Next", "nav[aria-label='Agents pages']");
      await displayState(cdp, ["Scale fixture agent 0101"]);
      await capture("agents-second-page");
      await click(cdp, "Search and filter all agents");
      const total = `${recordCount} total`;
      const state = await displayState(cdp, [total, ...errors], 120_000);
      await capture("agents-filter");
      if (state !== total) return { state, passed: false };
      await search(cdp, "Filter Agents", agentName);
      await click(cdp, `Open ${agentName}`);
      await waitForDrawer(cdp, agentName);
      await capture("agent-detail");
      return { state, passed: true };
    });
    await probe("finding_link_ui", async () => {
      const query = new URLSearchParams({
        entity_id: finding, organization_id: organization, workspace_id: workspace, environment_id: environment,
      });
      await move(`/violations?${query}`);
      await waitForDrawer(cdp, findingTitle);
      await capture("linked-finding-detail");
      return { passed: true };
    });
    await probe("findings_ui", async () => {
      await move("/violations");
      await click(cdp, "All findings");
      const total = `${recordCount} groups`;
      const totalWithComma = `${recordCount.toLocaleString("en-US")} groups`;
      const state = await displayState(cdp, [total, totalWithComma, "Findings are unavailable"]);
      await capture("findings");
      if (state !== total && state !== totalWithComma) return { state, passed: false };
      await search(cdp, "Filter findings", findingTitle);
      await click(cdp, `Open ${findingTitle}`);
      await waitForDrawer(cdp, findingTitle);
      await capture("filtered-finding-detail");
      return { state, passed: true };
    });
    results.javascriptExceptions = browserConsoleErrors.length;
    if (results.javascriptExceptions > 0) failed.push("browser_javascript");
    assert.equal(failed.length, 0, `paid inventory scale acceptance failed: ${failed.join(", ")}`);
  } finally {
    results.elapsedMs = Math.round(performance.now() - started);
    await writeFile(path.join(evidence, "result.json"), JSON.stringify(results, null, 2) + "\n", { flag: "wx", mode: 0o600 });
    console.log("Paid inventory scale evidence", evidence);
  }
}
