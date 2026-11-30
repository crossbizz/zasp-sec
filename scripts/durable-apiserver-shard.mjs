import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { runWebhookTests, webhookAuthorityTests } from "../deploy/production/security-agent-webhook-runtime.mjs";

const shardCount = 8;
const packageResult = /^ok\s+github\.com\/zasp-ai\/zasp-sec\/services\/platform\/apiserver\s+(?:[0-9.]+s|\(cached\))$/;
const testName = /^Test[\p{L}\p{Nd}_]*$/u;

export function durableApiserverShard(inventory, shard) {
  if (!Number.isInteger(shard) || shard < 0 || shard >= shardCount) {
    throw new Error("Expected an apiserver shard from 0 through 7");
  }
  const lines = inventory.trimEnd().split(/\r?\n/);
  if (!packageResult.test(lines.pop())) throw new Error("Missing successful apiserver go test -list result");
  if (lines.length < shardCount || lines.some(name => !testName.test(name))) {
    throw new Error("Incomplete or malformed apiserver test list");
  }
  if (new Set(lines).size !== lines.length) throw new Error("Duplicate apiserver test name");

  // Adjacent tests often build the same expensive PostgreSQL fixture. Spread
  // each family across the runners while keeping each test's subtests together.
  lines.sort();
  const planning = lines.indexOf("TestSecurityAgentMultistepPlanningWorkerProcessPostgres");
  const finish = lines.indexOf("TestSecurityAgentWorker63FinishMatrixPostgres");
  if (planning >= 0 && finish >= 0 && planning % shardCount === finish % shardCount) {
    // These matrices set up 29 and 10 independent databases. Their shared
    // shard reached the package deadline. Exchange the smaller matrix with
    // one nearby test halfway around the rotation, preserving all shard sizes.
    const half = shardCount / 2;
    const peer = finish + half < lines.length ? finish + half : finish - half;
    [lines[finish], lines[peer]] = [lines[peer], lines[finish]];
  }
  const selected = lines.filter((_, index) => index % shardCount === shard);
  return { total: lines.length, selected, pattern: `^(${selected.join("|")})$` };
}

export function durableFixtureGroups(selected) {
  return {
    native: selected.filter(name => !webhookAuthorityTests.includes(name)),
    webhooks: selected.filter(name => webhookAuthorityTests.includes(name)),
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [file, shard, mode] = process.argv.slice(2);
  if (process.argv.length > 5 || !file || !/^[0-7]$/.test(shard) || ![undefined, "--native", "--run-webhooks"].includes(mode)) {
    throw new Error("Usage: node scripts/durable-apiserver-shard.mjs TEST_LIST SHARD [--native|--run-webhooks]");
  }
  const { total, selected, pattern } = durableApiserverShard(readFileSync(file, "utf8"), Number(shard));
  console.error(`Apiserver shard ${Number(shard) + 1} of ${shardCount}, running ${selected.length} of ${total} tests`);
  if (mode === undefined) {
    console.log(pattern);
  } else {
    const { native, webhooks } = durableFixtureGroups(selected);
    if (mode === "--native") console.log(`^(${native.join("|")})$`);
    else await runWebhookTests(webhooks, { durable: true });
  }
}
