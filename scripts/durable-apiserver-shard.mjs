import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { runWebhookTests, webhookAuthorityTests } from "../deploy/production/security-agent-webhook-runtime.mjs";

const shardCount = 8;
const packageResult = /^ok\s+github\.com\/zasp-ai\/zasp-sec\/services\/platform\/apiserver\s+(?:[0-9.]+s|\(cached\))$/;
const testName = /^Test[\p{L}\p{Nd}_]*$/u;
// Multi-database PostgreSQL suites that each take 5-20 minutes under -race.
// Keep them on distinct shards so no single shard approaches the 75m deadline.
const heavyPostgresSuites = [
  "TestSecurityAgentRelease61JournalTicksPostgres",
  "TestSecurityAgentWorker63RecoveryWindowPostgres",
  "TestSecurityAgentRelease61PartialTicksPostgres",
  "TestSecurityAgentMultistepPlanningWorkerProcessPostgres",
  "TestSecurityAgentRelease61ArtifactTicksPostgres",
  "TestSecurityAgentRelease61OrchestrationPreflightPostgres",
  "TestSecurityAgentAttackLabRuntimePostgres",
  "TestSecurityAgentWorker63FinishMatrixPostgres",
];

function separateHeavySuites(lines) {
  const heavySet = new Set(heavyPostgresSuites);
  const occupied = new Set();
  const half = shardCount / 2;
  for (const suite of heavyPostgresSuites) {
    const index = lines.indexOf(suite);
    if (index < 0) continue;
    const currentShard = index % shardCount;
    if (!occupied.has(currentShard)) {
      occupied.add(currentShard);
      continue;
    }
    for (let step = 0; step < shardCount; step++) {
      const delta = (step + half) % shardCount;
      if (delta === 0) continue;
      const targetShard = (currentShard + delta) % shardCount;
      if (occupied.has(targetShard)) continue;
      const forward = index + delta;
      const backward = index - (shardCount - delta);
      const candidate = forward < lines.length ? forward : backward;
      if (candidate >= 0 && candidate < lines.length && !heavySet.has(lines[candidate])) {
        [lines[index], lines[candidate]] = [lines[candidate], lines[index]];
        occupied.add(candidate % shardCount);
        break;
      }
    }
  }
}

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
  separateHeavySuites(lines);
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
