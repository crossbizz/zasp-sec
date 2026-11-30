import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

// These are the six Go packages and the Node test executed by health:contract:test.
const packages = new Set(["health", "platform/healthserver", "platform/agentsec-api",
  "platform/agentsec-worker", "event-ingest", "runtime-gateway"]);
const nodeFile = "openapi/internal-health.test.mjs";
const modulePrefix = "github.com/zasp-ai/zasp-sec/services/";
const root = fileURLToPath(new URL("..", import.meta.url));

function trackedTests() {
  const paths = [...packages].map(pkg => `:(top,glob)services/${pkg}/*_test.go`);
  const result = spawnSync("git", ["grep", "--no-color", "-n", "-o", "-E",
    '^func[[:space:]]+Test[A-Za-z0-9_]+\\(|^[[:space:]]*it\\("[a-zA-Z0-9 ,.-]+",|(^|[^[:alnum:]_])t\\.(Fatalf?|Errorf?|Fail(Now)?)\\(',
    "HEAD", "--", nodeFile, ...paths], {
    cwd: root, encoding: "utf8", timeout: 3000, maxBuffer: 4 * 1024 * 1024,
  });
  const tests = new Map();
  const assertions = new Map();
  if (result.status !== 0) return {tests, assertions};
  for (const row of result.stdout.split("\n")) {
    const go = /^HEAD:services\/([a-z/-]+)\/([A-Za-z0-9_]+_test\.go):(\d{1,7}):(.*)$/.exec(row);
    if (go && packages.has(go[1])) {
      const location = `${go[2]}:${go[3]}`;
      const test = /^func\s+(Test[A-Za-z0-9_]{1,160})\($/.exec(go[4]);
      if (test) tests.set(`${go[1]}/${test[1]}`, {name: test[1], location});
      else if (/\bt\.(?:Fatalf?|Errorf?|Fail(?:Now)?)\($/.test(go[4])) assertions.set(`${go[1]}/${location}`, location);
      continue;
    }
    const node = /^HEAD:openapi\/internal-health\.test\.mjs:(\d{1,7}):\s*it\("([a-zA-Z0-9 ,.-]{1,140})",/.exec(row);
    if (node) tests.set(`node/${node[2]}`, {name: node[2], location: `${nodeFile}:${node[1]}`});
  }
  return {tests, assertions};
}

// A failing Go package prints its test output before its own FAIL summary.
// Resolve tests and assertion coordinates from the checkout. If the log has
// no matched assertion, show the test declaration. Setup failures can have
// only a package summary.
export function healthFailureSummary(lines) {
  const details = new Set();
  const pending = new Map();
  let tracked, current;
  const lookup = key => (tracked ??= trackedTests()).tests.get(key);
  for (const line of lines) {
    if (line.length > 4096) continue;
    const failedTest = /^\s*--- FAIL: (Test[A-Za-z0-9_]{1,160})(?:\/\S*)? \([0-9.]+s\)$/.exec(line);
    if (failedTest) {
      current = failedTest[1];
      if (!pending.has(current)) pending.set(current, []);
    }
    const coordinate = /^\s+([A-Za-z0-9_]+_test\.go:[1-9]\d{0,6}):/.exec(line);
    if (current && coordinate) pending.get(current).push(coordinate[1]);
    const summary = /^(ok|FAIL)\s+(\S+)\s+(?:[0-9.]+s|(\[(?:setup|build) failed\]))\s*$/.exec(line);
    if (summary) {
      const pkg = summary[2].startsWith(modulePrefix) ? summary[2].slice(modulePrefix.length) : "";
      if (summary[1] === "FAIL" && packages.has(pkg)) {
        const label = pkg.split("/").at(-1);
        let foundTest = false;
        for (const [name, coordinates] of pending) {
          const test = lookup(`${pkg}/${name}`);
          if (!test) continue;
          const observed = coordinates.map(value => tracked.assertions.get(`${pkg}/${value}`)).find(Boolean);
          details.add(`${label} ${test.name} (${observed ?? test.location})`);
          foundTest = true;
        }
        if (!foundTest) details.add(summary[3] ? `${label} ${summary[3]}` : label);
      }
      pending.clear();
      current = undefined;
    }
    const node = /^\s*not ok \d+ - (.{1,140})$/.exec(line) ?? /^\s*✖ (.{1,140}) \([0-9.]+ms\)$/.exec(line);
    if (node) {
      const test = lookup(`node/${node[1]}`);
      if (test) details.add(`${test.name} (${test.location})`);
      else if (node[1] === nodeFile) details.add(nodeFile);
    }
  }
  return [...details].slice(0, 3).join("; ");
}
