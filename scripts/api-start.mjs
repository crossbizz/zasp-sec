import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseEnv } from "node:util";
import { spawnOwnedCommand } from "./owned-command.mjs";

const postHogEnvironmentKeys = [
  "POSTHOG_API_KEY",
  "POSTHOG_HOST",
  "ZASP_POSTHOG_ENABLED",
  "ZASP_POSTHOG_HOST",
  "ZASP_POSTHOG_PROJECT_KEY",
  "ZASP_POSTHOG_PROJECT_KEY_FILE",
  "ZASP_POSTHOG_BROWSER_ENABLED",
  "ZASP_POSTHOG_REPLAY_SAMPLE_RATE",
  "ZASP_POSTHOG_ERROR_TRACKING",
  "ZASP_POSTHOG_FEATURE_FLAGS",
];

const postHogIngestionOrigins = new Map([
  ["https://app.posthog.com", "https://us.i.posthog.com"],
  ["https://us.posthog.com", "https://us.i.posthog.com"],
  ["https://eu.posthog.com", "https://eu.i.posthog.com"],
]);

export async function localPostHogEnvironment(environment, file = new URL("../.env", import.meta.url)) {
  let contents;
  try {
    contents = await readFile(file, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return environment;
    throw error;
  }
  const settings = parseEnv(contents);
  const loaded = { ...environment };
  for (const key of postHogEnvironmentKeys) {
    if (Object.hasOwn(settings, key) && !Object.hasOwn(loaded, key)) loaded[key] = settings[key];
  }
  return loaded;
}

// The API validates its own configuration and holds authorization authority.
export function apiEnvironment(environment) {
  const mapped = { ...environment, GOTOOLCHAIN: "local" };
  for (const suffix of ["PROJECT_ID", "SECRET", "PUBLIC_TOKEN"]) {
    const standard = `STYTCH_${suffix}`, alias = `ZASP_STYTCH_${suffix}`;
    const hasStandard = Object.hasOwn(environment, standard), hasAlias = Object.hasOwn(environment, alias);
    for (const key of [standard, alias]) {
      if (Object.hasOwn(environment, key) && (typeof environment[key] !== "string" || environment[key].trim() === "")) {
        throw new Error("API credential mapping refused");
      }
    }
    if (hasStandard && hasAlias && environment[standard] !== environment[alias]) throw new Error("API credential mapping refused");
    if (hasStandard && !hasAlias) mapped[alias] = environment[standard];
  }
  if (environment.ZASP_POSTHOG_ENABLED === "true") {
    if (!Object.hasOwn(environment, "ZASP_POSTHOG_HOST")) {
      const host = (environment.POSTHOG_HOST || "https://us.i.posthog.com").replace(/\/$/u, "");
      mapped.ZASP_POSTHOG_HOST = postHogIngestionOrigins.get(host) ?? host;
    }
    if (!Object.hasOwn(environment, "ZASP_POSTHOG_PROJECT_KEY") &&
        !Object.hasOwn(environment, "ZASP_POSTHOG_PROJECT_KEY_FILE") && environment.POSTHOG_API_KEY) {
      mapped.ZASP_POSTHOG_PROJECT_KEY = environment.POSTHOG_API_KEY;
    }
  }
  return mapped;
}

export async function runAPI(environment, signals = process) {
  return runAPICommand(environment, signals, ["run", "-mod=readonly", "./agentsec-api"]);
}

export async function runAPIConfigurationCheck(environment, signals = process) {
  return runAPICommand(environment, signals, ["run", "-mod=readonly", "./agentsec-api", "--check-config"]);
}

async function runAPICommand(environment, signals, args) {
  const env = apiEnvironment(environment);
  const command = spawnOwnedCommand("go", args, {
    cwd: path.resolve(fileURLToPath(new URL("../services/platform", import.meta.url))),
    env, maxOutputBytes: 262144,
  });
  let requestedSignal, stopping, stopFailure;
  const stop = () => stopping ??= command.stop();
  const handlers = new Map(["SIGINT", "SIGTERM", "SIGHUP"].map(name => [name, () => {
    requestedSignal ??= name;
    void stop().catch(() => { stopFailure = true; });
  }]));
  for (const [name, handler] of handlers) signals.on(name, handler);
  try {
    const result = await command.completed;
    if (result.outputLimitExceeded) throw new Error("API launch refused");
    if (stopFailure) throw new Error("API launch refused");
    return { status: result.status, signal: requestedSignal ?? result.signal };
  } finally {
    try { await stop(); } finally {
      for (const [name, handler] of handlers) signals.removeListener(name, handler);
    }
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    if (process.argv.length !== 2) throw new Error("API launch refused");
    const result = await runAPI(await localPostHogEnvironment(process.env));
    if (result.signal) process.kill(process.pid, result.signal);
    else process.exitCode = result.status;
  } catch {
    process.stderr.write("API launch refused\n");
    process.exitCode = 1;
  }
}
