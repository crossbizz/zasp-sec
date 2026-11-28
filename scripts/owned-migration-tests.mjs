import {randomBytes} from 'node:crypto';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {closeHeldTool, reopenOfficialHeldTool} from './official-held-tools.mjs';
import {spawnOwnedCommand} from './owned-command.mjs';
import {startOwnedMigrationRuntimeServices} from './owned-runtime-services.mjs';
import {migrationTestCommands} from './migration-test-partition.mjs';
import {
  describeOwnedRuntimeStartupFailure,
  ownedRuntimeStartupFailureAnnotation,
  recordOwnedRuntimeStartupFailure,
} from './owned-runtime-startup-diagnostics.mjs';

const migrationFailures = new Set([
  'unrecognized migration test command',
  'migration tests require the pinned runtime intake',
  'migration test run cancelled',
  'migration runtime stopped during the Go tests',
  'migration Go tests failed',
  'migration test process cleanup failed',
  'migration runtime service cleanup failed',
  'migration runtime tool cleanup failed',
]);

class MigrationFailures extends AggregateError {}

export function migrationFailureAnnotation(error) {
  if (error instanceof MigrationFailures) return [...new Set(error.errors.map(migrationFailureAnnotation))].join('');
  if (describeOwnedRuntimeStartupFailure(error)) return ownedRuntimeStartupFailureAnnotation(error);
  const message = migrationFailures.has(error?.message) ? error.message : 'migration test fixture failed';
  return `::error::${message}\n`;
}

const defaults = {
  reopen: reopenOfficialHeldTool,
  closeTool: closeHeldTool,
  start: startOwnedMigrationRuntimeServices,
  run(executable, args, env) {
    const command = spawnOwnedCommand(executable, args, {env});
    command.child.stdout.pipe(process.stdout, {end: false});
    command.child.stderr.pipe(process.stderr, {end: false});
    return command;
  },
};

export async function runOwnedMigrationTests(argv, env, signal, adapters = defaults) {
  const command = Object.values(migrationTestCommands).find(args =>
    argv[0] === '--' && argv.length === args.length + 1 && args.every((arg, i) => arg === argv[i + 1]));
  if (!command) throw new Error('unrecognized migration test command');
  const {RUNNER_TEMP: runnerTemp, ZASP_BROWSER_RUNTIME_ARCHIVE_ROOT: archives, ZASP_BROWSER_RUNTIME_RAW_ROOT: raw} = env;
  if (![runnerTemp, archives, raw].every(p => typeof p === 'string' && path.isAbsolute(p))) {
    throw new Error('migration tests require the pinned runtime intake');
  }
  // Intake creates one private child of RUNNER_TEMP for both retained tools.
  // Runtime services create and remove their own run directory beneath it.
  const rootParent = path.dirname(archives);
  if (path.dirname(rootParent) !== runnerTemp || !path.basename(rootParent).startsWith('zasp-browser-runtime-') ||
      archives !== path.join(rootParent, 'archives') || raw !== path.join(rootParent, 'raw')) {
    throw new Error('migration tests require the pinned runtime intake');
  }
  const tools = {};
  const failures = [];
  async function cleanup(close, message) {
    try {
      await close();
    } catch (cause) {
      failures.push(new Error(message, {cause}));
    }
  }
  let services, tests;
  const cancelled = () => { throw new Error('migration test run cancelled'); };
  const abort = () => { void tests?.stop().catch(() => {}); };
  signal?.addEventListener('abort', abort, {once: true});
  try {
    for (const name of ['temporal', 'openfga']) {
      if (signal?.aborted) cancelled();
      try {
        tools[name] = await adapters.reopen(name, path.join(archives, name + '.tar.gz'), path.join(raw, name + '-held'));
      } catch (error) {
        throw recordOwnedRuntimeStartupFailure(error, `retained-${name}-custody`);
      }
    }
    if (signal?.aborted) cancelled();
    services = await adapters.start({rootParent, tools, run: randomBytes(8).toString('hex')}, undefined, signal);
    if (signal?.aborted) cancelled();
    const childEnv = {
      ...env,
      ZASP_P6_NATIVE_OPENFGA_URL: services.environment.ZASP_OPENFGA_URL,
      ZASP_P6_NATIVE_OPENFGA_TOKEN_FILE: services.environment.ZASP_OPENFGA_TOKEN_FILE,
    };
    tests = adapters.run(command[0], command.slice(1), childEnv);
    const result = await Promise.race([
      tests.completed,
      services.completed.then(() => { throw new Error('migration runtime stopped during the Go tests'); }),
    ]);
    if (signal?.aborted) cancelled();
    if (result.signal || result.status !== 0) throw new Error('migration Go tests failed');
  } catch (error) {
    failures.push(error);
  }
  signal?.removeEventListener('abort', abort);
  await cleanup(() => tests?.stop(), 'migration test process cleanup failed');
  await cleanup(() => services?.close(), 'migration runtime service cleanup failed');
  // Close every acquired tool, including when the second reopen or service startup failed.
  await Promise.all(Object.values(tools).map(tool => cleanup(() => adapters.closeTool(tool), 'migration runtime tool cleanup failed')));

  if (failures.length === 1) throw failures[0];
  if (failures.length > 1) throw new MigrationFailures(failures, 'migration run had multiple failures', {cause: failures[0]});
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const controller = new AbortController();
  const cancel = () => controller.abort();
  process.once('SIGINT', cancel);
  process.once('SIGTERM', cancel);
  try {
    await runOwnedMigrationTests(process.argv.slice(2), process.env, controller.signal);
  } catch (error) {
    process.stderr.write(migrationFailureAnnotation(error));
    process.exitCode = 1;
  } finally {
    process.removeListener('SIGINT', cancel);
    process.removeListener('SIGTERM', cancel);
  }
}
