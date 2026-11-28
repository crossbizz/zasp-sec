import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {migrationTestCommands} from './migration-test-partition.mjs';
import {migrationFailureAnnotation, runOwnedMigrationTests} from './owned-migration-tests.mjs';
import {startOwnedMigrationRuntimeServices} from './owned-runtime-services.mjs';

const privateIntake = '/tmp/runner/zasp-browser-runtime-abcdef';
const env = {RUNNER_TEMP: '/tmp/runner', ZASP_BROWSER_RUNTIME_ARCHIVE_ROOT: privateIntake + '/archives', ZASP_BROWSER_RUNTIME_RAW_ROOT: privateIntake + '/raw', ZASP_P6_NATIVE_OPENFGA_URL: 'ambient'};
const commands = Object.values(migrationTestCommands);
function fixture(mode) {
  const calls = [];
  const controller = new AbortController();
  const pending = Promise.withResolvers();
  const adapters = {
    async reopen(name) {calls.push('open ' + name); return name;},
    async closeTool(name) {calls.push('close ' + name);},
    async start({rootParent}) {
      assert.equal(rootParent, privateIntake);
      calls.push('start services');
      return {
        completed: pending.promise,
        environment: {ZASP_OPENFGA_URL: 'http://127.0.0.1:12408', ZASP_OPENFGA_TOKEN_FILE: '/private/token'},
        async close() {calls.push('close services');},
      };
    },
    run(exe, args, childEnv) {
      assert.equal(exe, 'go');
      assert.ok(commands.some(cmd => cmd.slice(1).join(' ') === args.join(' ')));
      assert.equal(childEnv.ZASP_P6_NATIVE_OPENFGA_URL, 'http://127.0.0.1:12408');
      assert.equal(childEnv.ZASP_P6_NATIVE_OPENFGA_TOKEN_FILE, '/private/token');
      assert.equal(env.ZASP_P6_NATIVE_OPENFGA_URL, 'ambient');
      assert.equal(Object.hasOwn(childEnv, 'OPENFGA_AUTHN_PRESHARED_KEYS'), false);
      calls.push('start tests');
      const complete = Promise.withResolvers();
      if (mode === 'lost') pending.resolve();
      else if (mode === 'cancel') queueMicrotask(() => controller.abort());
      else complete.resolve({status: mode === 'fail' ? 1 : 0, signal: null});
      return {completed: complete.promise, async stop() {calls.push('stop tests'); complete.resolve({status:null, signal:'SIGTERM'});}};
    },
  };
  return {adapters, calls, controller};
}
for (const [i,command] of commands.entries()) test('migration lane '+i+' uses owned local service credentials and joins all processes', async () => {
  const {adapters, calls, controller} = fixture();
  await runOwnedMigrationTests(['--', ...command], env, controller.signal, adapters);
  assert.deepEqual(calls, ['open temporal','open openfga','start services','start tests','stop tests','close services','close temporal','close openfga']);
});
for (const mode of ['fail','lost','cancel']) test('joins tests and services on '+mode, async () => {
  const {adapters, calls, controller} = fixture(mode);
  await assert.rejects(runOwnedMigrationTests(['--', ...commands[0]], env, controller.signal, adapters));
  assert.ok(calls.indexOf('stop tests') < calls.indexOf('close services'));
  assert.ok(calls.includes('close temporal') && calls.includes('close openfga'));
});
test('partial tool setup and unreviewed command cannot launch tests', async () => {
  for (const args of [[], ['--', ...commands[0], '-run=^$'], ['--', ...commands[0].slice(0,-1)]]) {
    const {adapters, calls} = fixture();
    await assert.rejects(runOwnedMigrationTests(args, env, undefined, adapters));
    assert.deepEqual(calls, []);
  }
  const {adapters, calls} = fixture();
  const open = adapters.reopen;
  adapters.reopen = name => { if (name === 'openfga') throw Error('missing archive'); return open(name); };
  await assert.rejects(runOwnedMigrationTests(['--', ...commands[0]], env, undefined, adapters));
  assert.deepEqual(calls, ['open temporal','close temporal']);
});

test('migration requires both retained tools from the same private intake under the runner temp directory', async () => {
  for (const change of [
    {RUNNER_TEMP: '/tmp/another'},
    {ZASP_BROWSER_RUNTIME_ARCHIVE_ROOT: env.RUNNER_TEMP + '/archives'},
    {ZASP_BROWSER_RUNTIME_RAW_ROOT: env.RUNNER_TEMP + '/zasp-browser-runtime-other/raw'},
    {ZASP_BROWSER_RUNTIME_RAW_ROOT: privateIntake + '/raw/../raw'},
  ]) {
    const {adapters, calls} = fixture();
    await assert.rejects(runOwnedMigrationTests(['--', ...commands[0]], {...env, ...change}, undefined, adapters), /pinned runtime intake/);
    assert.deepEqual(calls, []);
  }
});

test('each refused held tool reports its name without including the underlying error', async () => {
  for (const name of ['temporal', 'openfga']) {
    const {adapters} = fixture();
    const reopen = adapters.reopen;
    adapters.reopen = async tool => {
      if (tool === name) throw new Error('untrusted filesystem path\n::error::forged');
      return reopen(tool);
    };
    await assert.rejects(runOwnedMigrationTests(['--', ...commands[0]], env, undefined, adapters), error => {
      assert.equal(migrationFailureAnnotation(error), `::error::Observed owned runtime startup: phase=retained-${name}-custody; failure=refused.\n`);
      return true;
    });
  }
});

test('reports a failed Go run separately from cleanup and joins all owners', async () => {
  const {adapters, calls} = fixture('fail');
  await assert.rejects(runOwnedMigrationTests(['--', ...commands[0]], env, undefined, adapters), error => {
    assert.equal(error instanceof AggregateError, false);
    assert.equal(migrationFailureAnnotation(error), '::error::migration Go tests failed\n');
    return true;
  });
  assert.deepEqual(calls.slice(-4), ['stop tests','close services','close temporal','close openfga']);
});

test('a cleanup-only failure retains its cause and still closes the remaining tool', async () => {
  const {adapters, calls} = fixture();
  const original = new Error('private close detail');
  const close = adapters.closeTool;
  adapters.closeTool = async tool => {
    await close(tool);
    if (tool === 'temporal') throw original;
  };
  await assert.rejects(runOwnedMigrationTests(['--', ...commands[0]], env, undefined, adapters), error => {
    assert.equal(error.cause, original);
    assert.equal(migrationFailureAnnotation(error), '::error::migration runtime tool cleanup failed\n');
    return true;
  });
  assert.deepEqual(calls.slice(-4), ['stop tests','close services','close temporal','close openfga']);
});

test('retains the primary failure and each cleanup cause with bounded CLI output', async () => {
  const {adapters, calls} = fixture('fail');
  const stopFailure = new Error('private process detail');
  const serviceFailure = new Error('private service detail');
  const toolFailure = new Error('private tool detail');
  const {run, start, closeTool} = adapters;
  adapters.run = (...args) => {
    const proc = run(...args);
    return {...proc, async stop() {await proc.stop(); throw stopFailure;}};
  };
  adapters.start = async (...args) => {
    const services = await start(...args);
    return {...services, async close() {await services.close(); throw serviceFailure;}};
  };
  adapters.closeTool = async tool => {await closeTool(tool); throw toolFailure;};
  await assert.rejects(runOwnedMigrationTests(['--', ...commands[0]], env, undefined, adapters), error => {
    assert.ok(error instanceof AggregateError);
    assert.equal(error.cause, error.errors[0]);
    assert.equal(error.errors[0].message, 'migration Go tests failed');
    assert.deepEqual(error.errors.slice(1).map(item => item.cause), [stopFailure,serviceFailure,toolFailure,toolFailure]);
    assert.equal(migrationFailureAnnotation(error), [
      '::error::migration Go tests failed',
      '::error::migration test process cleanup failed',
      '::error::migration runtime service cleanup failed',
      '::error::migration runtime tool cleanup failed',
      '',
    ].join('\n'));
    return true;
  });
  assert.deepEqual(calls.slice(-4), ['stop tests','close services','close temporal','close openfga']);
});

test('a real service startup refusal preserves its bounded phase after cleanup', async () => {
  const {adapters} = fixture();
  adapters.reopen = async name => ({path: '/held/' + name, archive: 'fixture', sha256: '0'.repeat(64)});
  adapters.closeTool = async () => {};
  adapters.start = (config, unused, signal) => startOwnedMigrationRuntimeServices(config, {
    verify: async () => {},
    makeRoot: async () => { throw new Error('private directory\n::error::forged'); },
  }, signal);
  await assert.rejects(runOwnedMigrationTests(['--', ...commands[0]], env, undefined, adapters), error => {
    assert.equal(migrationFailureAnnotation(error), '::error::Observed owned runtime startup: phase=service-root-create; failure=refused.\n');
    return true;
  });
  assert.equal(migrationFailureAnnotation(new Error('unsafe\n::error::forged')), '::error::migration test fixture failed\n');
});

test('CLI failures publish a bounded annotation and keep their nonzero exit status', () => {
  const cli = fileURLToPath(new URL('./owned-migration-tests.mjs', import.meta.url));
  for (const [args, message] of [
    [['not a reviewed command'], 'unrecognized migration test command'],
    [['--', ...commands[0]], 'migration tests require the pinned runtime intake'],
  ]) {
    const result = spawnSync(process.execPath, [cli, ...args], {env: {}, encoding: 'utf8'});
    assert.equal(result.status, 1);
    assert.equal(result.stderr, `::error::${message}\n`);
  }
});
