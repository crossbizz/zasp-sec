import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';

const sha = 'a'.repeat(40);
const digest = 'sha256:' + 'b'.repeat(64);
const imageId = 'sha256:' + 'c'.repeat(64);
const containerId = 'd'.repeat(64);
const profile = 'zasp-site-worker-v1';
const recipe = 'FROM scratch AS runtime\n';
const recipeHash = createHash('sha256').update(recipe).digest('hex');
const image = 'ghcr.io/crossbizz/zasp-sec-site-worker';

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'zasp-site-worker-stage-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  const scripts = join(dir, 'scripts/release-security');
  mkdirSync(scripts, {recursive: true});
  for (const file of ['stage-site-worker.sh', 'verify-stopped-site-worker.sh']) {
    copyFileSync(fileURLToPath(new URL(file, import.meta.url)), join(scripts, file));
  }
  const stage = join(scripts, 'stage-site-worker.sh');
  mkdirSync(join(dir, 'deploy/production'), {recursive: true});
  writeFileSync(join(dir, 'deploy/production/site-worker.Dockerfile'), recipe);
  writeFileSync(join(dir, 'deploy/production/verify-site-worker-image.py'), [
    'import json, os, sys',
    'assert sys.stdin.read() == os.environ["CONTAINER_ID"]',
    'with open(sys.argv[1]) as src: assert json.load(src) == [{"Id": os.environ["IMAGE_ID"]}]',
    'with open(os.path.join(os.environ["RUNNER_TEMP"], "calls"), "a") as log: print("check export", file=log)',
    'sys.exit(os.environ["FAIL_AT"] == "filesystem")',
  ].join('\n'));
  writeFileSync(join(dir, 'deploy/production/verify-site-worker.sh'), [
    'set -eu',
    'test "$#" = 3',
    'test "$EXPECTED_SITE_WORKER_COMMIT" = "$GITHUB_SHA"',
    'for name in agentsec-worker zasp-authorization-reconcile zasp-healthcheck; do',
    '  test "$(cat "$1")" = "$CONTAINER_ID:/app/$name"',
    '  shift',
    'done',
    'echo "check three ELF files" >> "$RUNNER_TEMP/calls"',
    'test "$FAIL_AT" != elf',
  ].join('\n'));
  const manifest = {
    schemaVersion: 2, mediaType: 'application/vnd.oci.image.manifest.v1+json',
    layers: [{digest}], config: {digest},
  };
  const config = {os: 'linux', architecture: 'amd64', config: {Labels: {
    'org.opencontainers.image.source': 'https://github.com/crossbizz/zasp-sec',
    'org.opencontainers.image.revision': sha,
    'io.zasp.worker.profile': profile,
    'io.zasp.worker.recipe.sha256': recipeHash,
  }}};
  const env = {
    PATH: bin + ':' + process.env.PATH, RUNNER_TEMP: dir, GH_TOKEN: 'fixture',
    GITHUB_REPOSITORY: 'crossbizz/zasp-sec', GITHUB_REF: 'refs/heads/main', GITHUB_SHA: sha,
    GITHUB_ACTOR: 'fixture', GITHUB_OUTPUT: join(dir, 'outputs'), TARGET_PLATFORM: 'linux/amd64',
    INSPECT_ERROR: '', PACKAGE_STATUS: '200', WORKER_IMAGE: image, WORKER_DIGEST: digest,
    PRINTED_PROFILE: profile, IMAGE_ID: imageId, CONTAINER_ID: containerId, FAIL_AT: '',
    EXPECTED_SITE_WORKER_COMMIT: 'untrusted inherited value',
  };
  function stub(name, lines) {
    writeFileSync(join(bin, name), ['#!/usr/bin/env bash', 'set -eu',
      'printf "%s %s\\n" "${0##*/}" "$*" >> "$RUNNER_TEMP/calls"', ...lines].join('\n'), {mode: 0o700});
  }
  stub('docker', [
    'case "$1 ${2:-}" in',
    '  "login ghcr.io") [[ "$(cat)" == fixture && "$DOCKER_CONFIG" == "$RUNNER_TEMP"/zasp-site-stage.*/docker ]] ;;',
    '  "buildx create") echo fixture-builder ;;',
    '  "buildx build") while [[ $1 != --output ]]; do shift; done; touch "${2#type=oci,dest=}" ;;',
    '  "image inspect") if [[ $3 == --format ]]; then',
    '      [[ $4 == "{{.Id}}" && $5 == zasp-site-worker-stage:* ]] || exit 1; echo "$IMAGE_ID"',
    '    else [[ $3 == "$IMAGE_ID" ]] || exit 1; printf \'[{"Id":"%s"}]\\n\' "$IMAGE_ID"; fi ;;',
    '  "create --cidfile") [[ "${!#}" == "$IMAGE_ID" ]] || exit 1; echo "$CONTAINER_ID" > "$3" ;;',
    '  "export $CONTAINER_ID") printf "%s" "$CONTAINER_ID"; [[ "$FAIL_AT" != export ]] ;;',
    '  "cp $CONTAINER_ID:/app/"*) [[ "$FAIL_AT" != copy ]] || exit 1; printf "%s" "$2" > "$3" ;;',
    '  "rm -v") [[ $3 == "$CONTAINER_ID" ]] ;;',
    '  "run --rm") [[ "${!#}" == --site-worker-profile && " $* " == *" $IMAGE_ID "* ]] || exit 1; printf "%s\\n" "$PRINTED_PROFILE" ;;',
    '  "buildx rm"|"image rm") ;;',
    '  *) exit 1 ;;',
    'esac',
  ]);
  stub('skopeo', [
    'case "$1" in',
    '  manifest-digest) printf "%s\\n" "$WORKER_DIGEST" ;;',
    '  inspect) case " $* " in',
    '    *" --raw "*)',
    '      if [[ "${!#}" == "docker://$WORKER_IMAGE:$GITHUB_SHA" ]]; then',
    '        if [[ -n "$INSPECT_ERROR" ]]; then echo "$INSPECT_ERROR" >&2; exit 1; fi',
    '      else [[ "${!#}" == "oci-archive:$RUNNER_TEMP"/zasp-site-stage.*/site-worker.oci.tar ]]; fi',
    '      cat "$RUNNER_TEMP/manifest" ;;',
    '    *" --config "*) [[ "${!#}" == "docker://$WORKER_IMAGE@$WORKER_DIGEST" ||',
    '       "${!#}" == "oci-archive:$RUNNER_TEMP"/zasp-site-stage.*/site-worker.oci.tar ]]',
    '      cat "$RUNNER_TEMP/config" ;;',
    '    *) exit 1 ;; esac ;;',
    '  copy) [[ $2 == "oci-archive:$RUNNER_TEMP"/zasp-site-stage.*/site-worker.oci.tar && $3 == docker-daemon:zasp-site-worker-stage:* ]] ;;',
    '  *) exit 1 ;;',
    'esac',
  ]);
  stub('curl', [
    '[[ "${!#}" == https://api.github.com/users/crossbizz/packages/container/zasp-sec-site-worker ]]',
    'printf "%s" "$PACKAGE_STATUS"',
  ]);
  stub('timeout', ['[[ "$1" == 60s ]]', 'shift', 'exec "$@"']);
  return {
    env, config, manifest, archive: join(dir, 'zasp-site-worker.oci.tar'),
    run() {
      writeFileSync(env.GITHUB_OUTPUT, '');
      writeFileSync(join(dir, 'calls'), '');
      writeFileSync(join(dir, 'config'), JSON.stringify(config));
      writeFileSync(join(dir, 'manifest'), JSON.stringify(manifest));
      const result = spawnSync('bash', [stage], {cwd: dir, env, encoding: 'utf8'});
      return {...result, calls: readFileSync(join(dir, 'calls'), 'utf8'), outputs: readFileSync(env.GITHUB_OUTPUT, 'utf8')};
    },
  };
}

test('a fresh build stages only the scoped worker after verifying its local profile', t => {
  const f = fixture(t);
  f.env.INSPECT_ERROR = 'manifest unknown';
  const r = f.run();
  assert.equal(r.status, 0, r.stderr);
  for (const arg of ['--builder fixture-builder', '--platform linux/amd64', '--provenance=false --sbom=false',
    '--file deploy/production/site-worker.Dockerfile --target runtime', '--build-arg VERSION=' + sha,
    '--label io.zasp.worker.recipe.sha256=' + recipeHash, '--output type=oci,dest=']) {
    assert.ok(r.calls.includes(arg), arg);
  }
  assert.match(r.calls, /docker buildx create --driver docker-container/);
  assert.match(r.calls, /docker buildx rm fixture-builder\nskopeo inspect --raw oci-archive:/);
  const steps = r.calls.split('\n').filter(line => line.startsWith('docker export ') || line.startsWith('docker cp ') ||
    line.startsWith('check ') || line.startsWith('docker rm ') || line.startsWith('docker run '));
  assert.equal(steps[0], 'docker export ' + containerId);
  assert.equal(steps[1], 'check export');
  for (const [i, name] of ['agentsec-worker', 'zasp-authorization-reconcile', 'zasp-healthcheck'].entries()) {
    assert.ok(steps[2+i].startsWith('docker cp ' + containerId + ':/app/' + name + ' '), name);
  }
  assert.equal(steps[5], 'check three ELF files');
  assert.equal(steps[6], 'docker rm -v ' + containerId);
  assert.ok(steps[7].startsWith('docker run '));
  assert.match(r.calls, /docker run .*--pull never --network none --read-only --cap-drop=ALL/);
  assert.match(r.calls, /--security-opt=no-new-privileges --user 65532:65532/);
  assert.match(r.calls, /--no-healthcheck --entrypoint \/app\/agentsec-worker \S+ --site-worker-profile/);
  assert.doesNotMatch(r.calls, /--push|--mount|--volume|--label io\.zasp\.worker\.profile=|skopeo copy .* docker:\/\//);
  assert.ok(existsSync(f.archive));
  assert.equal(r.outputs, 'worker=' + digest + '\nbuilt=true\nrecipe=' + recipeHash + '\n');
});

test('same-commit reuse inspects by digest and never executes registry contents', t => {
  const f = fixture(t);
  const r = f.run();
  assert.equal(r.status, 0, r.stderr);
  assert.ok(r.calls.includes('--config docker://' + image + '@' + digest));
  assert.doesNotMatch(r.calls, /docker buildx|docker run|skopeo copy/);
  assert.equal(existsSync(f.archive), false);
  assert.equal(r.outputs, 'worker=' + digest + '\nbuilt=false\nrecipe=' + recipeHash + '\n');
});

test('substituted registry labels, platforms, and manifest lists fail before execution', t => {
  const f = fixture(t);
  for (const key of Object.keys(f.config.config.Labels)) {
    const previous = f.config.config.Labels[key];
    f.config.config.Labels[key] = 'substituted';
    const r = f.run();
    assert.notEqual(r.status, 0, key);
    assert.equal(r.outputs, '');
    assert.doesNotMatch(r.calls, /docker run|docker buildx/);
    f.config.config.Labels[key] = previous;
  }
  f.config.architecture = 'arm64';
  assert.notEqual(f.run().status, 0);
  f.config.architecture = 'amd64';
  f.manifest.mediaType = 'application/vnd.oci.image.index.v1+json';
  assert.notEqual(f.run().status, 0);
});

test('a fresh worker cannot be staged if its profile output differs', t => {
  const f = fixture(t);
  f.env.INSPECT_ERROR = 'manifest unknown';
  f.env.PRINTED_PROFILE = profile + '\nunexpected mode';
  const r = f.run();
  assert.notEqual(r.status, 0);
  assert.match(r.calls, /docker run /);
  assert.equal(r.outputs, '');
  assert.equal(existsSync(f.archive), false);
});

test('stopped-container validation errors clean up and block execution and staging', t => {
  const f = fixture(t);
  f.env.INSPECT_ERROR = 'manifest unknown';
  for (const failure of ['filesystem', 'elf', 'export', 'copy']) {
    f.env.FAIL_AT = failure;
    const r = f.run();
    assert.notEqual(r.status, 0, failure);
    assert.ok(r.calls.includes('docker rm -v ' + containerId), failure);
    assert.doesNotMatch(r.calls, /docker run |docker start |docker exec /);
    assert.equal(r.outputs, '');
    assert.equal(existsSync(f.archive), false);
  }
});

test('an ambiguous registry failure must be a confirmed missing GHCR package', t => {
  const f = fixture(t);
  f.env.INSPECT_ERROR = 'unauthorized: denied';
  for (const status of ['200', '403', '503']) {
    f.env.PACKAGE_STATUS = status;
    const r = f.run();
    assert.notEqual(r.status, 0);
    assert.equal(r.outputs, '');
    assert.doesNotMatch(r.calls, /docker buildx/);
  }
  f.env.PACKAGE_STATUS = '404';
  f.env.INSPECT_ERROR = 'network timeout';
  assert.notEqual(f.run().status, 0);
  f.env.INSPECT_ERROR = 'unauthorized: denied';
  const first = f.run();
  assert.equal(first.status, 0, first.stderr);
  assert.match(first.outputs, /built=true/);
});
