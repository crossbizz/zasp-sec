import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';

const script = fileURLToPath(new URL('./verify-site-worker-receipt.sh', import.meta.url));
const repo = 'crossbizz/zasp-sec';
const image = 'ghcr.io/' + repo + '-site-worker';
const sha = 'a'.repeat(40);
const profile = 'zasp-site-worker-v1';
const dockerfile = 'deploy/production/site-worker.Dockerfile';
const predicateType = 'https://github.com/' + repo + '/attestations/site-worker/v1';
const hash = data => createHash('sha256').update(data).digest('hex');

function configDescriptor(config) {
  const data = JSON.stringify(config);
  return {digest: 'sha256:' + hash(data), size: Buffer.byteLength(data),
    mediaType: 'application/vnd.oci.image.config.v1+json'};
}

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'site-worker-receipt-'));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const save = (file, contents) => writeFileSync(join(dir, file), contents);
  const stub = (command, text) => writeFileSync(join(dir, command),
    '#!/usr/bin/env bash\nset -eu\n' + text + '\n', {mode: 0o700});
  const recipe = 'FROM scratch\n';
  mkdirSync(join(dir, 'deploy/production'), {recursive: true});
  save(dockerfile, recipe);
  const labels = {
    'org.opencontainers.image.source': 'https://github.com/' + repo,
    'org.opencontainers.image.revision': sha,
    'io.zasp.worker.profile': profile,
    'io.zasp.worker.recipe.sha256': hash(recipe),
  };
  const config = {os: 'linux', architecture: 'amd64', config: {Labels: labels}};
  const manifest = {
    schemaVersion: 2, mediaType: 'application/vnd.oci.image.manifest.v1+json',
    config: configDescriptor(config),
    layers: [{digest: 'sha256:' + hash('layer'), size: 5,
      mediaType: 'application/vnd.oci.image.layer.v1.tar+gzip'}],
  };
  const digest = 'sha256:' + hash(JSON.stringify(manifest));
  const predicate = {profile, dockerfile, target: 'runtime', recipe_sha256: hash(recipe),
    source_sha: sha, platform: 'linux/amd64'};
  const statement = {
    _type: 'https://in-toto.io/Statement/v1', predicateType, predicate,
    subject: [{name: image, digest: {sha256: digest.slice(7)}}],
  };
  const env = {
    PATH: dir + ':' + process.env.PATH, RUNNER_TEMP: dir, GITHUB_SHA: sha,
    GITHUB_ACTOR: 'fixture', GITHUB_REF: 'refs/heads/main', GITHUB_REPOSITORY: repo,
    GH_TOKEN: 'fixture', ZASP_GHCR_WORKER_DIGEST: digest, TARGET_PLATFORM: 'linux/amd64',
    EXPECTED_IMAGE: image,
  };
  save('manifest', JSON.stringify(manifest));
  save('config', JSON.stringify(config));
  function receipts(...statements) {
    save('results', JSON.stringify(statements.map(s => ({verificationResult: {statement: s}}))));
  }
  receipts(statement);
  stub('docker', '[[ "$*" == "login ghcr.io --username fixture --password-stdin" ]]\n[[ "$(cat)" == fixture ]]');
  stub('skopeo', [
    '[[ $1 == inspect ]]',
    'case "${!#}" in',
    '  "docker://$EXPECTED_IMAGE:$GITHUB_SHA") [[ " $* " == *" --raw "* ]]; cat "$RUNNER_TEMP/manifest" ;;',
    '  "docker://$EXPECTED_IMAGE@$ZASP_GHCR_WORKER_DIGEST") [[ " $* " == *" --config "* ]]; cat "$RUNNER_TEMP/config" ;;',
    '  *) exit 2 ;;',
    'esac',
  ].join('\n'));
  stub('gh', [
    'printf "%s\\n" "$@" > "$RUNNER_TEMP/verification-args"',
    'cat "$RUNNER_TEMP/results"',
    'exit "${MOCK_SIGNATURE_STATUS:-0}"',
  ].join('\n'));
  return {
    statement, manifest, config, env, receipts, save,
    bindManifest(changed) {
      const raw = JSON.stringify(changed);
      save('manifest', raw);
      env.ZASP_GHCR_WORKER_DIGEST = 'sha256:' + hash(raw);
      receipts({...statement, subject: [{name: image, digest: {sha256: hash(raw)}}]});
    },
    verify() { return spawnSync('bash', [script], {cwd: dir, env, encoding: 'utf8'}); },
    verificationArgs() { return readFileSync(join(dir, 'verification-args'), 'utf8').trim().split('\n'); },
  };
}

test('accepts a signed matching receipt among multiple attestations and pins the certificate policy', t => {
  const f = fixture(t);
  f.receipts({...f.statement, predicate: {}}, f.statement);
  const result = f.verify();
  assert.equal(result.status, 0, result.stderr);
  const args = f.verificationArgs();
  assert.deepEqual(args.slice(0, 3), ['attestation', 'verify', 'oci://' + image + '@' + f.env.ZASP_GHCR_WORKER_DIGEST]);
  assert.ok(args.includes('--deny-self-hosted-runners'));
  for (const [flag, value] of Object.entries({
    '--repo': repo, '--format': 'json', '--predicate-type': predicateType,
    '--cert-identity': 'https://github.com/' + repo + '/.github/workflows/production-cd.yml@refs/heads/main',
    '--cert-oidc-issuer': 'https://token.actions.githubusercontent.com',
    '--source-ref': 'refs/heads/main', '--source-digest': sha, '--signer-digest': sha,
  })) {
    assert.ok(args.includes(flag), flag);
    assert.equal(args[args.indexOf(flag) + 1], value, flag);
  }
  f.env.MOCK_SIGNATURE_STATUS = '1';
  assert.notEqual(f.verify().status, 0, 'a failed signature check returned a matching statement');
});

test('requires the exact subject, digest, recipe and complete scope in the same verified statement', t => {
  const f = fixture(t);
  const s = f.statement;
  for (const altered of [
    {...s, subject: [{...s.subject[0], name: image + '-other'}]},
    {...s, subject: [{...s.subject[0], digest: {sha256: '0'.repeat(64)}}]},
    {...s, predicate: {...s.predicate, profile: 'other'}},
    {...s, predicate: {...s.predicate, extra: true}},
    {...s, predicate: {...s.predicate, recipe_sha256: '0'.repeat(64)}},
    {...s, predicateType: 'https://example.invalid/test'},
  ]) {
    f.receipts(altered);
    assert.notEqual(f.verify().status, 0, JSON.stringify(altered));
  }
  f.receipts({...s, subject: []}, {...s, predicate: {}});
  assert.notEqual(f.verify().status, 0);
});

test('rejects a tag switch, a substituted config and mismatched platform or labels', t => {
  const f = fixture(t);
  f.save('manifest', JSON.stringify({...f.manifest, annotations: {changed: 'tag'}}));
  assert.notEqual(f.verify().status, 0);
  f.bindManifest(f.manifest);
  f.save('config', JSON.stringify({...f.config, os: 'other'}));
  const substituted = f.verify();
  assert.notEqual(substituted.status, 0);
  assert.match(substituted.stderr, /configuration digest differ/);
  const labels = f.config.config.Labels;
  for (const config of [
    {...f.config, architecture: 'arm64'},
    ...Object.keys(labels).map(key => ({...f.config, config: {Labels: {...labels, [key]: 'other'}}})),
  ]) {
    f.save('config', JSON.stringify(config));
    f.bindManifest({...f.manifest, config: configDescriptor(config)});
    assert.notEqual(f.verify().status, 0);
  }
});

test('requires a runnable manifest with ordinary local config and layer descriptors', t => {
  const f = fixture(t);
  const manifest = f.manifest;
  const layer = manifest.layers[0];
  const invalid = [
    {artifactType: 'application/json'}, {subject: layer}, {manifests: []},
    {mediaType: 'application/vnd.oci.image.index.v1+json'}, {layers: []}, {layers: 'layer'},
    {config: {...manifest.config, mediaType: 'application/vnd.oci.empty.v1+json'}},
    {config: {...manifest.config, size: 4 * 1024 * 1024 + 1}},
    {layers: [layer, {...layer, mediaType: 'application/vnd.docker.image.rootfs.foreign.diff.tar.gzip'}]},
    {layers: [layer, {...layer, size: 10_000_000_001}]},
  ];
  for (const properties of [
    {size: 0}, {size: 1.5}, {size: '5'}, {urls: ['https://example.invalid/blob']},
    {data: 'Ynll'}, {digest: layer.digest + '\n'}, {digest: 'sha256:abc'},
  ]) {
    invalid.push({config: {...manifest.config, ...properties}}, {layers: [layer, {...layer, ...properties}]});
  }
  for (const change of invalid) {
    f.bindManifest({...manifest, ...change});
    const result = f.verify();
    assert.notEqual(result.status, 0, JSON.stringify(change));
    assert.match(result.stderr, /expected a single image manifest/, JSON.stringify(change));
  }
  f.bindManifest({...manifest, config: {...manifest.config, size: manifest.config.size + 1}});
  const result = f.verify();
  assert.notEqual(result.status, 0);
  assert.match(result.stderr, /configuration size/);
});

test('supports Docker gzip layers and all three ordinary OCI layer encodings', t => {
  const f = fixture(t);
  const layer = f.manifest.layers[0];
  for (const mediaType of ['application/vnd.oci.image.layer.v1.tar', 'application/vnd.oci.image.layer.v1.tar+zstd',
    'application/vnd.oci.image.layer.v1.tar+gzip']) {
    f.bindManifest({...f.manifest, layers: [{...layer, mediaType}]});
    const result = f.verify();
    assert.equal(result.status, 0, result.stderr);
  }
  f.bindManifest({...f.manifest, mediaType: 'application/vnd.docker.distribution.manifest.v2+json',
    config: {...f.manifest.config, mediaType: 'application/vnd.docker.container.image.v1+json'},
    layers: [{...layer, mediaType: 'application/vnd.docker.image.rootfs.diff.tar.gzip'}]});
  const result = f.verify();
  assert.equal(result.status, 0, result.stderr);
});
