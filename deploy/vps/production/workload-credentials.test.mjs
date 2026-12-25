import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import path from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {renderVpsFixture} from './test-fixture.mjs';

const searchDir = '/var/run/secrets/zasp-opensearch';
const operatorDir = '/var/run/secrets/zasp-deployment-admin';
const tokenFile = '/var/run/secrets/eks.amazonaws.com/serviceaccount/token';

function podOf(resource) {
  return resource.spec?.jobTemplate?.spec?.template?.spec ?? resource.spec?.template?.spec;
}

function mountedVolume(pod, container, directory) {
  const mount = container.volumeMounts?.find(item => item.mountPath === directory);
  assert.equal(mount?.readOnly, true, container.name + ' must mount ' + directory + ' read-only');
  assert.equal(mount.subPath, undefined);
  assert.equal(mount.subPathExpr, undefined);
  const volume = pod.volumes.find(item => item.name === mount.name);
  assert.ok(volume, container.name + ' must mount a declared volume');
  return volume;
}

function assertToken(pod, container, settings) {
  for (const [key, location] of settings) {
    if (!key.endsWith('_WEB_IDENTITY_TOKEN_FILE')) continue;
    assert.equal(location, tokenFile, key);
    assert.equal(pod.automountServiceAccountToken, false);
    assert.ok(pod.serviceAccountName && pod.serviceAccountName !== 'default');
    assert.ok(!settings.has('AWS_ACCESS_KEY_ID') && !settings.has('AWS_SECRET_ACCESS_KEY'));
    const projected = mountedVolume(pod, container, path.posix.dirname(location)).projected;
    assert.ok(projected, key + ' must select a rotating projected token');
    assert.equal(projected.sources.length, 1);
    const token = projected.sources[0].serviceAccountToken;
    assert.ok(token && token.expirationSeconds >= 600 && token.expirationSeconds <= 3600);
    assert.equal(token.audience, 'sts.amazonaws.com');
    assert.equal(token.path, 'token');
  }
}

test('K3s pods use the IAM trust subjects and role ARNs generated for this installation without EKS injection', async () => {
  const authority = 'identity.example.org';
  const account = '123456789012';
  const region = 'us-east-1';
  const generator = fileURLToPath(new URL('../aws-identity/aws/render_stack.py', import.meta.url));
  const generate = kind => JSON.parse(execFileSync('python3', [generator, kind, '--cluster', 'production',
    '--account', account, '--region', region, '--issuer', 'https://' + authority], {encoding: 'utf8'}));
  const stack = generate('template');
  const roles = new Map();
  const queues = new Set();
  const buckets = new Set();
  for (const {Type, Properties} of Object.values(stack.Resources)) {
    if (Type === 'AWS::IAM::Role') {
      const trust = Properties.AssumeRolePolicyDocument.Statement[0];
      const conditions = trust.Condition.StringEquals;
      assert.equal(conditions[authority + ':aud'], 'sts.amazonaws.com');
      roles.set('arn:aws:iam::' + account + ':role/' + Properties.RoleName, conditions[authority + ':sub']);
    }
    if (Type === 'AWS::SQS::Queue') queues.add('https://sqs.' + region + '.amazonaws.com/' + account + '/' + Properties.QueueName);
    if (Type === 'AWS::S3::Bucket') buckets.add(Properties.BucketName);
  }
  const docs = await renderVpsFixture('precision-intake', [
    '--set', 'database.provider=neon,recovery.canaryEnabled=true,openbaoClients.recoverySigningProvider=openbao',
    '--set-string', 'openbaoClients.transitKey=11111111-2222-4333-8444-555555555555',
  ], false, generate('values'));
  const accounts = new Set();
  for (const r of docs.filter(d => d.kind === 'ServiceAccount')) {
    assert.equal(r.metadata.annotations?.['eks.amazonaws.com/role-arn'], undefined);
    assert.equal(r.automountServiceAccountToken, false);
    accounts.add(r.metadata.name);
  }
  const used = new Set();
  for (const r of docs) {
    const pod = podOf(r);
    for (const c of pod?.containers ?? []) {
      const env = new Map((c.env ?? []).map(e => [e.name, e.value]));
      for (const [key, value] of env) {
        if (key.endsWith('_QUEUE_URL')) assert.ok(queues.has(value), key);
        if (key.endsWith('_BUCKET')) assert.ok(buckets.has(value), key);
        if (!key.endsWith('_ROLE_ARN')) continue;
        assert.ok(accounts.has(pod.serviceAccountName));
        assert.equal(roles.get(value), 'system:serviceaccount:zasp:' + pod.serviceAccountName, r.metadata.name);
        assert.ok([...env.keys()].some(name => name.endsWith('_WEB_IDENTITY_TOKEN_FILE')), r.metadata.name);
        assertToken(pod, c, env);
        used.add(value);
      }
    }
  }
  assert.ok(used.size > 20);
  assert.deepEqual([...roles.keys()].filter(key => !used.has(key)), ['arn:aws:iam::' + account + ':role/production-vps-doctor']);
});

test('K3s Helm rejects drift between trust, projected token, bucket owner and queue settings', async () => {
  for (const [values, expected] of [
    ['global.awsIdentity=unknown', /global\.awsIdentity/],
    ['openbaoClients.secretsProvider=aws-secrets-manager,openbaoClients.appKvMount=', /OpenBao startup secrets/],
    ['serviceAccounts.worker.roleArn=arn:aws:iam::123456789012:role/wrong', /disagrees with discovery\.roleArn/],
    ['serviceAccounts.runtimeIndex.name=zasp-runtime-archive', /distinct role and service account/],
    ['runtime.webIdentityTokenFile=/tmp/token', /projected STS token/],
    ['runtime.queueURL=http://localstack:4566/000000000000/agentsec-runtime-events', /runtime\.queueURL/],
    ['redTeam.evidenceBucketOwner=000000000000', /AWS bucket owner/],
    ['outbox.queueURL=https://sqs.us-east-1.amazonaws.com/123456789012/agentsec-discovery-jobs', /must match discovery\.queueURL/],
    ['runtime.projectionRoleArn=arn:aws:iam::987654321098:role/other', /IAM role in the workload account/],
  ]) {
    await assert.rejects(renderVpsFixture('precision-intake', ['--set-string', values]), expected, values);
  }
});

for (const phase of ['compatibility', 'precision-intake']) {
  test('VPS ' + phase + ' binds workload credentials to the intended containers', async () => {
    const resources = await renderVpsFixture(phase);
    const searchRoles = new Map([
      ['agentsec-api', 'api'], ['agentsec-projection-search', 'inventory'],
      ['agentsec-runtime-index', 'runtime'], ['agentsec-projection-search-init-v1', 'schema'],
    ]);
    if (phase !== 'compatibility') {
      searchRoles.set('agentsec-runtime-session-index-v2', 'runtime');
      searchRoles.set('agentsec-projection-search-init-v2', 'schema');
    }
    const searchHolders = [];
    const deploymentAdminHolders = [];
    const tokenHolders = [];
    for (const resource of resources) {
      const pod = podOf(resource);
      if (!pod) continue;
      const name = resource.metadata.name;
      for (const container of [...(pod.initContainers ?? []), ...pod.containers]) {
        const env = new Map((container.env ?? []).map(entry => [entry.name, entry.value]));
        assertToken(pod, container, env);
        if ([...env.keys()].some(key => key.endsWith('_WEB_IDENTITY_TOKEN_FILE'))) tokenHolders.push(name);
        const mounts = container.volumeMounts ?? [];
        const secretNames = mounts.map(mount => pod.volumes?.find(vol => vol.name === mount.name)?.secret?.secretName).filter(Boolean);
        if (env.has('ZASP_OPENSEARCH_AUTH_MODE') || secretNames.some(secret => /^opensearch-.*-client$/.test(secret))) {
          const role = searchRoles.get(name);
          assert.ok(role, 'unexpected search credential in ' + name + '/' + container.name);
          assert.equal(env.get('ZASP_OPENSEARCH_AUTH_MODE'), 'mtls');
          const secret = mountedVolume(pod, container, searchDir).secret;
          assert.equal(secret.secretName, 'opensearch-' + role + '-client');
          assert.equal(secret.defaultMode, 0o440);
          assert.deepEqual(secret.items.map(item => [item.key, item.path]).sort(), [
            ['ca.crt','ca.crt'], ['tls.crt','tls.crt'], ['tls.key','tls.key'],
          ]);
          assert.equal(pod.securityContext.fsGroup, 65532);
          assert.equal(pod.securityContext.runAsNonRoot, true);
          searchHolders.push(name);
        }
        if ([...env.keys()].some(key => key.startsWith('ZASP_DEPLOYMENT_ADMIN_')) || secretNames.includes('deployment-admin')) {
          assert.equal(name, 'agentsec-api');
          assert.equal(container.name, 'agentsec-api');
          assert.equal(env.get('ZASP_DEPLOYMENT_ADMIN_ID'), 'fixture-deployment');
          assert.equal(env.get('ZASP_DEPLOYMENT_ADMIN_PASSWORD_FILE'), operatorDir + '/password');
          assert.equal(env.get('ZASP_DEPLOYMENT_ADMIN_DSN_FILE'), operatorDir + '/database-url');
          const secret = mountedVolume(pod, container, operatorDir).secret;
          assert.equal(secret.secretName, 'deployment-admin');
          assert.equal(secret.defaultMode, 0o440);
          assert.ok(['database-url','password'].every(key => secret.items.some(item => item.key === key && item.path === key)));
          deploymentAdminHolders.push(name);
        }
      }
    }
    assert.deepEqual(searchHolders.sort(), [...searchRoles.keys()].sort());
    assert.deepEqual(deploymentAdminHolders, ['agentsec-api']);
    for (const expected of ['agentsec-api', 'agentsec-discovery-worker', 'agentsec-runtime-index', 'agentsec-outbox-publisher']) {
      assert.ok(tokenHolders.includes(expected), 'missing projected STS token for ' + expected);
    }
  });
}

test('production workers can run without customer keys, emulators or AWS startup secrets', async () => {
  const resources = await renderVpsFixture('precision-intake', [
    '--set-string', 'discovery.evidenceKMSKeyArn=,runtime.rawKMSKeyArn=,connectors.kmsKeyArn=,redTeam.evidenceKMSKeyArn=',
  ]);
  assert.doesNotMatch(JSON.stringify(resources), /localstack|ZASP_LOCAL_CLOUD_ENDPOINT|AWS_ENDPOINT_URL|AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID/i);
  const classes = resources.filter(r => r.kind === 'SecretProviderClass');
  assert.ok(classes.length > 10);
  for (const c of classes) {
    assert.equal(c.spec.provider, 'openbao', c.metadata.name);
    assert.equal(c.spec.parameters.openbaoAddress, 'https://openbao.openbao-system.svc:8200');
    assert.equal(c.spec.parameters.roleName, c.metadata.name);
    assert.match(c.spec.parameters.objects, /zasp-app\/data\/startup\//);
  }
  const readers = [];
  const queues = new Set();
  for (const r of resources) {
    const pod = podOf(r);
    if (!pod) continue;
    for (const c of pod.containers) {
      const env = Object.fromEntries((c.env ?? []).map(v => [v.name, v.value]));
      for (const [name, value] of Object.entries(env)) {
        if (name.endsWith('_KMS_KEY_ARN')) assert.ok(!value, r.metadata.name + ' requires ' + name);
        if (name.endsWith('_QUEUE_URL')) {
          assert.match(value, /^https:\/\/sqs\.[a-z0-9-]+\.amazonaws\.com\/[0-9]{12}\/agentsec-/);
          assert.equal(env.ZASP_QUEUE_ENCRYPTION, 'provider-managed');
          queues.add(name);
        }
      }
      if (env.ZASP_EVIDENCE_BUCKET || env.ZASP_RUNTIME_RAW_BUCKET) assert.equal(env.ZASP_EVIDENCE_ENCRYPTION, 'provider-managed');
      if (env.ZASP_OPENBAO_ENCRYPTION_KEY) {
        assert.equal(env.ZASP_OPENBAO_ENCRYPTION_KEY, 'zasp-runtime-cache');
        assert.equal(env.ZASP_OPENBAO_TRANSIT_MOUNT, 'transit');
        assert.equal(env.ZASP_OPENBAO_TOKEN_FILE, '/run/zasp-openbao/token');
        assert.ok(pod.initContainers.some(c => c.name === 'prepare-openbao-credentials'));
        assert.equal(c.volumeMounts.find(v => v.name === 'openbao-private').readOnly, true);
        readers.push(r.metadata.name);
      }
    }
  }
  assert.deepEqual([...queues].sort(), ['ZASP_DISCOVERY_QUEUE_URL', 'ZASP_RED_TEAM_QUEUE_URL', 'ZASP_RUNTIME_QUEUE_URL']);
  assert.deepEqual(readers.sort(), ['agentsec-runtime-archive', 'agentsec-runtime-correlation', 'agentsec-runtime-index', 'agentsec-runtime-projection', 'agentsec-runtime-session-index-v2']);
});

test('the VPS overlay preserves explicit customer-managed keys and queue mode', async () => {
  const resources = await renderVpsFixture('precision-intake', [], true);
  let readers = 0;
  for (const r of resources) {
    for (const c of podOf(r)?.containers ?? []) {
      const env = Object.fromEntries((c.env ?? []).map(v => [v.name, v.value]));
      assert.equal(env.ZASP_OPENBAO_ENCRYPTION_KEY, undefined);
      if (env.ZASP_QUEUE_ENCRYPTION) assert.equal(env.ZASP_QUEUE_ENCRYPTION, 'aws-kms');
      if (env.ZASP_EVIDENCE_BUCKET || env.ZASP_RUNTIME_RAW_BUCKET) assert.equal(env.ZASP_EVIDENCE_ENCRYPTION, 'aws-kms');
      if (env.ZASP_RUNTIME_CACHE_KMS_KEY_ARN) {
        assert.match(env.ZASP_RUNTIME_CACHE_KMS_KEY_ARN, /^arn:aws:kms:/);
        readers++;
      }
    }
  }
  assert.equal(readers, 5);
});
