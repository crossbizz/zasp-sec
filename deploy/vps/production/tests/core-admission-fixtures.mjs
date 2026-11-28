import assert from 'node:assert/strict';
import {mkdirSync, readFileSync, writeFileSync} from 'node:fs';
import path from 'node:path';
import {releaseDocuments} from '../../../../scripts/release-security/production-cd.mjs';

const scratch = process.argv[2];
const objects = releaseDocuments(readFileSync(path.join(scratch,'core.yaml')));
for (const doc of objects) {
  doc.metadata.annotations = {'meta.helm.sh/release-name':'zasp-core','meta.helm.sh/release-namespace':'zasp'};
}
const write = (name, doc) => writeFileSync(path.join(scratch,name+'.json'),JSON.stringify(doc));
const api = objects.find(doc => doc.kind === 'Deployment' && doc.metadata.name === 'zasp-core-api');
const service = objects.find(doc => doc.kind === 'Service');
const ingress = objects.find(doc => doc.kind === 'Ingress');
mkdirSync(path.join(scratch,'valid'));
for (const doc of objects) write(path.join('valid',doc.kind+'-'+doc.metadata.name),doc);

// Helm stores rendered Deployments in each release revision. Keep both the
// new images and the digest-only rollback manifests in the admission probe.
mkdirSync(path.join(scratch,'legacy'));
const roles = ['api', 'event-ingest', 'web'];
const deployments = objects.filter(doc => doc.kind === 'Deployment');
assert.deepEqual(deployments.map(doc => doc.metadata.labels['app.kubernetes.io/component']).sort(), roles);
for (const deployment of deployments) {
  const legacy = structuredClone(deployment);
  const template = legacy.spec.template;
  const commit = template.metadata.annotations['zasp.ai/release-commit'];
  const role = deployment.metadata.labels['app.kubernetes.io/component'];
  const pod = template.spec;
  const repository = 'example.invalid/' + role;
  assert.match(commit, /^[0-9a-f]{40}$/);
  assert.deepEqual((pod.initContainers ?? []).map(c => c.name), role === 'api' ? ['verify-baseline','materialize-approval-key'] : []);
  assert.deepEqual(pod.containers.map(c => c.name), [role]);
  for (const container of [...(pod.initContainers ?? []), ...pod.containers]) {
    assert.equal(container.image, repository + ':' + commit + '@sha256:' + '1'.repeat(64));
    container.image = repository + '@sha256:' + '1'.repeat(64);
  }
  write(path.join('legacy',deployment.metadata.name),legacy);
}

write('api',api);
function denied(name, doc, modify) {
  const changed = structuredClone(doc);
  modify(changed);
  write('denied-'+name,changed);
}
const releaseCommit = api.spec.template.metadata.annotations['zasp.ai/release-commit'];
function applyImage(pod, replaceImage) {
  for (const container of [...pod.initContainers,...pod.containers]) container.image = replaceImage(container.image);
}
for (const [name,replaceImage] of [
  ['repository', image => image.replace('example.invalid/api:' + releaseCommit, 'elsewhere.invalid/api')],
  ['tagged-repository', image => image.replace('example.invalid/api', 'elsewhere.invalid/api')],
  ['wrong-role-repository', image => image.replace('example.invalid/api', 'example.invalid/web')],
  ['wrong-commit', image => image.replace(releaseCommit, 'b'.repeat(40))],
  ['mutable-tag', image => image.replace(releaseCommit, 'latest')],
  ['digest-algorithm', image => image.replace('@sha256:', '@sha512:')],
  ['short-digest', image => image.slice(0,-1)],
  ['uppercase-digest', image => image.slice(0,-1) + 'A'],
  ['missing-digest', image => image.split('@')[0]],
]) {
  denied(name,api, doc => applyImage(doc.spec.template.spec, replaceImage));
}
// A matching annotation still has to be a full lowercase commit.
for (const [name,tag] of [['short-tag',releaseCommit.slice(0,12)],['uppercase-tag',releaseCommit.toUpperCase()]]) {
  denied(name,api, doc => {
    doc.spec.template.metadata.annotations['zasp.ai/release-commit'] = tag;
    applyImage(doc.spec.template.spec, image => image.replace(releaseCommit,tag));
  });
}
for (const [name,change] of [
  ['init-digest', pod => { pod.initContainers[0].image = pod.containers[0].image.slice(0,-1) + '2'; }],
  ['init-legacy', pod => { pod.initContainers[1].image = pod.containers[0].image.replace(/:[0-9a-f]{40}@/, '@'); }],
  ['command', pod => { pod.containers[0].command = ['/bin/false']; }],
  ['pod-account', pod => { pod.serviceAccountName = 'another-service'; }],
  ['scope', pod => { pod.containers[0].env.find(e => e.name === 'ZASP_RELEASE_SCOPE').value = 'other'; }],
  ['volume', pod => { pod.volumes.find(v => v.name === 'admin').secret.secretName = 'another-admin'; }],
  ['token', pod => { pod.volumes.find(v => v.name === 'web-identity').projected.sources[0].serviceAccountToken.audience = 'another-audience'; }],
  ['projection', pod => { pod.volumes.find(v => v.name === 'web-identity').projected.sources.push({secret:{name:'unrelated'}}); }],
  ['environment', pod => { pod.containers[0].envFrom = [{secretRef:{name:'unrelated'}}]; }],
  ['key-reference', pod => { pod.containers[0].env.push({name:'EXTRA',valueFrom:{secretKeyRef:{name:'unrelated',key:'example'}}}); }],
  ['host-network', pod => { pod.hostNetwork = true; }],
  ['sidecar', pod => { pod.containers.push({...structuredClone(pod.containers[0]),name:'extra',ports:[]}); }],
]) {
  denied(name,api,doc => change(doc.spec.template.spec));
}
const ingest = objects.find(doc => doc.kind === 'Deployment' && doc.metadata.name === 'zasp-core-event-ingest');
denied('proxy-key',ingest, doc => {
  const cidrs = doc.spec.template.spec.containers[0].env.find(e => e.name === 'ZASP_EVENT_INGEST_PROXY_CIDRS');
  cidrs.valueFrom.secretKeyRef.key = 'unrelated';
});
denied('selector',service, doc => {doc.spec.selector = {app:'other'};});
denied('route-host',ingress, doc => {doc.spec.tls[0].hosts[0] = doc.spec.rules[0].host = 'another.example.test';});
denied('tls-secret',ingress, doc => {doc.spec.tls[0].secretName = 'other-tls';});
denied('backend',ingress, doc => {doc.spec.rules[0].http.paths[0].backend.service.name = 'zasp';});
