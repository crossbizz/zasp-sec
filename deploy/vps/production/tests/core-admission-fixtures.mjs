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

write('api',api);
function denied(name, doc, modify) {
  const changed = structuredClone(doc);
  modify(changed);
  write('denied-'+name,changed);
}
for (const [name,change] of [
  ['repository', pod => {
    const image = 'elsewhere.invalid/api@sha256:' + '1'.repeat(64);
    for (const c of [...pod.initContainers,...pod.containers]) c.image = image;
  }],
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
