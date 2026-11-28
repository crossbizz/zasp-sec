import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { coreInventoryKinds, coreNeedsIngressInventory, validateCoreAdmission, validateCoreOwnership, validateCoreRender } from './core-ownership.mjs';
import { releaseDocuments } from './production-cd.mjs';
import { coreManifest, coreObjects, coreTestImages, liveCoreObjects, manifests } from './test-fixtures/core-manifest.mjs';

const identity = {namespace:'zasp', release:'zasp-core'};
const check = (args = {}) => validateCoreOwnership({...identity, manifest:coreManifest(), liveResources:[], ...args});
const instance = 'app.kubernetes.io/instance';
const component = 'app.kubernetes.io/component';
const apiLabels = {[instance]:'zasp-core', [component]:'api'};

function metadata(name, labels = {}) {
  return {name, uid:'uid-' + name, labels, namespace:'zasp'};
}

const rbac = releaseDocuments(readFileSync(new URL('../../deploy/vps/production/core-cd-rbac.yaml', import.meta.url)));
function admission() {
  return {
    policy:structuredClone(rbac.find(object => object.kind === 'ValidatingAdmissionPolicy')),
    binding:structuredClone(rbac.find(object => object.kind === 'ValidatingAdmissionPolicyBinding')),
  };
}

test('first install and subsequent upgrades only use the three independently owned components', () => {
  const legacy = {kind:'StatefulSet', apiVersion:'apps/v1', metadata:metadata('zasp'), spec:{
    selector:{matchLabels:{app:'zasp'}}, template:{metadata:{labels:{app:'zasp'}}},
  }};
  check({liveResources:[legacy]});
  check({previousManifest:coreManifest(), liveResources:[legacy,...liveCoreObjects()]});
  for (const override of [{release:'agentsec'}, {release:'zasp'}, {namespace:'connectors'}, {namespace:'staging'}]) {
    assert.throws(() => check(override), /target/);
  }
});

test('existing resources need both stored and live ownership, including a resource Helm would remove', () => {
  const current = coreManifest({ingress:true});
  const live = liveCoreObjects({ingress:true});
  const ingress = live.at(-1);
  check({previousManifest:current, liveResources:live, clusterIngresses:[ingress]});
  assert.throws(() => check({liveResources:live}), /adopt or delete/);
  for (const [key, wrong] of [['meta.helm.sh/release-name','zasp'],['meta.helm.sh/release-namespace','agentsec']]) {
    const foreign = structuredClone(ingress);
    foreign.metadata.annotations[key] = wrong;
    assert.throws(() => check({previousManifest:current,liveResources:[foreign],clusterIngresses:[foreign]}), /adopt or delete/);
  }
  for (const labels of [{[instance]:'other'}, {...apiLabels,'app.kubernetes.io/managed-by':'operator'}]) {
    const foreign = structuredClone(live[0]);
    foreign.metadata.labels = labels;
    assert.throws(() => check({previousManifest:current,liveResources:[foreign],clusterIngresses:[]}), /adopt or delete/);
  }
});

test('accepts API defaults and an image roll, while detecting live Helm-preserved changes', () => {
  const previousManifest = coreManifest();
  const images = {...coreTestImages, web:coreTestImages.web.replace(/1{64}$/, 'a'.repeat(64))};
  const liveResources = liveCoreObjects();
  const service = liveResources.find(d => d.kind === 'Service');
  Object.assign(service.spec,{clusterIP:'10.43.1.2',clusterIPs:['10.43.1.2'],ipFamilies:['IPv4'],internalTrafficPolicy:'Cluster'});
  const deployment = liveResources.find(d => d.kind === 'Deployment');
  Object.assign(deployment.spec.template.spec,{dnsPolicy:'ClusterFirst',restartPolicy:'Always',schedulerName:'default-scheduler'});
  const options = {previousManifest,manifest:coreManifest({images}),liveResources};
  check(options);
  const pod = deployment.spec.template.spec;
  pod.containers.push({name:'unexpected',image:coreTestImages.web});
  assert.throws(() => check(options), /container count/);
  pod.containers.pop();
  pod.containers[0].envFrom = [{secretRef:{name:'unrelated'}}];
  assert.throws(() => check(options), /differ from its stored release/);
  delete pod.containers[0].envFrom;
  pod.volumes = [{name:'unused',secret:{secretName:'unrelated'}}];
  assert.throws(() => check(options), /differ from its stored release/);
  delete pod.volumes;
  service.spec.selector = {[component]:'web'};
  assert.throws(() => check(options), /Service routing/);
});

test('the downward API field selector can acquire its Kubernetes default v1 version on the live Deployment', () => {
  const stored = coreObjects();
  const live = liveCoreObjects();
  const role = objs => objs.find(d => d.kind === 'Deployment' && d.metadata.name === 'zasp-core-event-ingest').spec.template.spec.containers[0];
  role(stored).env.push({name:'ZASP_EVENT_INGEST_RECONCILER_ID', valueFrom:{fieldRef:{fieldPath:'metadata.name'}}});
  role(live).env.push({name:'ZASP_EVENT_INGEST_RECONCILER_ID', valueFrom:{fieldRef:{fieldPath:'metadata.name',apiVersion:'v1'}}});
  check({previousManifest:manifests(stored), liveResources:live});
  role(live).env.at(-1).valueFrom.fieldRef.fieldPath = 'metadata.namespace';
  assert.throws(() => check({previousManifest:manifests(stored),liveResources:live}), /differ from its stored release/);
});

test('namespace inventory covers selectors and fails closed on unscoped or duplicated observations', () => {
  assert.deepEqual(new Set(coreInventoryKinds.split(',')), new Set([
    'deployments.apps','statefulsets.apps','daemonsets.apps','replicasets.apps','replicationcontrollers','jobs.batch',
    'cronjobs.batch','pods','services','serviceaccounts','ingresses.networking.k8s.io',
  ]));
  assert.throws(() => check({liveResources:undefined}), /inventory/);
  const foreign = {kind:'Pod', apiVersion:'v1',metadata:metadata('source')};
  assert.throws(() => check({liveResources:[foreign,foreign]}), /Duplicate live/);
  foreign.metadata.namespace = 'staging';
  assert.throws(() => check({liveResources:[foreign]}), /Invalid live/);
});

test('a live core ReplicaSet and its Pods need an actual owner UID chain', () => {
  const live = liveCoreObjects();
  const deployment = live.find(doc => doc.kind === 'Deployment' && doc.metadata.name.endsWith('-api'));
  function owner(doc) {
    return {kind:doc.kind, name:doc.metadata.name, uid:doc.metadata.uid, controller:true};
  }
  const rs = {kind:'ReplicaSet', apiVersion:'apps/v1', metadata:metadata('core-revision'), spec:{
    selector:{matchLabels:apiLabels}, template:{metadata:{labels:apiLabels}},
  }};
  const pod = {kind:'Pod', apiVersion:'v1', metadata:metadata('core-revision-pod', apiLabels)};
  rs.metadata.ownerReferences = [owner(deployment)];
  pod.metadata.ownerReferences = [owner(rs)];
  const options = {previousManifest:coreManifest(), liveResources:[...live,rs,pod]};
  check(options);
  pod.metadata.ownerReferences[0].uid = 'old-rs-uid';
  assert.throws(() => check(options), /overlap/);
  rs.metadata.ownerReferences[0].uid = 'foreign-deployment-uid';
  assert.throws(() => check(options), /overlap/);
});

test('foreign pod labels, templates and selectors cannot capture core resources', () => {
  const template = {metadata:{labels:apiLabels}};
  for (const [kind, apiVersion, spec, labels] of [
    ['Pod','v1',{},apiLabels], ['StatefulSet','apps/v1',{replicas:0,template},{}],
    ['Job','batch/v1',{template},{}], ['CronJob','batch/v1',{jobTemplate:{spec:{template}}},{}],
    ['Job','batch/v1',{manualSelector:true,selector:{matchLabels:{[component]:'api'}}},{}],
    ['Service','v1',{selector:{[component]:'api'}},{}],
    ['Deployment','apps/v1',{selector:{matchExpressions:[{key:component,operator:'In',values:['api']}] }},{}],
  ]) {
    const live = {kind,apiVersion,spec,metadata:metadata('legacy', labels)};
    assert.throws(() => check({liveResources:[live]}), /overlap/);
  }
});

test('candidate and previous release manifests reject any hook or unowned resource before Helm can act', () => {
  for (const mutate of [
    docs => docs.pop(),
    docs => docs.push(docs[0]),
    docs => { docs[0].metadata.namespace = 'opensearch'; },
    docs => { docs[0].metadata.name = 'agentsec-api'; },
    docs => { docs[0].metadata.ownerReferences = [{kind:'StatefulSet',name:'zasp'}]; },
    docs => { docs[0].metadata.annotations = {'helm.sh/hook':'pre-install'}; },
    docs => { docs[0].metadata.annotations = {'meta.helm.sh/release-name':'zasp'}; },
    ...['Secret','PersistentVolumeClaim','Namespace','Job','StatefulSet','Role','NetworkPolicy','CustomResourceDefinition'].map(kind =>
      docs => docs.push({apiVersion:'v1', kind, metadata:{name:'state', namespace:'zasp'}})),
  ]) {
    const docs = coreObjects();
    mutate(docs);
    const malformed = manifests(docs);
    assert.throws(() => check({manifest:malformed}));
    assert.throws(() => check({previousManifest:malformed}));
  }
  assert.throws(() => check({hooks:[{manifest:'ignored'}]}), /hooks/);
  assert.throws(() => check({previousManifest:coreManifest(), previousHooks:[{manifest:'ignored'}]}), /hooks/);
});

test('core pods use stateless workloads, exact selectors, and read-only baseline validation', () => {
  for (const mutate of [
    (pod, d) => { d.spec.selector.matchLabels[component] = 'worker'; },
    (pod, d) => { d.spec.template.metadata.labels[instance] = 'agentsec'; },
    pod => { pod.serviceAccountName = 'default'; },
    pod => { pod.automountServiceAccountToken = true; },
    pod => { pod.hostNetwork = true; },
    pod => { pod.volumes = [{name:'data', persistentVolumeClaim:{claimName:'zasp-data'}}]; },
    pod => { pod.containers.push({name:'worker',image:pod.containers[0].image}); },
    pod => { pod.containers[0].image = 'example.invalid/api:latest'; },
    pod => { pod.containers[0].command = ['/unexpected']; },
    pod => { pod.containers[0].env[0].value = 'full'; },
    pod => { pod.initContainers[0].args = ['up-to-56']; },
    pod => { pod.initContainers[1].args = ['different']; },
  ]) {
    const docs = coreObjects();
    const deployment = docs.find(d => d.kind === 'Deployment' && d.metadata.name.endsWith('-api'));
    mutate(deployment.spec.template.spec, deployment);
    assert.throws(() => check({manifest:manifests(docs)}));
  }
  const docs = coreObjects();
  docs.find(d => d.kind === 'Service').spec.type = 'LoadBalancer';
  assert.throws(() => check({manifest:manifests(docs)}), /private/);
});

test('the signed roster binds each image to its role, including both API init containers', () => {
  validateCoreRender(coreManifest(),coreTestImages);
  const swapped = {...coreTestImages, web:coreTestImages.api, api:coreTestImages.web};
  assert.throws(() => validateCoreRender(coreManifest({images:swapped}),coreTestImages), /wrong component/);
  for (const index of [0,1]) {
    const docs = coreObjects();
    const api = docs.find(d => d.kind === 'Deployment' && d.metadata.name === 'zasp-core-api');
    api.spec.template.spec.initContainers[index].image = coreTestImages.web;
    assert.throws(() => validateCoreRender(manifests(docs),coreTestImages));
  }
});

test('tagged images match the release commit and the signed per-component digest', () => {
  const commit = 'a'.repeat(40);
  const images = Object.fromEntries(Object.entries(coreTestImages).map(([part, digestPin]) =>
    [part, digestPin.replace('@', ':' + commit + '@')]));
  const manifest = coreManifest({images, releaseCommit:commit});
  validateCoreRender(manifest, images);
  check({manifest, previousManifest:coreManifest(), liveResources:liveCoreObjects()});

  for (const [part, pin] of Object.entries(images)) {
    for (const wrong of [
      pin.replace('registry.example/', 'registry.example/unapproved/'),
      pin.replace(/@sha256:.+$/, '@sha256:' + 'f'.repeat(64)),
      pin.replace(commit, 'b'.repeat(40)),
    ]) {
      assert.throws(() => validateCoreRender(coreManifest({images:{...images, [part]:wrong}, releaseCommit:commit}), images));
    }
  }
  for (const tag of ['latest', 'a'.repeat(39), 'A'.repeat(40)]) {
    const invalid = {...images, web: images.web.replace(commit, tag)};
    assert.throws(() => validateCoreRender(coreManifest({images:invalid, releaseCommit:tag}), invalid));
  }
  assert.throws(() => validateCoreRender(coreManifest({images}), images));
});

test('Ingress ownership includes same-host and wildcard routes across all namespaces', () => {
  const manifest = coreManifest({ingress:true});
  assert.equal(coreNeedsIngressInventory(coreManifest()),false);
  assert.equal(coreNeedsIngressInventory(manifest),true);
  assert.equal(coreNeedsIngressInventory(coreManifest(),manifest),true);
  assert.throws(() => check({manifest}), /Ingress inventory/);
  const foreign = liveCoreObjects({ingress:true}).at(-1);
  foreign.metadata = {...metadata('other-route'), namespace:'old-production'};
  for (const host of ['core.example.test','*.example.test','']) {
    foreign.spec.rules[0].host = host;
    assert.throws(() => check({manifest, clusterIngresses:[foreign]}), /existing routing/);
  }
  foreign.spec.rules[0].host = 'elsewhere.example.test';
  check({manifest, clusterIngresses:[foreign]});
  foreign.spec.defaultBackend = {service:{name:'legacy',port:{number:80}}};
  assert.throws(() => check({manifest, clusterIngresses:[foreign]}), /existing routing/);
  const annotated = coreObjects({ingress:true});
  annotated.at(-1).metadata.annotations = {'nginx.ingress.kubernetes.io/server-alias':'shared.example.test'};
  assert.throws(() => check({manifest:manifests(annotated),clusterIngresses:[]}), /routing annotations/);
  const docs = coreObjects({ingress:true});
  docs.at(-1).spec.rules[0].http.paths[0].backend.service.name = 'zasp';
  assert.throws(() => check({manifest:manifests(docs), clusterIngresses:[]}), /fixed paths/);
});

test('cluster RBAC is read-only and Helm revision storage needs no access to Secrets', () => {
  const sa = rbac.find(o => o.kind === 'ServiceAccount');
  assert.equal(sa.metadata.namespace,'zasp');
  assert.equal(sa.metadata.name,'zasp-core-cd');
  assert.equal(sa.automountServiceAccountToken,false);
  for (const binding of rbac.filter(o => o.kind.endsWith('RoleBinding'))) assert.deepEqual(binding.subjects,[
    {kind:'ServiceAccount', namespace:'zasp', name:'zasp-core-cd'},
  ]);
  const cluster = rbac.find(o => o.kind === 'ClusterRole');
  assert.ok(cluster.rules.every(rule => rule.verbs.every(v => ['get','list'].includes(v))));
  const role = rbac.find(o => o.kind === 'Role');
  assert.equal(role.metadata.namespace,'zasp');
  const namespacedWrites = role.rules.filter(rule => rule.verbs.some(v => !['get','list','watch'].includes(v)));
  assert.deepEqual(new Set(namespacedWrites.flatMap(r => r.resources)), new Set(['configmaps','services','serviceaccounts','deployments','ingresses']));
  assert.ok([...cluster.rules, ...role.rules].every(rule => rule.resources.every(r => !['*','secrets','persistentvolumes','persistentvolumeclaims','pods/exec'].includes(r))));
});

test('admission preflight accepts API defaults and rejects weakened or missing policy enforcement', () => {
  const {policy,binding} = admission();
  policy.spec.matchConstraints.namespaceSelector = {};
  policy.spec.matchConstraints.objectSelector = {};
  binding.spec.matchResources = {namespaceSelector:{},objectSelector:{},matchPolicy:'Equivalent'};
  validateCoreAdmission({policy,binding});
  for (const mutate of [
    a => { a.policy.metadata.name = 'other'; },
    a => { a.policy.metadata.deletionTimestamp = '2026-11-28T00:00:00Z'; },
    a => { a.policy.spec.failurePolicy = 'Ignore'; },
    a => { a.policy.spec.matchConditions = []; },
    a => { a.policy.spec.validations = [{expression:'true'}]; },
    a => { a.binding.spec.validationActions = ['Audit']; },
    a => { a.binding.spec.matchResources = {namespaceSelector:{matchLabels:{skip:'true'}}}; },
    a => { a.binding = undefined; },
  ]) {
    const actual = admission();
    mutate(actual);
    assert.throws(() => validateCoreAdmission(actual), /admission policy or binding/);
  }
});
