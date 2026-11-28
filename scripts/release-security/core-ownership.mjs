import { overlappingIngress, releaseDocuments } from './production-cd.mjs';
import { requireThat } from './trust.mjs';
import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

const namespace = 'zasp';
const release = 'zasp-core';
const instance = 'app.kubernetes.io/instance';
const component = 'app.kubernetes.io/component';
const managedBy = 'app.kubernetes.io/managed-by';
const parts = ['web', 'api', 'event-ingest'];
const resourceVersions = { Deployment: 'apps/v1', Service: 'v1', ServiceAccount: 'v1', Ingress: 'networking.k8s.io/v1' };

// Read the controller chain as well as Pods: scaled-to-zero workloads can
// still collide, and children of our own Deployments need no Helm annotation.
export const coreInventoryKinds = [
  'deployments.apps', 'statefulsets.apps', 'daemonsets.apps', 'replicasets.apps', 'replicationcontrollers',
  'jobs.batch', 'cronjobs.batch', 'pods', 'services', 'serviceaccounts', 'ingresses.networking.k8s.io',
].join(',');

export function coreNeedsIngressInventory(manifest, previousManifest = null) {
  return [manifest, previousManifest].some(value => value != null && releaseDocuments(value).some(doc => doc.kind === 'Ingress'));
}

export function validateCoreAdmission({policy, binding}) {
  const bundle = readFileSync(new URL('../../deploy/vps/production/core-cd-rbac.yaml', import.meta.url));
  const expected = releaseDocuments(bundle);
  function defaultMatch(value) {
    return { matchPolicy:'Equivalent', namespaceSelector:{}, objectSelector:{}, ...value };
  }
  for (const [kind, actual] of [['ValidatingAdmissionPolicy', policy], ['ValidatingAdmissionPolicyBinding', binding]]) {
    const reference = expected.find(doc => doc.kind === kind);
    requireThat(actual?.kind === kind && actual.apiVersion === reference.apiVersion &&
      actual.metadata?.name === reference.metadata.name && !actual.metadata.deletionTimestamp, 'Missing core admission policy or binding');
    const normalize = spec => kind === 'ValidatingAdmissionPolicy'
      ? { ...spec, matchConstraints: defaultMatch(spec?.matchConstraints) }
      : { ...spec, matchResources: defaultMatch(spec?.matchResources) };
    requireThat(isDeepStrictEqual(normalize(actual.spec), normalize(reference.spec)), 'Core admission policy or binding has drifted');
  }
}

function resourceID(doc) {
  const group = doc.apiVersion.includes('/') ? doc.apiVersion.split('/')[0] : '';
  return [group, doc.kind, doc.metadata.namespace || namespace, doc.metadata.name].join('/');
}

function validateComponentLabels(labels, part) {
  requireThat(labels?.[instance] === release && labels[component] === part, 'Core resource selects or labels another workload');
}

function validateWorkload(doc, part) {
  const spec = doc.spec;
  const selector = spec?.selector;
  validateComponentLabels(selector?.matchLabels, part);
  requireThat(Object.keys(selector.matchLabels).length === 2 && !selector.matchExpressions?.length, 'Unexpected core Deployment selector');
  validateComponentLabels(spec.template?.metadata?.labels, part);
  const pod = spec.template.spec;
  requireThat(pod?.serviceAccountName === doc.metadata.name && pod.automountServiceAccountToken === false, 'Unexpected core pod identity');
  requireThat(!pod.hostNetwork && !pod.hostPID && !pod.hostIPC && !pod.ephemeralContainers?.length &&
    (pod.volumes ?? []).every(v => Object.keys(v).every(key => ['name', 'emptyDir', 'secret', 'configMap', 'projected'].includes(key))),
  'Core release contains a host or data-volume workload');
  requireThat(pod.containers?.length === 1, 'Unexpected core container count');
  const container = pod.containers[0];
  // Earlier core releases pinned just a digest. When a tag is present it
  // identifies the same commit as the pod template, including during rollback.
  const pin = typeof container.image === 'string' &&
    /^[a-z0-9][a-z0-9.-]*(?::[0-9]+)?\/[a-z0-9][a-z0-9._/-]*(?::([0-9a-f]{40}))?@sha256:[0-9a-f]{64}$/.exec(container.image);
  requireThat(container.name === part && pin && (!pin[1] || pin[1] === spec.template.metadata.annotations?.['zasp.ai/release-commit']) &&
    !container.command?.length && !container.args?.length, 'Unexpected core product container');
  const scopes = (container.env ?? []).filter(e => e.name === 'ZASP_RELEASE_SCOPE');
  requireThat(scopes.length === 1 && scopes[0].value === 'core' && !scopes[0].valueFrom, 'Missing core workload scope');
  const init = pod.initContainers ?? [];
  if (part === 'api') {
    const [check, key] = init;
    requireThat(init.length === 2 && check.name === 'verify-baseline' && check.image === container.image &&
      JSON.stringify(check.command) === '["/app/agentsec-migrate"]' && JSON.stringify(check.args) === '["verify-baseline"]',
    'Core API must verify the installed baseline without migrating it');
    requireThat(key.name === 'materialize-approval-key' && key.image === container.image &&
      JSON.stringify(key.command) === '["/bin/sh","-ec"]' &&
      key.args?.length === 1 && key.args[0] === 'umask 077; cp -f /key-source/seed /key/delivery.key; chmod 0400 /key/delivery.key',
    'Unexpected core approval-key initialization');

  } else {
    requireThat(init.length === 0, 'Unexpected core initialization workload');
  }
}

function validateIngress(doc) {
  const spec = doc.spec;
  const rules = spec?.rules;
  requireThat(!spec?.defaultBackend && rules?.length === 1 && rules[0].host && !rules[0].host.includes('*') &&
    spec.tls?.length === 1 && spec.tls[0].hosts?.length === 1 && spec.tls[0].hosts[0] === rules[0].host &&
    spec.tls[0].secretName, 'Core Ingress requires one explicit TLS host');
  requireThat(Object.keys(doc.metadata.annotations ?? {}).every(name =>
    ['meta.helm.sh/release-name', 'meta.helm.sh/release-namespace'].includes(name)), 'Core Ingress accepts no routing annotations');
  const paths = rules[0].http?.paths;
  const routes = new Map([
    ['Prefix /', 'web'], ['Prefix /api/v1', 'api'], ['Exact /internal/v1/runtime/events', 'event-ingest'],
    ['Exact /internal/v1/sensor/heartbeat', 'event-ingest'],
  ]);
  requireThat(paths?.length === routes.size, 'Unexpected core Ingress route count');
  for (const path of paths) {
    const key = path.pathType + ' ' + path.path;
    const part = routes.get(key);
    requireThat(part && !path.backend?.resource && path.backend?.service?.name === release + '-' + part &&
      path.backend.service.port?.number === (part === 'web' ? 3000 : 8080),
    'Core Ingress must route only its fixed paths to core Services');
    routes.delete(key);
  }
}

function coreManifest(manifest, hooks) {
  requireThat(Array.isArray(hooks) && !hooks.length, 'Helm hooks are outside the core release');
  const docs = new Map();
  for (const doc of releaseDocuments(manifest)) {
    const meta = doc?.metadata;
    const part = parts.find(p => meta?.name === release + '-' + p);
    requireThat(Object.hasOwn(resourceVersions, doc.kind) && resourceVersions[doc.kind] === doc.apiVersion &&
      (!meta?.namespace || meta.namespace === namespace) && (doc.kind === 'Ingress' ? meta?.name === release : part),
    'Resource outside the fixed core release');
    requireThat(meta.labels?.[instance] === release && !meta.generateName && !meta.ownerReferences?.length &&
      !Object.keys(meta.annotations ?? {}).some(key => key.startsWith('helm.sh/hook')), 'Invalid core resource ownership or hook');
    for (const [key, expected] of [['meta.helm.sh/release-name', release], ['meta.helm.sh/release-namespace', namespace]]) {
      requireThat(!Object.hasOwn(meta.annotations ?? {}, key) || meta.annotations[key] === expected, 'Conflicting Helm release annotations');
    }
    if (doc.kind !== 'Ingress') validateComponentLabels(meta.labels, part);
    if (doc.kind === 'ServiceAccount') requireThat(doc.automountServiceAccountToken === false, 'Unexpected core ServiceAccount token mount');
    if (doc.kind === 'Deployment') validateWorkload(doc, part);
    if (doc.kind === 'Service') {
      validateComponentLabels(doc.spec?.selector, part);
      requireThat(Object.keys(doc.spec.selector).length === 2 && (doc.spec.type ?? 'ClusterIP') === 'ClusterIP' &&
        !doc.spec.externalName && !doc.spec.externalIPs?.length, 'Core requires private ClusterIP Services');
    }
    if (doc.kind === 'Ingress') validateIngress(doc);
    const key = resourceID(doc);
    requireThat(!docs.has(key), 'Duplicate core manifest resource');
    docs.set(key, doc);
  }
  for (const part of parts) {
    for (const kind of ['Deployment', 'Service', 'ServiceAccount']) {
      const key = resourceID({kind, apiVersion:resourceVersions[kind], metadata:{name:release + '-' + part}});
      requireThat(docs.has(key), 'Incomplete core release manifest');
    }
  }
  return docs;
}

export function validateCoreRender(manifest, expectedImages) {
  requireThat(expectedImages && Object.keys(expectedImages).length === parts.length &&
    parts.every(part => Object.hasOwn(expectedImages, part)), 'Unexpected core image roster');
  for (const doc of coreManifest(manifest, []).values()) {
    if (doc.kind !== 'Deployment') continue;
    const part = doc.metadata.labels[component];
    // validateWorkload has also required the API's two fixed init images to match.
    requireThat(doc.spec.template.spec.containers[0].image === expectedImages[part], 'Signed core image assigned to the wrong component');
  }
}

// Helm preserves fields which another actor added to the live object. Compare
// security-sensitive pod inputs with the stored release, not the next image.
function podInputs(pod) {
  const containers = [...(pod.initContainers ?? []), ...pod.containers].map(c => ({
    name:c.name, image:c.image, commands:c.command ?? [], arguments:c.args ?? [],
    env:(c.env ?? []).map(e => ({
      name:e.name, value:e.value ?? '',
      from:e.valueFrom?.fieldRef ? {...e.valueFrom, fieldRef:{apiVersion:'v1',...e.valueFrom.fieldRef}} : e.valueFrom ?? null,
    })),
    envFrom:c.envFrom ?? [], lifecycle:c.lifecycle ?? null, security:c.securityContext ?? {},
    probeCommands:[c.startupProbe, c.livenessProbe, c.readinessProbe].map(probe => probe?.exec?.command ?? []),
    volumeMounts:(c.volumeMounts ?? []).map(m => ({
      name:m.name, path:m.mountPath, readOnly:m.readOnly ?? false, subPath:m.subPath ?? '', subPathExpr:m.subPathExpr ?? '',
      propagation:m.mountPropagation ?? 'None',
    })),
  }));
  const volumes = (pod.volumes ?? []).map(v => ({
    name:v.name, type:Object.keys(v).find(k => k !== 'name'), secret:v.secret?.secretName ?? null,
    secretItems:v.secret?.items?.map(i => [i.key, i.path]) ?? [], configMap:v.configMap?.name ?? null,
    projections:v.projected?.sources ?? [],
  }));
  return {containers, volumes, pullSecrets:pod.imagePullSecrets ?? [], security:pod.securityContext ?? {},
    runtimeClass:pod.runtimeClassName ?? null};
}

function validateLiveOwned(previous, live) {
  requireThat(!live.metadata.deletionTimestamp && !live.metadata.ownerReferences?.length, 'Unexpected live core resource owner or deletion');
  const part = previous.metadata.labels[component];
  if (live.kind === 'Deployment') {
    validateWorkload(live, part);
    const annotations = template => Object.fromEntries(Object.entries(template.metadata.annotations ?? {})
      .filter(([name]) => name !== 'kubectl.kubernetes.io/restartedAt'));
    requireThat(isDeepStrictEqual(podInputs(live.spec.template.spec), podInputs(previous.spec.template.spec)) &&
      isDeepStrictEqual(live.spec.template.metadata.labels, previous.spec.template.metadata.labels) &&
      isDeepStrictEqual(annotations(live.spec.template), annotations(previous.spec.template)), 'Live core pod inputs differ from its stored release');
  } else if (live.kind === 'Service') {
    // Kubernetes assigns clusterIP and ipFamilies on creation. Neither changes the traffic selector.
    requireThat((live.spec?.type ?? 'ClusterIP') === 'ClusterIP' && !live.spec.externalName && !live.spec.externalIPs?.length &&
      isDeepStrictEqual(live.spec.selector, previous.spec.selector), 'Unexpected live core Service routing');
  } else if (live.kind === 'ServiceAccount') {
    requireThat(live.automountServiceAccountToken === false, 'Unexpected live core ServiceAccount token mount');
  } else if (live.kind === 'Ingress') {
    validateIngress(live);
    requireThat(isDeepStrictEqual(live.spec, previous.spec), 'Unexpected live core Ingress routing');
  }
}

function helmOwns(doc) {
  const { labels, annotations } = doc.metadata;
  return labels?.[managedBy] === 'Helm' && labels[instance] === release &&
    annotations?.['meta.helm.sh/release-name'] === release && annotations['meta.helm.sh/release-namespace'] === namespace;
}

function matches(selector, labels) {
  if (!selector || !labels) return false;
  if (!Object.entries(selector.matchLabels ?? {}).every(([key, value]) => labels[key] === value)) return false;
  return (selector.matchExpressions ?? []).every(({key, operator, values}) => {
    if (operator === 'In') return values.includes(labels[key]);
    if (operator === 'NotIn') return !values.includes(labels[key]);
    if (operator === 'Exists') return Object.hasOwn(labels, key);
    if (operator === 'DoesNotExist') return !Object.hasOwn(labels, key);
    throw Error('Unknown Kubernetes selector');
  });
}

function trafficSelector(doc) {
  if (doc.kind === 'Service' || doc.kind === 'ReplicationController') {
    return Object.keys(doc.spec?.selector ?? {}).length ? {matchLabels:doc.spec.selector} : null;
  }
  if (['Deployment', 'StatefulSet', 'DaemonSet', 'ReplicaSet', 'Job'].includes(doc.kind)) return doc.spec?.selector;
  if (doc.kind === 'CronJob') return doc.spec?.jobTemplate?.spec?.selector;
  return null;
}

function podLabels(doc) {
  if (doc.kind === 'Pod') return doc.metadata.labels;
  return (doc.spec?.jobTemplate?.spec?.template ?? doc.spec?.template)?.metadata?.labels;
}

export function validateCoreOwnership({
  manifest, hooks = [], previousManifest = null, previousHooks = [], liveResources, clusterIngresses,
  namespace: targetNamespace, release: targetRelease,
}) {
  requireThat(targetNamespace === namespace && targetRelease === release, 'Incorrect production core Helm target');
  requireThat(Array.isArray(liveResources), 'Missing live core namespace inventory');
  const next = coreManifest(manifest, hooks);
  requireThat(previousManifest != null || previousHooks.length === 0, 'Unexpected previous release hooks');
  const previous = previousManifest == null ? new Map() : coreManifest(previousManifest, previousHooks);
  const owned = new Set();
  const liveUIDs = new Map();
  const liveIDs = new Set();
  for (const doc of liveResources) {
    requireThat(doc?.metadata?.namespace === namespace && doc.metadata.name && doc.metadata.uid && doc.apiVersion && doc.kind,
      'Invalid live namespace inventory');
    const key = resourceID(doc);
    requireThat(!liveIDs.has(key) && !liveUIDs.has(doc.metadata.uid), 'Duplicate live namespace inventory');
    liveIDs.add(key);
    if (next.has(key) || previous.has(key)) {
      requireThat(previous.has(key) && helmOwns(doc), 'Refusing to adopt or delete a resource without previous and live core ownership');
      validateLiveOwned(previous.get(key),doc);
      owned.add(doc.metadata.uid);
    }
    liveUIDs.set(doc.metadata.uid, doc);
  }
  function ownedWorkload(doc, seen = new Set()) {
    if (owned.has(doc.metadata.uid)) return true;
    if (seen.has(doc.metadata.uid)) return false;
    seen.add(doc.metadata.uid);
    const ref = doc.metadata.ownerReferences?.find(owner => owner.controller);
    const parent = ref && liveUIDs.get(ref.uid);
    const parentKind = {Pod:'ReplicaSet', ReplicaSet:'Deployment'}[doc.kind];
    return Boolean(parentKind && parent?.kind === parentKind && ref.kind === parentKind &&
      parent.metadata.name === ref.name && ownedWorkload(parent, seen));
  }
  const workloads = [...next.values()].filter(doc => doc.kind === 'Deployment');
  for (const live of liveResources) {
    if (ownedWorkload(live)) continue;
    for (const workload of workloads) {
      requireThat(!matches(workload.spec.selector, podLabels(live)) && !matches(trafficSelector(live), podLabels(workload)),
        'Core pod labels or selectors overlap another workload or Service');
    }
  }
  if (coreNeedsIngressInventory(manifest, previousManifest)) {
    requireThat(Array.isArray(clusterIngresses), 'Missing live cluster Ingress inventory');
    const candidate = [...next.values()].find(doc => doc.kind === 'Ingress');
    for (const existing of [...clusterIngresses, ...liveResources.filter(r => r.kind === 'Ingress')]) {
      requireThat(existing.kind === 'Ingress' && existing.metadata?.uid && existing.metadata.namespace, 'Invalid cluster Ingress inventory');
      if (candidate && !owned.has(existing.metadata.uid)) {
        requireThat(!overlappingIngress(candidate, existing), 'Core Ingress overlaps existing routing');
      }
    }
  }
}
