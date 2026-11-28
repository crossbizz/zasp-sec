export const coreTestImages = Object.fromEntries(['web','api','event-ingest'].map((part, i) =>
  [part, 'registry.example/' + part + '@sha256:' + String(i + 1).repeat(64)]));

export function coreObjects({ingress = false, images = coreTestImages, releaseCommit} = {}) {
  const docs = [];
  for (const part of ['web', 'api', 'event-ingest']) {
    const name = 'zasp-core-' + part;
    const selector = {'app.kubernetes.io/instance':'zasp-core', 'app.kubernetes.io/component':part};
    const meta = () => ({name, namespace:'zasp', labels:{...selector, 'app.kubernetes.io/managed-by':'Helm'}});
    const container = {name:part, image:images[part], env:[{name:'ZASP_RELEASE_SCOPE', value:'core'}]};
    const pod = {serviceAccountName:name, automountServiceAccountToken:false, containers:[container]};
    if (part === 'api') {
      pod.initContainers = [
        {name:'verify-baseline', image:container.image, command:['/app/agentsec-migrate'], args:['verify-baseline']},
        {name:'materialize-approval-key', image:container.image, command:['/bin/sh','-ec'],
          args:['umask 077; cp -f /key-source/seed /key/delivery.key; chmod 0400 /key/delivery.key']},
      ];
    }
    docs.push({apiVersion:'apps/v1', kind:'Deployment', metadata:meta(), spec:{
      selector:{matchLabels:{...selector}}, template:{metadata:{labels:{...selector},
        ...(releaseCommit ? {annotations:{'zasp.ai/release-commit':releaseCommit}} : {})}, spec:pod},
    }});
    docs.push({apiVersion:'v1', kind:'Service', metadata:meta(), spec:{type:'ClusterIP', selector:{...selector}}});
    docs.push({apiVersion:'v1', kind:'ServiceAccount', metadata:meta(), automountServiceAccountToken:false});
  }
  if (ingress) {
    const host = 'core.example.test';
    const paths = [['Prefix','/','web'], ['Prefix','/api/v1','api'], ['Exact','/internal/v1/runtime/events','event-ingest'],
      ['Exact','/internal/v1/sensor/heartbeat','event-ingest']].map(([pathType,path,part]) =>
      ({pathType,path,backend:{service:{name:'zasp-core-' + part, port:{number:part === 'web' ? 3000 : 8080}}}}));
    docs.push({apiVersion:'networking.k8s.io/v1', kind:'Ingress', metadata:{name:'zasp-core',namespace:'zasp',
      labels:{'app.kubernetes.io/instance':'zasp-core','app.kubernetes.io/managed-by':'Helm'}},
    spec:{rules:[{host,http:{paths}}],tls:[{hosts:[host],secretName:'core-tls'}]}});
  }
  return docs;
}

export const manifests = docs => docs.map(doc => JSON.stringify(doc)).join('\n---\n');
export const coreManifest = options => manifests(coreObjects(options));
export function liveCoreObjects(options) {
  return coreObjects(options).map((doc, i) => ({
    ...doc, metadata:{...doc.metadata, uid:'core-uid-' + i,
      annotations:{'meta.helm.sh/release-name':'zasp-core','meta.helm.sh/release-namespace':'zasp'}},
  }));
}
