import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { generateKeyPairSync, sign } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { loadAll } from 'js-yaml';
import { coreManifest } from './test-fixtures/core-manifest.mjs';
import { coreInventoryKinds } from './core-ownership.mjs';
import { deployCore } from './deploy-core.mjs';
import { sha256 } from './trust.mjs';

const commit = 'a'.repeat(40);
const previous = 'b'.repeat(40);
const target = {
  profile:'vps-core', context:'test-vps', installationID:'fixture-prod',
  clusterUID:'00000000-0000-4000-a000-000000000001', namespace:'zasp', release:'zasp-core',
};
const images = Object.fromEntries(['web','api','event-ingest'].map(role => {
  const name = role === 'web' ? 'zasp-sec' : 'zasp-sec-' + role;
  return [role, 'ghcr.io/crossbizz/' + name + '@sha256:' + sha256(role)];
}));

async function fixture(t, tag = commit) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'zasp-core-deploy-test-'));
  t.after(() => rm(dir, {recursive:true,force:true}));
  const values = 'ingress: {enabled: false}\n';
  const renderImages = Object.fromEntries(Object.entries(images).map(([role, pin]) =>
    [role, tag ? pin.replace('@', ':' + tag + '@') : pin]));
  const manifest = coreManifest({images:renderImages, releaseCommit:commit});
  const pair = generateKeyPairSync('ed25519');
  const raw = JSON.stringify({format:'zasp.release.candidate.v1', commit, productImages:images, deploymentTarget:target,
    productionValuesSha256:sha256(values), renderedSha256:sha256(manifest)});
  await writeFile(path.join(dir,'candidate.json'),raw);
  await writeFile(path.join(dir,'candidate.json.sig'),sign(null,Buffer.from(raw),pair.privateKey).toString('base64'));
  await writeFile(path.join(dir,'production-values.yaml'),values);
  await writeFile(path.join(dir,'rendered.yaml'),manifest);
  const env = {
    ZASP_RELEASE_EVIDENCE_DIR:dir, ZASP_RELEASE_BUILD_PUBLIC_KEY:pair.publicKey.export({format:'pem',type:'spki'}), GITHUB_SHA:commit,
    GITHUB_REPOSITORY:'CrossBizz/zasp-sec', ZASP_GHCR_WEB_DIGEST:'sha256:'+sha256('web'),
    ZASP_GHCR_API_DIGEST:'sha256:'+sha256('api'), ZASP_GHCR_INGEST_DIGEST:'sha256:'+sha256('event-ingest'),
    ZASP_VPS_KUBE_CONTEXT:target.context, ZASP_VPS_CLUSTER_UID:target.clusterUID, ZASP_VPS_INSTALLATION_ID:target.installationID,
  };
  const policies = loadAll(readFileSync(new URL('../../deploy/vps/production/core-cd-rbac.yaml', import.meta.url),'utf8')).filter(Boolean);
  return {values, manifest, renderImages, env, dir, policies, candidateHash:sha256(raw)};
}

async function execute(f, settings = {}) {
  let writes = 0, inventories = 0, helmReads = 0, probeCount = 0, currentChecks = 0, admissionChecks = 0;
  let approvedRender;
  const run = (tool, args, {env,input}) => {
    assert.equal(env.HELM_DRIVER, 'configmap');
    if (tool === 'git') {
      if (args.includes('archive')) assert.equal(args.at(-1),commit+':deploy/kubernetes/zasp-core');
      else {
        assert.deepEqual(args.slice(-4), ['merge-base','--is-ancestor',previous,commit]);
        if (settings.unrelated) throw Error('unrelated release');
      }
      return '';
    }
    if (tool === 'tar') return '';
    if (tool === 'kubectl') {
      if (args[0] === 'config') return target.context;
      assert.deepEqual(args.slice(0,2),['--context',target.context]);
      const command = args.slice(2);
      if (command[0] === 'auth') return JSON.stringify({status:{userInfo:{username:settings.wrongRunner ? 'other' : 'system:serviceaccount:zasp:zasp-core-cd'}}});
      if (command[1] === 'namespace') {
        const name = command[2];
        return JSON.stringify({metadata:{name,uid:target.clusterUID,labels:{'zasp.io/installation':target.installationID}}});
      }
      if (command[0] === 'get' && command[1].startsWith('validatingadmissionpolicy')) {
        const kind = command[1] === 'validatingadmissionpolicy' ? 'ValidatingAdmissionPolicy' : 'ValidatingAdmissionPolicyBinding';
        const policy = structuredClone(f.policies.find(p => p.kind === kind));
        if (kind === 'ValidatingAdmissionPolicyBinding' && settings.auditOnly) policy.spec.validationActions = ['Audit'];
        return JSON.stringify(policy);
      }
      assert.deepEqual(command.slice(0,2),['--namespace','zasp']);
      if (command[2] === 'apply') {
        assert.deepEqual(command.slice(2),['apply','--server-side','--dry-run=server','--field-manager=helm','--force-conflicts','--filename','-','--output','name']);
        const signedObjects = loadAll(f.manifest);
        for (const {metadata} of signedObjects) {
          metadata.labels['app.kubernetes.io/managed-by'] = 'Helm';
          metadata.annotations = {...metadata.annotations, 'meta.helm.sh/release-name':'zasp-core', 'meta.helm.sh/release-namespace':'zasp'};
        }
        assert.deepEqual(JSON.parse(input),{apiVersion:'v1',kind:'List',items:signedObjects});
        if (settings.admissionDeniesWorkload) throw Error('workload rejected by cluster admission');
        admissionChecks++;
        return '';
      }
      if (command[2] === 'create') {
        assert.deepEqual(command.slice(2),['create','configmap','zasp-core-cd-probe','--from-literal=probe=true','--dry-run=server']);
        probeCount++;
        if (settings.passProbe) return '';
        throw Object.assign(Error('test admission rejection'),{stderr:"ValidatingAdmissionPolicy 'zasp-core-cd-isolation' with binding 'zasp-core-cd-isolation' denied request: core deployment scope"});
      }
      assert.deepEqual(command.slice(2),['get',coreInventoryKinds,'-o','json']);
      inventories++;
      return JSON.stringify({items:settings.collisionAt === inventories ? [{
        apiVersion:'v1',kind:'Service',metadata:{name:'zasp-core-api',namespace:'zasp',uid:'foreign'},
      }] : []});
    }
    assert.equal(tool,'helm');
    assert.deepEqual(args.slice(0,4),['--kube-context',target.context,'--namespace','zasp']);
    const [action,name] = args.slice(4);
    if (action === 'list') {
      assert.ok(args.includes('^zasp-core$'));
      return JSON.stringify(settings.upgrade ? [{name:'zasp-core'}] : []);
    }
    assert.equal(name,'zasp-core');
    if (action === 'status') {
      helmReads++;
      return JSON.stringify({name, namespace:'zasp', info:{status:'deployed'}, chart:{metadata:{name:settings.previousChart ?? name}},
        version:settings.race && helmReads === 2 ? 2 : 1, config:{releaseCommit:previous}, manifest:coreManifest({images}), hooks:[]});
    }
    const values = args.flatMap((arg,i) => arg === '--values' ? [args[i+1]] : []);
    assert.equal(readFileSync(values[0],'utf8'),f.values);
    assert.deepEqual(JSON.parse(readFileSync(values[1],'utf8')),{images,releaseCommit:commit,installationID:target.installationID});
    if (action === 'template') return f.manifest;
    assert.equal(action, settings.upgrade ? 'upgrade' : 'install');
    assert.equal(args.includes('--reset-values'),settings.upgrade === true);
    for (const flag of ['--take-ownership','--create-namespace','--force','--install']) assert.ok(!args.includes(flag));
    for (const flag of ['--atomic','--wait','--timeout']) assert.ok(args.includes(flag));
    if (args.includes('--dry-run=server')) return JSON.stringify({name, namespace:'zasp',
      manifest:settings.drift ? f.manifest+'\n---\nkind: Secret\n' : f.manifest, hooks:settings.hook ? [{manifest:'kind: Job'}] : []});
    assert.equal(inventories,2);
    assert.equal(probeCount,2);
    assert.equal(admissionChecks,1);
    assert.equal(currentChecks,1);
    approvedRender = env.ZASP_APPROVED_RENDER;
    assert.equal(readFileSync(approvedRender,'utf8'),f.manifest);
    assert.match(args[args.indexOf('--post-renderer')+1],/helm-render\.mjs$/);
    writes++;
    return '';
  };
  try {
    const result = await deployCore({repo:f.dir, env:{...f.env,...settings.env}, run,
      authorize:async ({core}) => {
        assert.equal(core,true);
        return {commit,candidateSha256:f.candidateHash};
      },
      currentMain:async () => {
        currentChecks++;
        return !(settings.stale || (settings.mainChangedDuringFinalInventory && inventories === 2));
      },
    });
    assert.deepEqual(result,{commit,mode:settings.upgrade ? 'upgrade' : 'install'});
    assert.equal(writes,1);
    assert.equal(existsSync(approvedRender),false);
  } catch (e) {
    assert.equal(writes,0);
    throw e;
  }
}

test('installs or upgrades only the signed core release after two live ownership and admission checks', async t => {
  const f = await fixture(t);
  await execute(f);
  await execute(f,{upgrade:true});
});

test('rejects a publication mismatch or a signed render missing the current commit tag', async t => {
  const f = await fixture(t);
  for (const [env, pattern] of [
    [{GITHUB_REPOSITORY:''}, /Missing GitHub repository/],
    [{GITHUB_REPOSITORY:'another/zasp-sec'}, /differs from signed candidate for web/],
    [{ZASP_GHCR_WEB_DIGEST:''}, /Invalid published GHCR digest for web/],
    [{ZASP_GHCR_API_DIGEST:f.env.ZASP_GHCR_WEB_DIGEST}, /differs from signed candidate for api/],
    [{ZASP_GHCR_INGEST_DIGEST:'latest'}, /Invalid published GHCR digest for event-ingest/],
    [{GITHUB_SHA:previous}, /workflow commit/],
  ]) await assert.rejects(execute(f,{env}),pattern);
  for (const tag of [null, previous]) {
    const wrong = await fixture(t, tag);
    await assert.rejects(execute(wrong), /Unexpected core product container|Signed core image assigned to the wrong component/);
  }
});

test('rejects a changed namespace binding, runner, render, dry run, ownership, policy, or Helm revision before writing', async t => {
  const f = await fixture(t);
  for (const [settings, pattern] of [
    [{env:{ZASP_VPS_INSTALLATION_ID:'backup'}}, /protected production bindings/],
    [{env:{HELM_DRIVER:'secret'}}, /ConfigMap storage/],
    [{env:{HELM_KUBEAPISERVER:'https://other.invalid'}}, /connection overrides/],
    [{wrongRunner:true}, /service account/],
    [{passProbe:true}, /did not reject/],
    [{auditOnly:true}, /admission|policy/i],
    [{hook:true}, /release hook/],
    [{drift:true}, /differs/],
    [{admissionDeniesWorkload:true}, /rejected by cluster admission/],
    [{collisionAt:1}, /adopt/],
    [{collisionAt:2}, /adopt/],
    [{stale:true}, /latest tested main/],
    [{mainChangedDuringFinalInventory:true}, /latest tested main/],
    [{upgrade:true,unrelated:true}, /unrelated/],
    [{upgrade:true,previousChart:'agentsec'}, /previous core/],
    [{upgrade:true,race:true}, /revision changed/],
  ]) await assert.rejects(execute(f,settings),pattern);
  await writeFile(path.join(f.dir,'production-values.yaml'),'replaced');
  await assert.rejects(execute(f),/values changed/);
});

test('the executable Helm post-renderer returns the approved input and refuses a substituted deployment', async t => {
  const f = await fixture(t);
  const renderer = fileURLToPath(new URL('./helm-render.mjs', import.meta.url));
  const render = input => spawnSync(renderer, [], {
    input, encoding:'utf8', env:{PATH:process.env.PATH, ZASP_APPROVED_RENDER:path.join(f.dir,'rendered.yaml')},
  });
  const approved = render(f.manifest);
  assert.equal(approved.status,0);
  assert.equal(approved.stdout,f.manifest);
  const changed = render(f.manifest.replace(f.renderImages.web,f.renderImages.api));
  assert.equal(changed.status,1);
  assert.equal(changed.stdout,'');
});
