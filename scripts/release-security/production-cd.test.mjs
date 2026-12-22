import assert from 'node:assert/strict';
import {generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {mkdtemp, rm, writeFile} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {load, loadAll} from 'js-yaml';
import {checkTestedMain, pushChecks, validateProductionResources, protectEvaluationRelease} from './production-cd.mjs';
import {installVPSProduction, upgradeProduction} from './deploy.mjs';
import {imageRoles} from './candidate.mjs';
import {sha256} from './trust.mjs';

const sha = 'b'.repeat(40);
const previous = 'a'.repeat(40);
const uid = '00000000-0000-4000-8000-000000000001';
const target = {profile:'vps-production', context:'test', clusterUID:uid, installationID:'fixture', namespace:'zasp', release:'agentsec'};
const env = {GITHUB_SHA:sha, GITHUB_REPOSITORY:'crossbizz/zasp-sec', GITHUB_REF:'refs/heads/main', GH_TOKEN:'read-token'};
const workload = name => ({apiVersion:'apps/v1', kind:'Deployment', metadata:{name}, spec:{template:{spec:{containers:[{name, image:'repo/api@sha256:' + 'b'.repeat(64)}]}}}});
const app = JSON.stringify(workload('agentsec-api'));
const hook = JSON.stringify({apiVersion:'batch/v1', kind:'Job', metadata:{name:'agentsec-migrate', annotations:{'helm.sh/hook':'pre-upgrade'}}, spec:{template:{spec:{containers:[{name:'migrate', image:'repo/api@sha256:' + 'b'.repeat(64)}]}}}});
const expected = app + '\n---\n' + hook;

test('only the latest exact push commit can deploy after successful tests for each required workflow attempt', async () => {
  async function check(options = {}) {
    let queries = 0;
    const request = async url => {
      let payload;
      if (url.endsWith('/git/ref/heads/main')) {
        queries++;
        payload = {object:{sha:queries === (options.changeAt ?? 0) ? previous : sha}};
      } else if (url.includes('/actions/workflows/')) {
        const index = pushChecks.findIndex(([file]) => url.includes('/' + file + '/'));
        assert.ok(index >= 0);
        assert.ok(url.includes('event=push&head_sha=' + sha));
        payload = {workflow_runs:[{head_sha:sha, head_branch:'main', head_repository:{full_name:options.source ?? env.GITHUB_REPOSITORY}, event:options.event ?? 'push', run_number:1, run_attempt:2, id:index+1, status:'completed', conclusion:options.conclusion ?? 'success'}]};
      } else {
        const [, id] = url.match(/\/runs\/(\d+)\/attempts\/2\/jobs/);
        const jobs = pushChecks[Number(id)-1][1].map(name => ({name, conclusion:options.job ?? 'success'}));
        payload = {jobs, total_count:jobs.length};
      }
      return {ok:true, json:async () => payload};
    };
    return checkTestedMain({env, request});
  }
  assert.equal(await check(), true);
  assert.equal(await check({changeAt:1}), false);
  assert.equal(await check({changeAt:2}), false);
  await assert.rejects(check({event:'pull_request'}), /incomplete/);
  await assert.rejects(check({source:'fork/repo'}), /incomplete/);
  await assert.rejects(check({conclusion:'failure'}), /did not pass/);
  await assert.rejects(check({job:'skipped'}), /missing or skipped/);
  await assert.rejects(checkTestedMain({env:{...env,GITHUB_REF:'refs/heads/feature'}}), /main commit/);
  await assert.rejects(checkTestedMain({env:{...env,GITHUB_REPOSITORY:'fork/zasp-sec'}}), /main commit/);
});

test('the private deployer can read public main anonymously and fails closed on API limits', async () => {
  const publicRead = {...env, GH_TOKEN:''};
  const request = async (url, options) => {
    assert.equal(url, 'https://api.github.com/repos/crossbizz/zasp-sec/git/ref/heads/main');
    assert.equal(options.headers.Authorization, undefined);
    assert.equal(options.redirect, 'error');
    return {ok:false, status:403};
  };
  await assert.rejects(checkTestedMain({env:publicRead,request}), /HTTP 403/);
});

test('production workload admission rejects foreign and cluster resources, including old hooks and embedded shared services', () => {
  validateProductionResources(app, [{manifest:hook}]);
  for (const namespace of ['staging','connectors','opensearch','agentsec','production']) {
    const doc = workload('agentsec-api');
    doc.metadata.namespace = namespace;
    assert.throws(() => validateProductionResources(JSON.stringify(doc)), /foreign-namespace/);
    assert.throws(() => validateProductionResources(app, [{manifest:JSON.stringify(doc)}]), /foreign-namespace/);
  }
  assert.throws(() => validateProductionResources('apiVersion: v1\nkind: Namespace\nmetadata: {name: agentsec}'), /cluster-wide/);
  assert.throws(() => validateProductionResources(JSON.stringify(workload('nango'))), /shared dependency/);
  const embedded = workload('helper');
  embedded.spec.template.spec.initContainers = [{name:'setup',image:'opensearchproject/opensearch:3'}];
  assert.throws(() => validateProductionResources(JSON.stringify(embedded)), /shared dependency/);
});

test('production admission refuses emulators, static AWS keys and endpoint overrides in hooks and workers', () => {
  for (const change of [
    {image:'public.ecr.aws/localstack/localstack:4.7.0'},
    {env:[{name:'AWS_ENDPOINT_URL_SQS', value:'http://127.0.0.1:4566'}]},
    {env:[{name:'ZASP_LOCAL_CLOUD_ENDPOINT', valueFrom:{secretKeyRef:{name:'test', key:'test'}}}]},
    {env:[{name:'AWS_ACCESS_KEY_ID', value:'test'}]},
  ]) {
    const doc = workload('worker');
    doc.spec.template.spec.initContainers = [{name:'helper', image:'registry.test/helper', ...change}];
    assert.throws(() => validateProductionResources(app, [{manifest:JSON.stringify(doc)}]), /real AWS endpoints/);
  }
  assert.throws(() => validateProductionResources('apiVersion: v1\nkind: ConfigMap\nmetadata: {name: config}\ndata: {AWS_ENDPOINT_URL: http://localhost:4566}'), /real AWS endpoints/);
});

test('preserves actual evaluation resources and refuses intersecting Service, disruption and network selectors', () => {
  const stateful = workload('zasp');
  stateful.kind = 'StatefulSet';
  stateful.spec.template.metadata = {labels:{'app.kubernetes.io/name':'zasp','app.kubernetes.io/instance':'zasp'}};
  const evaluation = {manifest:JSON.stringify(stateful), hooks:[{manifest:hook}]};
  assert.doesNotThrow(() => protectEvaluationRelease(app, [], evaluation));
  assert.throws(() => protectEvaluationRelease(app, [{manifest:hook}], evaluation), /collides/);
  for (const doc of [
    {apiVersion:'v1',kind:'Service',metadata:{name:'other'},spec:{selector:{'app.kubernetes.io/name':'zasp'}}},
    {apiVersion:'networking.k8s.io/v1',kind:'NetworkPolicy',metadata:{name:'isolate'},spec:{podSelector:{}}},
  ]) assert.throws(() => protectEvaluationRelease(JSON.stringify(doc), [], evaluation), /selects/);
});

test('public routes can coexist on separate hostnames or disjoint paths', () => {
  const ingress = (name, host, route, annotations = {}) => ({apiVersion:'networking.k8s.io/v1',kind:'Ingress',metadata:{name,annotations},spec:{rules:[{host,http:{paths:[{path:route,pathType:'Prefix'}]}}]}});
  const evaluation = {manifest:JSON.stringify(ingress('zasp','eval.example.test','/app'))};
  assert.throws(() => protectEvaluationRelease(JSON.stringify(ingress('agentsec','eval.example.test','/app/settings')),[],evaluation),/overlaps/);
  assert.throws(() => protectEvaluationRelease(JSON.stringify(ingress('agentsec','*.example.test','/')),[],evaluation),/overlaps/);
  assert.throws(() => protectEvaluationRelease(JSON.stringify(ingress('agentsec','eval.example.test','/unrelated',{'nginx.ingress.kubernetes.io/rewrite-target':'/'})),[],evaluation),/overlaps/);
  for (const doc of [ingress('agentsec','product.example.test','/app'),ingress('agentsec','eval.example.test','/application')]) {
    assert.doesNotThrow(() => protectEvaluationRelease(JSON.stringify(doc),[],evaluation));
  }
});

test('the first install and each upgrade bind scoped resources, full image digests, namespace ownership and immutable signed evidence', async t => {
  const dir = await mkdtemp(path.join(tmpdir(),'agentsec-signed-cd-'));
  t.after(() => rm(dir, {recursive:true,force:true}));
  const key = generateKeyPairSync('ed25519');
  await writeFile(path.join(dir, 'rendered.yaml'), expected);
  await writeFile(path.join(dir, 'production-values.yaml'), 'configuration: operator\n');
  const fixtureEnv = {...env, HELM_DRIVER:'secret', ZASP_RELEASE_EVIDENCE_DIR:dir, ZASP_VPS_KUBE_CONTEXT:target.context, ZASP_VPS_CLUSTER_UID:uid, ZASP_VPS_INSTALLATION_ID:target.installationID, ZASP_RELEASE_BUILD_PUBLIC_KEY:key.publicKey.export({type:'spki', format:'pem'})};
  const productImages = Object.fromEntries(imageRoles.map(role => [role,'registry.test/' + role + '@sha256:' + 'c'.repeat(64)]));
  const signed = JSON.stringify({format:'zasp.release.candidate.v1',deploymentTarget:target,renderedSha256:sha256(expected),productImages});
  await writeFile(path.join(dir, 'candidate.json'),signed);
  await writeFile(path.join(dir, 'candidate.json.sig'),sign(null,Buffer.from(signed),key.privateKey).toString('base64'));
  const authorize = async () => ({commit:sha,candidateSha256:sha256(signed)});
  async function run(settings = {}) {
    let writes = 0, ownerChecks = 0;
    const execute = (bin,args) => {
      if (bin === 'kubectl') {
        if (args.includes('current-context')) return settings.context ?? target.context;
        if (args.includes('whoami')) return JSON.stringify({status:{userInfo:{username:settings.identity ?? 'system:serviceaccount:zasp:zasp-cd'}}});
        const name = args[4];
        assert.ok(['kube-system','zasp'].includes(name));
        if (name === 'zasp') ownerChecks++;
        const owner = ownerChecks === settings.wrongOwnerAt ? 'other' : target.installationID;
        return JSON.stringify({metadata:{name, uid:settings.liveUID ?? uid, labels:{'zasp.io/installation':owner}}});
      }
      if (bin === 'git') {
        if (args.includes('merge-base') && settings.older) throw Error('commit not descendant');
        if (args.includes('show')) { assert.ok(args.includes(sha + ':deploy/vps/production/values.yaml')); return 'profile: control_plane\n'; }
        return '';
      }
      if (bin === 'tar') return '';
      assert.equal(bin,'helm');
      assert.deepEqual(args.slice(0,4), ['--kube-context',target.context,'-n','zasp']);
      if (args.includes('^zasp$')) return JSON.stringify([{name:'zasp'}]);
      if (args.includes('status') && args[5] === 'zasp') return JSON.stringify({name:'zasp',namespace:'zasp',manifest:JSON.stringify(workload('zasp')),hooks:[]});
      if (args.includes('list')) return JSON.stringify((settings.installed ?? !settings.install) ? [{name:'agentsec'}] : []);
      if (args.includes('status')) return JSON.stringify({name:'agentsec',namespace:'zasp',config:{global:{releaseCommit:previous}},info:{status:'deployed'},manifest:settings.installedManifest ?? app,hooks:[]});
      if (args.includes('template')) {
        const [privateValues, overlay, images] = args.flatMap((flag,i) => flag === '-f' ? [args[i+1]] : []);
        assert.match(readFileSync(privateValues,'utf8'), /operator/);
        assert.match(readFileSync(overlay,'utf8'), /control_plane/);
        const values = JSON.parse(readFileSync(images,'utf8'));
        assert.equal(values.global.releaseCommit,sha);
        assert.deepEqual(Object.values(values.global.productImages).sort(),Object.values(productImages).sort());
        return expected;
      }
      if (args.includes('--dry-run=server')) return JSON.stringify({name:'agentsec',namespace:'zasp',manifest:app,hooks:[{manifest:settings.hook ?? hook}]});
      const install = settings.install === true;
      assert.equal(args[4], install ? 'install' : 'upgrade');
      assert.equal(args[5], 'agentsec');
      assert.ok(!args.includes('--install') && !args.includes('--create-namespace'));
      assert.ok(args.includes('--atomic') && args.includes('--wait-for-jobs') && args.includes('--post-renderer'));
      assert.equal(ownerChecks,2);
      writes++;
      return '';
    };
    try {
      const apply = settings.install ? installVPSProduction : upgradeProduction;
      await apply({env:{...fixtureEnv,...settings.env},execute,authorize,currentMain:async () => !settings.stale});
      return writes;
    } catch (error) { assert.equal(writes,0); throw error; }
  }
  assert.equal(await run(),1);
  assert.equal(await run({installed:false}),0);
  assert.equal(await run({install:true,env:{GITHUB_SHA:undefined}}),1);
  await assert.rejects(run({install:true,installed:true}),/unused production release/);
  await assert.rejects(run({installedManifest:JSON.stringify(workload('opensearch'))}),/shared dependency/);
  await assert.rejects(run({context:'other'}),/target/);
  await assert.rejects(run({env:{ZASP_VPS_CLUSTER_UID:undefined}}),/protected cluster/);
  await assert.rejects(run({env:{ZASP_VPS_INSTALLATION_ID:'other'}}),/protected cluster/);
  await assert.rejects(run({liveUID:previous}),/ownership changed/);
  await assert.rejects(run({wrongOwnerAt:2}),/ownership changed/);
  await assert.rejects(run({identity:'admin'}),/CD identity/);
  await assert.rejects(run({stale:true}),/latest tested main/);
  await assert.rejects(run({older:true}),/not descendant/);
  await assert.rejects(run({hook:hook.replace('agentsec-migrate','substituted')}),/differs/);
});

test('a marked branch commit can run the full historical hosted acceptance', () => {
  const workflow = name => load(readFileSync(new URL('../../.github/workflows/' + name, import.meta.url), 'utf8'));
  const preview = workflow('production-acceptance-pr.yml');
  assert.deepEqual(preview.on, {push: {'branches-ignore': ['main']}});
  assert.deepEqual(preview.permissions, {contents: 'read'});
  assert.deepEqual(preview.jobs, {acceptance: {
    if: "contains(github.event.head_commit.message, '[verify-production-cd]')",
    uses: './.github/workflows/runnable-ui-acceptance.yml',
  }});
});

test('the public deployment workflow waits for tested main and acceptance before the protected private handoff', () => {
  const file = path => readFileSync(new URL('../../' + path, import.meta.url),'utf8');
  const workflow = load(file('.github/workflows/production-cd.yml'));
  assert.deepEqual(Object.keys(workflow.on).sort(), ['push','workflow_dispatch']);
  assert.deepEqual(workflow.on.push.branches, ['main']);
  const guard = "github.repository == 'crossbizz/zasp-sec' && github.ref == 'refs/heads/main'";
  assert.equal(workflow.jobs.enrollment.if, guard);
  assert.deepEqual(workflow.jobs.enrollment.steps[0].env, {ZASP_PRODUCTION_CD_ENABLED:'true'});
  assert.equal((file('.github/workflows/production-cd.yml').match(/vars\.ZASP_PRODUCTION_CD_ENABLED/g) ?? []).length,0);
  const handoff = workflow.jobs.handoff;
  assert.equal(handoff.if, guard + " && needs.tested-main.outputs.current == 'true'");
  assert.equal(workflow.jobs.cleanup.if, guard);
  assert.doesNotMatch(JSON.stringify(workflow.jobs), /self-hosted|KUBECONFIG|HELM_DRIVER|ZASP_VPS_|ZASP_RELEASE_EVIDENCE_DIR/);
  for (const [name, job] of Object.entries(workflow.jobs)) {
    if (name === 'publish') {
      assert.deepEqual(job.permissions, {contents:'read', packages:'write', attestations:'write', 'id-token':'write'});
    } else if (name === 'cleanup') {
      assert.deepEqual(job.permissions, {contents:'read', packages:'write'});
    } else {
      assert.ok(Object.values(job.permissions ?? {}).every(level => level === 'read'));
    }
    assert.equal(job.env?.ZASP_PRODUCTION_CD_ENABLED,undefined);
  }
  assert.equal(workflow.jobs.enrollment['runs-on'],'ubuntu-24.04');
  assert.ok(workflow.jobs.enrollment.steps[0].run.includes('GITHUB_STEP_SUMMARY'));
  for (const name of ['tested-main','acceptance']) {
    assert.equal(workflow.jobs[name].needs,'enrollment');
    assert.equal(workflow.jobs[name].if,guard + " && needs.enrollment.outputs.enabled == 'true'");
  }
  assert.deepEqual(workflow.jobs.publish.needs, ['tested-main','acceptance']);
  assert.equal(workflow.jobs.publish.if, guard + " && needs.tested-main.outputs.current == 'true'");
  assert.equal(workflow.jobs.acceptance.uses,'./.github/workflows/production-core-acceptance.yml');
  const receipt = workflow.jobs['worker-receipt'];
  assert.deepEqual([].concat(receipt.needs), ['publish']);
  assert.deepEqual(receipt.permissions,{contents:'read', packages:'read', attestations:'read'});
  assert.equal(receipt.name,'Site worker publication ${{ needs.publish.outputs.worker }}');
  assert.doesNotMatch(receipt.if ?? '', /\b(always|cancelled|failure|success)\s*\(/i);
  assert.deepEqual(handoff.needs, ['tested-main','acceptance','publish','worker-receipt']);
  assert.equal(handoff.environment,'production-handoff');
  assert.equal(handoff['runs-on'],'ubuntu-24.04');
  assert.deepEqual(handoff.permissions,{contents:'read'});
  const dispatch = handoff.steps.find(step => step.id === 'private_deploy');
  assert.equal(dispatch.run,'node scripts/release-security/private-deploy.mjs');
  assert.equal(dispatch.if,undefined);
  assert.ok(!dispatch['continue-on-error']);
  assert.equal(dispatch.env.ZASP_DEPLOY_DISPATCH_TOKEN,'${{ secrets.ZASP_DEPLOY_DISPATCH_TOKEN }}');
  const secrets = JSON.stringify(workflow.jobs).match(/secrets\.[A-Za-z0-9_]+/g);
  assert.deepEqual(secrets,['secrets.ZASP_DEPLOY_DISPATCH_TOKEN']);
  for (const job of Object.values(workflow.jobs)) assert.ok(!job['continue-on-error']);
});

test('the scoped cluster identity can read only the named namespaces at cluster scope', () => {
  const rbac = loadAll(readFileSync(new URL('../../deploy/vps/production/cd-rbac.yaml',import.meta.url),'utf8'));
  for (const object of rbac) {
    if (object.kind.startsWith('Cluster') || object.kind.startsWith('ValidatingAdmissionPolicy')) continue;
    assert.equal(object.metadata.namespace,'zasp');
  }
  const policy = rbac.find(resource => resource.kind === 'ValidatingAdmissionPolicy');
  assert.equal(policy.spec.failurePolicy,'Fail');
  assert.match(policy.spec.matchConditions[0].expression,/system:serviceaccount:zasp:zasp-cd/);
  assert.match(policy.spec.validations[0].expression,/release-name.*!= 'zasp'/);
  assert.match(policy.spec.validations[1].expression,/metadata.labels.name == 'agentsec'/);
  assert.deepEqual(rbac.find(resource => resource.kind === 'ValidatingAdmissionPolicyBinding').spec.validationActions,['Deny']);
  const read = rbac.find(resource => resource.kind === 'ClusterRole');
  assert.deepEqual(read.rules,[{apiGroups:[''],resources:['namespaces'],resourceNames:['kube-system','zasp'],verbs:['get']}]);
  assert.deepEqual(rbac.find(r => r.kind === 'RoleBinding').subjects, rbac.find(r => r.kind === 'ClusterRoleBinding').subjects);
});

test('PR and publication use pinned Go before inspecting the site-worker image', () => {
  const jobs = name => load(readFileSync(new URL('../../.github/workflows/' + name + '.yml',import.meta.url),'utf8')).jobs;
  const pr = jobs('production-core-acceptance')['site-worker-image'];
  const publish = jobs('production-cd').publish;
  const prCheck = pr.steps.find(step => step.run?.includes('docker buildx build'));
  const stage = publish.steps.find(step => step.id === 'worker');
  for (const [job, check] of [[pr,prCheck],[publish,stage]]) {
    const go = job.steps.find(step => step.uses?.startsWith('actions/setup-go@'));
    assert.equal(go.uses,'actions/setup-go@924ae3a1cded613372ab5595356fb5720e22ba16');
    assert.equal(go.with['go-version'],'1.26.8');
    assert.equal(check.env.GOTOOLCHAIN,'local');
    assert.ok(job.steps.indexOf(go) < job.steps.indexOf(check));
    assert.equal(go.if,undefined);
    assert.ok(!check['continue-on-error']);
  }

  // Both the stopped-image verifier and the subsequent marker must inspect the very same image.
  const order = [
    'docker buildx build',
    `image_id=$(docker image inspect --format '{{.Id}}' "$image")`,
    'bash scripts/release-security/verify-stopped-site-worker.sh "$image_id" "$CORE_COMMIT"',
    'docker run --rm --pull never --network none',
    '--entrypoint /app/agentsec-worker "$image_id" --site-worker-profile',
    'cmp - "$RUNNER_TEMP/site-worker-profile"',
  ];
  let previous = -1;
  for (const command of order) {
    const position = prCheck.run.indexOf(command);
    assert.ok(position > previous, 'Expected PR verification order at ' + command);
    previous = position;
  }
  assert.match(prCheck.run,/set -euo pipefail/);
  assert.equal(prCheck.if,undefined);
});

test('only a fresh staged site-worker is signed and pushed before its publication receipt is verified', () => {
  const {jobs} = load(readFileSync(new URL('../../.github/workflows/production-cd.yml',import.meta.url),'utf8'));
  const steps = jobs.publish.steps;
  const stage = steps.find(step => step.id === 'worker');
  const attestations = steps.filter(step => step.uses?.startsWith('actions/attest@'));
  assert.equal(attestations.length,1);
  const [attestation] = attestations;
  const push = steps.find(step => step.run?.includes('skopeo copy'));
  assert.equal(stage.run,'bash scripts/release-security/stage-site-worker.sh');
  assert.ok(steps.indexOf(stage) < steps.indexOf(attestation));
  assert.ok(steps.indexOf(attestation) < steps.indexOf(push));
  for (const step of [attestation,push]) {
    assert.equal(step.if,"steps.worker.outputs.built == 'true'");
    assert.ok(!step['continue-on-error']);
  }

  const digest = '${{ steps.worker.outputs.worker }}';
  const image = 'ghcr.io/crossbizz/zasp-sec-site-worker';
  assert.equal(attestation.uses,'actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6');
  assert.equal(attestation.with['subject-name'],image);
  assert.equal(attestation.with['subject-digest'],digest);
  assert.equal(attestation.with['predicate-type'],'https://github.com/crossbizz/zasp-sec/attestations/site-worker/v1');
  assert.deepEqual(JSON.parse(attestation.with.predicate),{
    profile:'zasp-site-worker-v1', dockerfile:'deploy/production/site-worker.Dockerfile', target:'runtime',
    recipe_sha256:'${{ steps.worker.outputs.recipe }}', source_sha:'${{ github.sha }}', platform:stage.env.TARGET_PLATFORM,
  });
  assert.equal(attestation.with['push-to-registry'],false);
  assert.equal(push.env.EXPECTED_DIGEST,digest);
  assert.match(push.run,/skopeo copy --preserve-digests/);
  assert.ok(push.run.includes('docker://' + image + ':$GITHUB_SHA'));

  const verify = jobs['worker-receipt'].steps.find(step => step.run === 'bash scripts/release-security/verify-site-worker-receipt.sh');
  assert.equal(verify.if,undefined);
  assert.ok(!verify['continue-on-error']);
  assert.equal(verify.name,'Verify the published worker digest and its signed site profile');
  assert.equal(verify.env.ZASP_GHCR_WORKER_DIGEST,'${{ needs.publish.outputs.worker }}');
  assert.equal(verify.env.TARGET_PLATFORM,stage.env.TARGET_PLATFORM);
});

test('GHCR pruning waits for private deployment and checks the same digests sent in the handoff', () => {
  const {jobs} = load(readFileSync(new URL('../../.github/workflows/production-cd.yml',import.meta.url),'utf8'));
  const {publish, handoff, cleanup} = jobs;
  const dispatch = handoff.steps.find(step => step.id === 'private_deploy');
  assert.deepEqual(publish.concurrency, {group:'zasp-core-ghcr-writers',queue:'max'});
  assert.deepEqual(cleanup.concurrency,publish.concurrency);
  const images = publish.steps.find(step => step.id === 'images');
  assert.equal(images.env.GH_TOKEN,'${{ github.token }}');
  assert.equal(images.run,'bash scripts/release-security/publish-core-images.sh');
  assert.deepEqual(cleanup.needs,['handoff','publish']);
  const retention = cleanup.steps.find(step => step.id === 'retention');
  assert.equal(retention.run,'bash scripts/release-security/check-core-retention.sh');
  assert.deepEqual(Object.keys(publish.outputs).sort(), ['api','web','worker']);
  assert.equal(publish.outputs.web,'${{ steps.images.outputs.web }}');
  assert.equal(publish.outputs.api,'${{ steps.images.outputs.api }}');
  assert.equal(publish.outputs.worker,'${{ steps.worker.outputs.worker }}');
  for (const role of ['web','api','worker']) {
    const env = 'ZASP_GHCR_' + role.toUpperCase() + '_DIGEST';
    assert.equal(dispatch.env[env],'${{ needs.publish.outputs.' + role + ' }}');
    assert.equal(retention.env[env],dispatch.env[env]);
  }
  const prune = cleanup.steps.slice(cleanup.steps.indexOf(retention)+1);
  assert.deepEqual(prune.map(step => step.with['package-name']),['', '-api', '-site-worker'].map(suffix => '${{ github.event.repository.name }}' + suffix));
  for (const step of prune) {
    assert.equal(step.uses,'actions/delete-package-versions@e5bc658cc4c965c472efe991f8beea3981499c55');
    assert.equal(step.if,"steps.retention.outputs.eligible == 'true'");
    assert.equal(step.with['package-type'],'container');
    assert.equal(step.with['min-versions-to-keep'],5);
    assert.equal(step.with['delete-only-untagged-versions'],false);
  }
});
