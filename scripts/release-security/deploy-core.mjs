#!/usr/bin/env node
import {execFileSync} from 'node:child_process';
import {appendFile, mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';
import {commitTaggedCoreImages} from './candidate.mjs';
import {sameResources} from './helm-render.mjs';
import {validateCoreAdmission, validateCoreOwnership, validateCoreRender, coreInventoryKinds, coreNeedsIngressInventory} from './core-ownership.mjs';
import {checkTestedMain, releaseDocuments} from './production-cd.mjs';
import {verifyPromotion} from './verify.mjs';
import {bundleFile, readBound, requireThat, sha256, verifySigned} from './trust.mjs';

const namespace = 'zasp';
const release = 'zasp-core';
const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const postRenderer = fileURLToPath(new URL('helm-render.mjs', import.meta.url));
const maxManifest = 32 * 1024 ** 2;

function cli(binary, args, options) {
  return execFileSync(binary, args, {encoding:'utf8', maxBuffer:maxManifest, stdio:['ignore','pipe','pipe'], ...options});
}

export async function deployCore({repo = repoRoot, env = process.env, run = cli,
  authorize = verifyPromotion, currentMain = checkTestedMain} = {}) {
  const dir = env.ZASP_RELEASE_EVIDENCE_DIR;
  const receipt = await authorize({dir, repo, env, core:true});
  requireThat(/^[a-f0-9]{40}$/.test(receipt.commit) && receipt.commit === env.GITHUB_SHA, 'Core candidate differs from this workflow commit');
  const binding = await verifySigned(await bundleFile(dir,'candidate.json'), env.ZASP_RELEASE_BUILD_PUBLIC_KEY, 'zasp.release.candidate.v1');
  const candidate = binding.value;
  requireThat(receipt.candidateSha256 === binding.sha256 && candidate.commit === receipt.commit, 'Signed core candidate changed');
  const repository = env.GITHUB_REPOSITORY?.toLowerCase();
  requireThat(/^[a-z0-9-]+\/[a-z0-9._-]+$/.test(repository), 'Missing GitHub repository for core image publication');
  const published = {};
  for (const [role, digest] of Object.entries({
    web:env.ZASP_GHCR_WEB_DIGEST, api:env.ZASP_GHCR_API_DIGEST, 'event-ingest':env.ZASP_GHCR_INGEST_DIGEST,
  })) {
    const packageName = role === 'web' ? repository : repository + '-' + role;
    requireThat(typeof digest === 'string' && /^sha256:[a-f0-9]{64}$/.test(digest), 'Invalid published GHCR digest for ' + role);
    published[role] = 'ghcr.io/' + packageName + '@' + digest;
    requireThat(candidate.productImages[role] === published[role], 'Published GHCR image differs from signed candidate for ' + role);
  }
  const target = candidate.deploymentTarget;
  requireThat(target?.profile === 'vps-core' && target.namespace === namespace && target.release === release &&
    typeof target.context === 'string' && target.context.trim().length > 0 && target.context === env.ZASP_VPS_KUBE_CONTEXT &&
    /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(target.clusterUID) && target.clusterUID === env.ZASP_VPS_CLUSTER_UID &&
    typeof target.installationID === 'string' && /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(target.installationID) && target.installationID === env.ZASP_VPS_INSTALLATION_ID,
  'Signed core target differs from protected production bindings');
  requireThat((env.HELM_DRIVER ?? 'configmap') === 'configmap', 'The core release requires Helm ConfigMap storage');
  // Helm must use exactly the client identity and API server kubectl inspects.
  requireThat(!Object.keys(env).some(key => key.startsWith('HELM_KUBE') && env[key]),
    'Helm Kubernetes connection overrides are not supported by core CD');
  const commandEnv = {...env, HELM_DRIVER:'configmap'};
  const execute = (tool, args) => run(tool, args, {env:commandEnv});
  const kube = (...args) => execute('kubectl', ['--context', target.context, ...args]);
  const helm = (...args) => execute('helm', ['--kube-context', target.context, '--namespace', namespace, ...args]);
  const expected = await readBound(await bundleFile(dir, 'rendered.yaml'), maxManifest);
  const operatorValues = await readBound(await bundleFile(dir, 'production-values.yaml'), 16 * 1024 ** 2);
  requireThat(sha256(expected) === candidate.renderedSha256 && sha256(operatorValues) === candidate.productionValuesSha256,
    'Core manifest or operator values changed after signing');
  validateCoreRender(expected.toString('utf8'), commitTaggedCoreImages(published, receipt.commit));
  function checkCluster() {
    requireThat(execute('kubectl', ['config', 'current-context']).trim() === target.context, 'Wrong core Kubernetes context');
    const getNamespace = name => JSON.parse(kube('get', 'namespace', name, '-o', 'json')).metadata;
    const system = getNamespace('kube-system'), application = getNamespace(namespace);
    requireThat(system?.name === 'kube-system' && system.uid === target.clusterUID && application?.name === namespace &&
      application.labels?.['zasp.io/installation'] === target.installationID, 'Core cluster or installation identity mismatch');
    const identity = JSON.parse(kube('auth', 'whoami', '-o', 'json'));
    requireThat(identity.status?.userInfo?.username === 'system:serviceaccount:zasp:zasp-core-cd', 'Core CD service account required');
    const policyName = 'zasp-core-cd-isolation';
    const policy = JSON.parse(kube('get','validatingadmissionpolicy',policyName,'-o','json'));
    const binding = JSON.parse(kube('get','validatingadmissionpolicybinding',policyName,'-o','json'));
    validateCoreAdmission({policy,binding});
    // Stored policies alone do not prove that the admission plugin enforces them.
    let enforced = false;
    try {
      kube('--namespace',namespace,'create','configmap','zasp-core-cd-probe','--from-literal=probe=true','--dry-run=server');
    } catch (error) {
      const response = String(error.stderr ?? '');
      enforced = response.includes("ValidatingAdmissionPolicy '" + policyName + "' with binding '" + policyName + "' denied request");
    }
    requireThat(enforced, 'Core admission policy did not reject an out-of-scope server dry run');
  }
  function checkOwnership() {
    const existing = JSON.parse(helm('list','--all','--filter','^zasp-core$','--output','json'));
    requireThat(Array.isArray(existing) && existing.length <= 1, 'Unreadable core Helm inventory');
    let previousManifest = null, previousHooks = [], version = null;
    if (existing.length) {
      const installed = JSON.parse(helm('status',release,'--output','json'));
      requireThat(installed.name === release && installed.namespace === namespace && installed.info?.status === 'deployed' &&
        installed.chart?.metadata?.name === release && Number.isSafeInteger(installed.version) && installed.version > 0 &&
        /^[a-f0-9]{40}$/.test(installed.config?.releaseCommit) && typeof installed.manifest === 'string' &&
        installed.manifest.length > 0 && Array.isArray(installed.hooks ?? []), 'Unexpected previous core Helm release');
      execute('git', ['-C', repo, 'merge-base', '--is-ancestor', installed.config.releaseCommit, receipt.commit]);
      previousManifest = installed.manifest;
      previousHooks = installed.hooks ?? [];
      version = installed.version;
    }
    const liveResources = JSON.parse(kube('--namespace',namespace,'get',coreInventoryKinds,'-o','json')).items;
    const clusterIngresses = coreNeedsIngressInventory(expected.toString('utf8'), previousManifest)
      ? JSON.parse(kube('get','ingresses.networking.k8s.io','--all-namespaces','-o','json')).items : undefined;
    validateCoreOwnership({namespace, release, manifest:expected.toString('utf8'), previousManifest, previousHooks, liveResources, clusterIngresses});
    return version;
  }

  const stage = await mkdtemp(path.join(os.tmpdir(),'zasp-core-'));
  try {
    const chart = path.join(stage,'chart'), archive = path.join(stage,'chart.tar');
    await mkdir(chart);
    execute('git', ['-C', repo, 'archive', '--format=tar','--output='+archive, receipt.commit+':deploy/kubernetes/zasp-core']);
    execute('tar', ['-xf',archive,'-C',chart]);
    const approved = path.join(stage,'approved.yaml'), valuesFile = path.join(stage,'operator.yaml'), pins = path.join(stage,'pins.json');
    await writeFile(approved,expected,{mode:0o400});
    await writeFile(valuesFile,operatorValues,{mode:0o400});
    await writeFile(pins, JSON.stringify({images:published, releaseCommit:receipt.commit, installationID:target.installationID}), {mode:0o400});
    const values = ['--values', valuesFile, '--values', pins];
    const render = helm('template', release, chart, ...values);
    requireThat(sha256(Buffer.from(render)) === candidate.renderedSha256, 'Core Helm chart and values differ from signed render');
    checkCluster();
    const version = checkOwnership();
    const mode = version === null ? 'install' : 'upgrade';
    const flags = version === null ? [] : ['--reset-values'];
    const args = [mode, release, chart, ...flags, ...values, '--atomic','--wait','--timeout','20m'];
    const dry = JSON.parse(helm(...args,'--dry-run=server','--output','json'));
    requireThat(dry.name === release && dry.namespace === namespace && typeof dry.manifest === 'string' &&
      Array.isArray(dry.hooks ?? []) && (dry.hooks ?? []).length === 0, 'Unexpected core Helm plan or release hook');
    sameResources(expected.toString('utf8'),dry.manifest);

    // Helm's server dry run stops before workload admission. Ask the API server
    // to admit these same resources with the ownership metadata Helm adds on write.
    const items = releaseDocuments(dry.manifest);
    for (const {metadata} of items) {
      metadata.labels['app.kubernetes.io/managed-by'] = 'Helm';
      metadata.annotations = {...metadata.annotations, 'meta.helm.sh/release-name':release, 'meta.helm.sh/release-namespace':namespace};
    }
    run('kubectl', ['--context',target.context,'--namespace',namespace,'apply','--server-side','--dry-run=server',
      '--field-manager=helm','--force-conflicts','--filename','-','--output','name'], {
      env:commandEnv, stdio:'pipe', input:JSON.stringify({apiVersion:'v1',kind:'List',items}),
    });
    checkCluster();
    requireThat(checkOwnership() === version, 'Core Helm revision changed during preflight');
    requireThat(await currentMain({env}), 'Core candidate is no longer the latest tested main commit');
    run('helm', ['--kube-context',target.context,'--namespace',namespace,...args,'--post-renderer',postRenderer],
      {env:{...commandEnv, ZASP_APPROVED_RENDER:approved}});
    return {mode, commit:receipt.commit};
  } finally {
    await rm(stage, {recursive:true, force:true});
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    requireThat(process.argv.length === 2, 'Core CD accepts no target overrides');
    const {commit, mode} = await deployCore();
    const summary = `Helm ${mode} completed for ${release} in namespace ${namespace} at ${commit}.`;
    console.log(summary);
    if (process.env.GITHUB_STEP_SUMMARY) await appendFile(process.env.GITHUB_STEP_SUMMARY, summary+'\n');
  } catch (error) {
    console.error(error.constructor === Error && error.status === undefined ? error.message : 'Core deployment command failed; inspect private runner diagnostics.');
    process.exitCode = 1;
  }
}
