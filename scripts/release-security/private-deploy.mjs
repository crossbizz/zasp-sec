import {setTimeout as delay} from 'node:timers/promises';
import {pathToFileURL} from 'node:url';

const source = 'crossbizz/zasp-sec';
const target = 'crossbizz/zasp-deploy';
const api = 'https://api.github.com/repos/' + target;
const workflow = '.github/workflows/deploy.yml';
const commit = /^[0-9a-f]{40}$/;
const digest = /^sha256:[0-9a-f]{64}$/;
const handoffTitle = /^Deploy [0-9a-f]{40} \(\d+-\d+\)$/;
const activeStatuses = new Set(['requested','queued','pending','waiting','in_progress']);

function pendingRunFields(run, id, workflowId, title, verifiedSha) {
  if (run?.id !== id) throw new Error('Private deployment run id differs from the dispatch response.');
  const fields = [
    ['workflow_id',run.workflow_id,workflowId],
    ['run_attempt',run.run_attempt,1],
    ['path',run.path,workflow],
    ['event',run.event,'workflow_dispatch'],
    ['head_branch',run.head_branch,'main'],
    ['head_sha',run.head_sha,verifiedSha ?? commit],
    ['repository.full_name',run.repository?.full_name,target],
    ['repository.private',run.repository?.private,true],
    ['head_repository.full_name',run.head_repository?.full_name,target],
    ['display_title',run.display_title,title],
  ];
  const pending = [];
  for (const [name,value,expected] of fields) {
    const matches = expected instanceof RegExp
      ? typeof value === 'string' && expected.test(value)
      : value === expected;
    if (value === null || value === undefined || value === '') {
      pending.push(name + ' missing');
    } else if (name === 'display_title' && typeof value === 'string' && !handoffTitle.test(value)) {
      pending.push(name + ' provisional');
    } else if (!matches) {
      throw new Error('Private deployment run identity mismatch in ' + name + '.');
    }
  }
  return pending;
}

export async function deployPrivate({
  env = process.env, request = fetch, now = Date.now, sleep = delay,
  timeoutMs = 180 * 60_000, pollMs = 30_000, log = console.log,
} = {}) {
  if (env.GITHUB_REPOSITORY !== source || env.GITHUB_REF !== 'refs/heads/main' ||
      env.GITHUB_WORKFLOW_REF !== source + '/.github/workflows/production-cd.yml@refs/heads/main' ||
      !['push','workflow_dispatch'].includes(env.GITHUB_EVENT_NAME) || !commit.test(env.GITHUB_SHA) ||
      !/^[1-9]\d*$/.test(env.GITHUB_RUN_ID) || !/^[1-9]\d*$/.test(env.GITHUB_RUN_ATTEMPT)) {
    throw new Error('Private deployment requires a production CD run on main.');
  }
  if (!env.ZASP_DEPLOY_DISPATCH_TOKEN) throw new Error('Configure ZASP_DEPLOY_DISPATCH_TOKEN in production-handoff.');
  const inputs = {
    source_sha:env.GITHUB_SHA, web_digest:env.ZASP_GHCR_WEB_DIGEST, api_digest:env.ZASP_GHCR_API_DIGEST,
    worker_digest:env.ZASP_GHCR_WORKER_DIGEST, handoff_id:env.GITHUB_RUN_ID + '-' + env.GITHUB_RUN_ATTEMPT,
  };
  const imageDigests = [inputs.web_digest, inputs.api_digest, inputs.worker_digest];
  if (!imageDigests.every(value => digest.test(value)) || new Set(imageDigests).size !== imageDigests.length) {
    throw new Error('Private deployment requires distinct published web, API and worker manifest digests.');
  }
  const deadline = now() + timeoutMs;
  const headers = {
    Accept:'application/vnd.github+json', Authorization:'Bearer ' + env.ZASP_DEPLOY_DISPATCH_TOKEN,
    'X-GitHub-Api-Version':'2026-03-10',
  };
  async function github(path, body) {
    const method = body ? 'POST' : 'GET';
    for (let attempt = 1; ; attempt++) {
      if (now() >= deadline) throw new Error('Timed out waiting for the private Helm deployment.');
      const response = await request(api + path,{
        method, headers:body ? {...headers,'Content-Type':'application/json'} : headers,
        body:body ? JSON.stringify(body) : undefined, redirect:'error', signal:AbortSignal.timeout(30_000),
      });
      if (response.status === 200) return response.json();
      // A failed acknowledgement can still mean the POST created a private run.
      // Retry only reads, including brief propagation delays after dispatch.
      if (method === 'GET' && attempt < 4 && [404,429,500,502,503,504].includes(response.status)) {
        const retryAfter = Number(response.headers.get('retry-after'));
        const waitMs = Math.max(2000, Math.min(retryAfter * 1000 || 2000 * attempt,60_000));
        await sleep(Math.min(waitMs,Math.max(0,deadline-now())));
        continue;
      }
      throw new Error('GitHub ' + method + ' ' + path + ' returned HTTP ' + response.status + '.');
    }
  }
  const definition = await github('/actions/workflows/deploy.yml');
  if (!Number.isSafeInteger(definition.id) || definition.id < 1 || definition.path !== workflow || definition.state !== 'active') {
    throw new Error('Could not verify the private deployment workflow.');
  }
  const result = await github('/actions/workflows/deploy.yml/dispatches',{ref:'main',inputs});
  const id = result.workflow_run_id;
  const runPath = '/actions/runs/' + id;
  const url = 'https://github.com/' + target + runPath;
  if (!Number.isSafeInteger(id) || id < 1 || result.run_url !== api + runPath || result.html_url !== url) {
    throw new Error('The dispatch response did not identify the exact private workflow run.');
  }
  log('Waiting for the private deployment at ' + url);
  const title = 'Deploy ' + inputs.source_sha + ' (' + inputs.handoff_id + ')';
  const settleBy = Math.min(deadline,now() + 60_000);
  let verifiedSha;
  for (;;) {
    const run = await github(runPath);
    const pending = pendingRunFields(run,id,definition.id,title,verifiedSha);
    if (pending.length) {
      // GitHub can return the run before populating its custom name and repository metadata.
      // Only its initial, active snapshot can settle; the terminal receipt must match in full.
      if (verifiedSha || !activeStatuses.has(run.status) || run.conclusion != null || now() >= settleBy) {
        throw new Error('Incomplete private deployment run identity: ' + pending.join(', ') + '.');
      }
      await sleep(Math.min(pollMs,5_000,Math.max(0,settleBy - now())));
      continue;
    }
    verifiedSha = run.head_sha;
    if (run.status === 'completed') {
      if (run.conclusion !== 'success') throw new Error('Private deployment concluded ' + run.conclusion + '.');
      break;
    }
    await sleep(Math.min(pollMs,Math.max(0,deadline-now())));
  }
  // A skipped private job can still produce a successful workflow conclusion.
  const {jobs, total_count:count} = await github(runPath + '/attempts/1/jobs?per_page=100');
  if (!Array.isArray(jobs) || count !== jobs.length || !['promotion','upgrade'].every(name => {
    const matches = jobs.filter(job => job.name === name);
    return matches.length === 1 && matches[0].run_id === id && matches[0].run_attempt === 1 &&
      matches[0].status === 'completed' && matches[0].conclusion === 'success';
  })) {
    throw new Error('The private run did not complete both signed promotion and Helm upgrade successfully.');
  }
  const upgrade = jobs.find(job => job.name === 'upgrade');
  const verification = upgrade.steps?.filter(step => step.name === 'Verify the live rollout against all three published image digests');
  if (verification?.length !== 1 || verification[0].status !== 'completed' || verification[0].conclusion !== 'success') {
    throw new Error('The private upgrade did not verify the live web, API and worker images.');
  }
  log('Verified private Helm deployment for ' + inputs.source_sha + ' at ' + url);
  return id;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    await deployPrivate();
  } catch (error) {
    console.error(error.message);
    process.exitCode = 1;
  }
}
