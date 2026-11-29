import assert from 'node:assert/strict';
import test from 'node:test';
import {deployPrivate} from './private-deploy.mjs';

const source = 'crossbizz/zasp-sec';
const target = 'crossbizz/zasp-deploy';
const actions = 'https://api.github.com/repos/' + target + '/actions';
const path = '.github/workflows/deploy.yml';
const runID = 612;
const workflowID = 82;
const runURL = actions + '/runs/' + runID;
const jobsURL = runURL + '/attempts/1/jobs?per_page=100';
const workflowURL = actions + '/workflows/deploy.yml';
const dispatchURL = workflowURL + '/dispatches';
const sha = 'a'.repeat(40);
const digests = ['b','c','d'].map(value => 'sha256:' + value.repeat(64));
const env = {
  GITHUB_EVENT_NAME:'push', GITHUB_REPOSITORY:source, GITHUB_REF:'refs/heads/main',
  GITHUB_WORKFLOW_REF:source + '/.github/workflows/production-cd.yml@refs/heads/main',
  GITHUB_SHA:sha, GITHUB_RUN_ID:'174', GITHUB_RUN_ATTEMPT:'2',
  ZASP_DEPLOY_DISPATCH_TOKEN:'fixture-token',
  ZASP_GHCR_WEB_DIGEST:digests[0], ZASP_GHCR_API_DIGEST:digests[1], ZASP_GHCR_WORKER_DIGEST:digests[2],
};
const workflow = {id:workflowID, path, state:'active'};
const dispatch = {workflow_run_id:runID, run_url:runURL, html_url:'https://github.com/' + target + '/actions/runs/' + runID};
const run = {
  id:runID, workflow_id:workflowID, run_attempt:1, path, event:'workflow_dispatch',
  head_branch:'main', head_sha:'e'.repeat(40),
  repository:{full_name:target, private:true}, head_repository:{full_name:target, private:true},
  display_title:'Deploy ' + sha + ' (174-2)', status:'completed', conclusion:'success',
};
const jobs = ['promotion','upgrade'].map((name, index) => ({
  name, id:index + 1, run_id:runID, run_attempt:1, status:'completed', conclusion:'success',
  steps:name === 'upgrade' ? [{name:'Verify the live rollout against all three published image digests',status:'completed',conclusion:'success'}] : [],
}));

function harness(options = {}) {
  const requests = [];
  let now = 0;
  let reads = 0;
  async function request(url, init = {}) {
    const method = init.method ?? 'GET';
    url = String(url);
    requests.push({url, method, init});
    if (url === workflowURL && method === 'GET') return Response.json(workflow);
    if (url === dispatchURL && method === 'POST') {
      return options.respondToDispatch ? options.respondToDispatch() : Response.json(dispatch);
    }
    if (url === runURL && method === 'GET') {
      ++reads;
      return Response.json({...run, ...options.run, ...options.pollRun?.(reads)});
    }
    if (url === jobsURL && method === 'GET') {
      const current = options.jobs ?? jobs;
      return Response.json({total_count:options.totalCount ?? current.length, jobs:current});
    }
    assert.fail('Unexpected request: ' + method + ' ' + url);
  }
  return {
    requests,
    deploy:() => deployPrivate({
      env:{...env,...options.env}, request, now:() => now, sleep:async ms => { now += ms; },
      timeoutMs:options.timeoutMs ?? 25, pollMs:options.pollMs ?? 5, log:() => {},
    }),
  };
}

test('dispatches one private run with the exact published images and waits for its completed Helm jobs', async () => {
  const h = harness({pollRun:index => index === 1 ? {status:'in_progress',conclusion:null} : {}});
  assert.equal(await h.deploy(),runID);
  assert.deepEqual(h.requests.map(({url}) => url),[workflowURL,dispatchURL,runURL,runURL,jobsURL]);
  const post = h.requests[1];
  assert.equal(post.method,'POST');
  assert.deepEqual(JSON.parse(post.init.body),{
    ref:'main', inputs:{
      source_sha:sha, web_digest:digests[0], api_digest:digests[1], worker_digest:digests[2], handoff_id:'174-2',
    },
  });
  for (const {init} of h.requests) {
    const headers = new Headers(init.headers);
    assert.equal(headers.get('authorization'),'Bearer ' + env.ZASP_DEPLOY_DISPATCH_TOKEN);
    assert.equal(headers.get('x-github-api-version'),'2026-03-10');
  }
});

test('incomplete manifests or an untrusted public caller cannot dispatch', async () => {
  for (const change of [
    {GITHUB_EVENT_NAME:'pull_request'}, {GITHUB_REPOSITORY:'other/zasp-sec'},
    {GITHUB_REF:'refs/heads/topic'}, {GITHUB_WORKFLOW_REF:source + '/.github/workflows/other.yml@refs/heads/main'},
    {GITHUB_SHA:'main'}, {GITHUB_RUN_ATTEMPT:'0'}, {ZASP_GHCR_API_DIGEST:'latest'},
    {ZASP_GHCR_WEB_DIGEST:''}, {ZASP_DEPLOY_DISPATCH_TOKEN:''},
    {ZASP_GHCR_WORKER_DIGEST:undefined}, {ZASP_GHCR_WORKER_DIGEST:'latest'},
    {ZASP_GHCR_WORKER_DIGEST:digests[0]}, {ZASP_GHCR_WORKER_DIGEST:digests[1]}, {ZASP_GHCR_API_DIGEST:digests[0]},
  ]) {
    const h = harness({env:change});
    await assert.rejects(h.deploy());
    assert.equal(h.requests.length,0);
  }
});

test('an ambiguous dispatch or missing run ID fails without a second POST or polling other runs', async () => {
  for (const respondToDispatch of [
    () => { throw new Error('Connection interrupted after sending'); },
    () => new Response(null, {status:204}),
    () => Response.json({message:'Unavailable'}, {status:503}),
    () => Response.json({...dispatch, workflow_run_id:undefined}),
    () => Response.json({...dispatch, run_url:runURL + '9'}),
  ]) {
    const h = harness({respondToDispatch});
    await assert.rejects(h.deploy());
    assert.deepEqual(h.requests.map(({url}) => url),[workflowURL,dispatchURL]);
  }
});

test('rejects a different repository, workflow, attempt, branch, or candidate for the returned run ID', async () => {
  for (const changes of [
    {id:runID+1}, {workflow_id:workflowID+1}, {run_attempt:2}, {path:'.github/workflows/build.yml'},
    {event:'push'}, {head_branch:'feature'}, {repository:{full_name:'other/zasp-deploy', private:true}},
    {repository:{full_name:target, private:false}}, {head_repository:{full_name:'other/zasp-deploy'}},
    {display_title:'Deploy ' + 'f'.repeat(40) + ' (174-2)'},
    {display_title:'Deploy ' + sha + ' (174-1)'}, {conclusion:'failure'},
  ]) {
    const h = harness({run:changes});
    await assert.rejects(h.deploy(), undefined, JSON.stringify(changes));
    assert.deepEqual(h.requests.map(({url}) => url),[workflowURL,dispatchURL,runURL]);
  }
});

test('waits on the dispatched ID when the first running receipt has provisional metadata', async () => {
  const h = harness({pollRun:read => {
    if (read === 1) return {status:'queued', conclusion:null, display_title:'deploy.yml', head_repository:null};
    if (read === 2) return {status:'in_progress', conclusion:null, head_sha:'', display_title:undefined};
    return {};
  }});
  assert.equal(await h.deploy(),runID);
  assert.deepEqual(h.requests.map(({url}) => url),[workflowURL,dispatchURL,runURL,runURL,runURL,jobsURL]);
});

test('only incomplete initial metadata can settle; explicit identity conflicts fail immediately', async () => {
  for (const [field, change] of [
    ['id',{id:runID+1}], ['workflow_id',{workflow_id:workflowID+1}],
    ['run_attempt',{run_attempt:2}], ['event',{event:'push'}], ['path',{path:'other.yml'}],
    ['head_branch',{head_branch:'topic'}], ['head_sha',{head_sha:'bad'}],
    ['repository.private',{repository:{full_name:target,private:false}}],
    ['head_repository.full_name',{head_repository:{full_name:'other/repo'}}],
    ['display_title',{display_title:'Deploy ' + sha + ' (175-1)'}],
  ]) {
    const h = harness({run:{status:'queued',conclusion:null,display_title:'deploy.yml',...change}});
    await assert.rejects(h.deploy(), error => error.message.includes(field));
    assert.deepEqual(h.requests.map(({url}) => url),[workflowURL,dispatchURL,runURL]);
  }
});

test('rejects an incomplete completed receipt and bounds the time for a queued receipt to settle', async () => {
  for (const status of ['completed','queued']) {
    const h = harness({run:{status, conclusion:status==='queued' ? null : 'success', head_repository:null},
      timeoutMs:100_000,pollMs:30_000});
    await assert.rejects(h.deploy(), /head_repository\.full_name.*missing/);
    const polls = h.requests.filter(r => r.url === runURL).length;
    assert.ok(status === 'completed' ? polls === 1 : polls > 1 && polls <= 20);
    assert.equal(h.requests.filter(r => r.url === jobsURL).length,0);
  }
});

test('rejects identity changes after a matching live receipt', async () => {
  for (const [field, change] of [
    ['head_sha',{head_sha:'f'.repeat(40)}],
    ['display_title',{display_title:'deploy.yml', status:'queued',conclusion:null}],
  ]) {
    const h = harness({pollRun:read => read === 1 ? {status:'in_progress',conclusion:null} : change});
    await assert.rejects(h.deploy(), error => error.message.includes(field));
    assert.deepEqual(h.requests.map(({url}) => url),[workflowURL,dispatchURL,runURL,runURL]);
  }
});

test('an overall success still requires a completed promotion and Helm upgrade for the dispatch attempt', async () => {
  for (const current of [
    jobs.slice(0,1), jobs.slice(1), [...jobs,jobs[1]],
    [{...jobs[0],conclusion:'skipped'},jobs[1]],
    [jobs[0],{...jobs[1],conclusion:'skipped'}],
    [jobs[0],{...jobs[1],conclusion:'failure'}],
    [jobs[0],{...jobs[1],status:'in_progress',conclusion:null}],
    [jobs[0],{...jobs[1],run_id:runID+1}],
    [jobs[0],{...jobs[1],run_attempt:2}],
    [jobs[0],{...jobs[1],run_attempt:null}],
  ]) {
    const h = harness({jobs:current});
    await assert.rejects(h.deploy());
    assert.equal(h.requests.at(-1).url,jobsURL);
  }
  const incompletePage = harness({totalCount:jobs.length+1});
  await assert.rejects(incompletePage.deploy());
  assert.equal(incompletePage.requests.at(-1).url,jobsURL);
});

test('retention requires successful live image verification in the exact private upgrade job', async () => {
  const [check] = jobs[1].steps;
  for (const steps of [undefined, [], [check,check], [{...check,name:'Verify the live rollout and all three image pins'}],
    [{...check,conclusion:'skipped'}],
    [{...check,conclusion:'failure'}], [{...check,status:'in_progress'}], [{...check,name:'Check runner access'}]]) {
    const h = harness({jobs:[jobs[0],{...jobs[1],steps}]});
    await assert.rejects(h.deploy(), /did not verify the live/);
  }
});

test('times out while a private job is waiting and never reports the Helm jobs as successful', async () => {
  const h = harness({run:{status:'waiting',conclusion:null}});
  await assert.rejects(h.deploy(),/timed out|timeout|deadline/i);
  assert.ok(h.requests.filter(({url}) => url === runURL).length > 1);
  assert.equal(h.requests.filter(({url}) => url === jobsURL).length,0);
  assert.equal(h.requests.filter(({method}) => method === 'POST').length,1);
});
