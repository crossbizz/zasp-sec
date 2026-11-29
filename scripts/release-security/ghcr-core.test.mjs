import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {test} from 'node:test';
import {fileURLToPath} from 'node:url';

const sha = 'a'.repeat(40);
const digest = 'sha256:' + 'b'.repeat(64);
const workerDigest = 'sha256:' + 'c'.repeat(64);

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(),'zasp-ghcr-test-'));
  t.after(() => rmSync(dir,{recursive:true,force:true}));
  const env = {
    ...process.env, PATH:dir + ':' + process.env.PATH, RUNNER_TEMP:dir, GH_TOKEN:'fixture',
    GITHUB_ACTOR:'fixture', GITHUB_REPOSITORY:'crossbizz/zasp-sec', GITHUB_REPOSITORY_OWNER:'crossbizz',
    GITHUB_REF:'refs/heads/main', GITHUB_SHA:sha, GITHUB_OUTPUT:join(dir,'outputs'),
    GITHUB_STEP_SUMMARY:join(dir,'summary'), TARGET_PLATFORM:'linux/amd64',
    ZASP_GHCR_WEB_DIGEST:digest, ZASP_GHCR_API_DIGEST:digest, ZASP_GHCR_WORKER_DIGEST:workerDigest,
  };
  return {
    env,
    write(name, text) { writeFileSync(join(dir,name),text); },
    read(name) { return readFileSync(join(dir,name),'utf8'); },
    stub(command, script) {
      writeFileSync(join(dir,command),'#!/usr/bin/env bash\nset -eu\n' + script,{mode:0o700});
    },
    run(script) {
      writeFileSync(env.GITHUB_OUTPUT,'');
      return spawnSync('bash',[fileURLToPath(new URL(script,import.meta.url))],{env,encoding:'utf8'});
    },
  };
}

test('core image publication builds only missing commit tags and rejects substituted labels or image indexes', t => {
  const f = fixture(t);
  f.write('builder-events','');
  f.stub('docker',[
    'if [[ $1 == login ]]; then cat >/dev/null; exit 0; fi',
    '[[ $1 == buildx ]]',
    'case "$2" in',
    '  create) [[ "$*" == "buildx create --driver docker-container" ]]',
    '    builder=private-$RANDOM; echo "$builder"; echo "create $builder" >> "$RUNNER_TEMP/builder-events" ;;',
    '  rm) [[ $# == 3 ]]; echo "rm $3" >> "$RUNNER_TEMP/builder-events"; [[ ${FAIL_CLEANUP:-0} == 0 ]] ;;',
    '  build) [[ $3 == --builder ]]; echo "build $4" >> "$RUNNER_TEMP/builder-events"',
    '    [[ ${FAIL_BUILD:-0} == 0 ]] || exit 37; echo "$*" >> "$RUNNER_TEMP/builds"',
    '    while [[ $1 != --tag ]]; do shift; done',
    '    touch "$RUNNER_TEMP/${2##*/}" ;;',
    '  *) exit 1 ;;',
    'esac',
  ].join('\n'));
  f.stub('skopeo',[
    'if [[ $1 == manifest-digest ]]; then echo "$ZASP_GHCR_WEB_DIGEST"; exit 0; fi',
    'case " $* " in',
    '  *" --raw "*)',
    '    ref=${!#}; if [[ ! -e "$RUNNER_TEMP/${ref##*/}" ]]; then',
    '      case "$ref" in */zasp-sec:*) echo "$WEB_INSPECT_ERROR" >&2 ;; *) echo "manifest unknown" >&2 ;; esac',
    '      exit 1',
    '    fi',
    '    cat "$RUNNER_TEMP/manifest" ;;',
    '  *" --config "*) cat "$RUNNER_TEMP/config" ;;',
    '  *) exit 1 ;;',
    'esac',
  ].join('\n'));
  const config = {os:'linux',architecture:'amd64',config:{Labels:{
    'org.opencontainers.image.source':'https://github.com/crossbizz/zasp-sec',
    'org.opencontainers.image.revision':sha,
  }}};
  f.write('manifest',JSON.stringify({schemaVersion:2,layers:[],config:{digest}}));
  f.write('config',JSON.stringify(config));
  f.stub('curl',[
    '[[ "${!#}" == "https://api.github.com/users/crossbizz/packages/container/zasp-sec" ]]',
    'echo "$PACKAGE_STATUS"',
  ].join('\n'));
  function publish() { return f.run('./publish-core-images.sh'); }
  f.env.WEB_INSPECT_ERROR = 'unauthorized: denied';
  for (const status of ['200','403','503']) {
    f.env.PACKAGE_STATUS = status;
    assert.notEqual(publish().status,0);
  }
  f.env.PACKAGE_STATUS = '404';
  f.env.WEB_INSPECT_ERROR = 'connection refused';
  assert.notEqual(publish().status,0);
  f.env.WEB_INSPECT_ERROR = 'unauthorized: denied';
  assert.equal(f.read('builder-events'),'');
  function verifyBuilders(count) {
    const events = f.read('builder-events').trim().split('\n');
    assert.equal(events.length,3*count);
    for (let i=0; i<events.length; i+=3) {
      const id = /^create (private-\d+)$/.exec(events[i])?.[1];
      assert.ok(id,events[i]);
      assert.deepEqual(events.slice(i+1,i+3),['build '+id,'rm '+id]);
    }
    f.write('builder-events','');
  }
  f.env.FAIL_BUILD = '1';
  assert.equal(publish().status,37);
  verifyBuilders(1);
  delete f.env.FAIL_BUILD;
  f.env.FAIL_CLEANUP = '1';
  assert.notEqual(publish().status,0);
  verifyBuilders(1);
  assert.equal(f.read('outputs'),'');
  delete f.env.FAIL_CLEANUP;
  // The failing cleanup happened after a registry push. Reset the simulated
  // registry so the next case exercises both missing tags independently.
  rmSync(join(f.env.RUNNER_TEMP,'zasp-sec:' + sha));
  f.write('builds','');
  const first = publish();
  assert.equal(first.status,0,first.stderr);
  verifyBuilders(2);
  const builds = f.read('builds').trim().split('\n');
  assert.equal(builds.length,2);
  for (const [i,role] of ['web','api'].entries()) {
    const repo = 'ghcr.io/crossbizz/zasp-sec' + (role === 'web' ? '' : '-' + role);
    for (const arg of ['--platform linux/amd64','--provenance=false','--sbom=false','VERSION=' + sha,
      '--file deploy/production/' + role + '.Dockerfile','--tag ' + repo + ':' + sha + ' --push']) {
      assert.ok(builds[i].includes(arg),arg);
    }
  }
  const retry = publish();
  assert.equal(retry.status,0,retry.stderr);
  assert.equal(f.read('builder-events'),'');
  assert.equal(f.read('outputs'),['web','api'].map(role => role+'='+digest+'\n').join(''));
  config.config.Labels['org.opencontainers.image.revision'] = 'c'.repeat(40);
  f.write('config',JSON.stringify(config));
  assert.notEqual(publish().status,0);
  config.config.Labels['org.opencontainers.image.revision'] = sha;
  f.write('config',JSON.stringify(config));
  f.write('manifest',JSON.stringify({schemaVersion:2,manifests:[{digest}]}));
  assert.notEqual(publish().status,0);
  assert.deepEqual(f.read('builds').trim().split('\n'),builds);
});

function retentionFixture(t) {
  const f = fixture(t);
  f.stub('gh',[
    'case "$*" in',
    '  *"/git/ref/heads/main"*) [[ -n "$MAIN_SHA" ]] || exit 1; echo "$MAIN_SHA" ;;',
    '  *"/versions?per_page=100"*) path=${!#}; package=${path%/versions*}; cat "$RUNNER_TEMP/${package##*/}" ;;',
    '  *) exit 1 ;;',
    'esac',
  ].join('\n'));
  f.env.MAIN_SHA = sha;
  const versions = Array.from({length:6},(_,id) => ({
    id, name:'sha256:'+String(id).repeat(64),created_at:'2026-01-01T00:00:00Z',metadata:{container:{tags:[]}},
  }));
  Object.assign(versions[1],{name:digest,metadata:{container:{tags:[sha]}}});
  function pages(pkg,entries) {
    f.write(pkg,JSON.stringify([entries.slice(0,2),entries.slice(2)]));
  }
  for (const name of ['zasp-sec','zasp-sec-api']) pages(name,versions);
  const workerVersions = versions.map(v => v.name === digest ? {...v,name:workerDigest} : v);
  pages('zasp-sec-site-worker',workerVersions);
  function eligibility(expected) {
    const run = f.run('./check-core-retention.sh');
    assert.equal(run.status,0,run.stderr);
    assert.equal(f.read('outputs'),'eligible='+expected+'\n');
  }
  return {f,versions,workerVersions,pages,eligibility};
}

test('retention permits only the current deployment with commit-tagged digests in the newest five', t => {
  const {f,versions,pages,eligibility} = retentionFixture(t);
  eligibility(true);
  pages('zasp-sec-api',[...versions,{...versions[5],id:6}]);
  eligibility(false);
  pages('zasp-sec-api',[]);
  assert.notEqual(f.run('./check-core-retention.sh').status,0);
  f.env.MAIN_SHA = 'f'.repeat(40);
  eligibility(false);
  f.env.MAIN_SHA = '';
  assert.notEqual(f.run('./check-core-retention.sh').status,0);
  assert.equal(f.read('outputs'),'');
});

test('cleanup defers all three packages when the deployed site worker is sixth newest', t => {
  const {f,workerVersions,pages,eligibility} = retentionFixture(t);
  eligibility(true);
  pages('zasp-sec-site-worker',[...workerVersions,{...workerVersions[5],id:6}]);
  eligibility(false);
  assert.match(f.read('summary'),/zasp-sec-site-worker digest falls outside its newest five/);
});

test('cleanup fails closed when the deployed worker digest lacks the commit tag', t => {
  const {f,workerVersions,pages} = retentionFixture(t);
  pages('zasp-sec-site-worker',workerVersions.map(v =>
    v.name === workerDigest ? {...v,metadata:{container:{tags:['another-commit']}}} : v));
  const run = f.run('./check-core-retention.sh');
  assert.notEqual(run.status,0);
  assert.match(run.stderr,/Could not verify deployed package version/);
  assert.equal(f.read('outputs'),'');
});
