import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {load} from 'js-yaml';
const workflowFile=new URL('../.github/workflows/runnable-ui-acceptance.yml',import.meta.url);
const packageFile=new URL('../package.json',import.meta.url);
const parsedVerifyRun=()=>load(fs.readFileSync(workflowFile,'utf8')).jobs.verify.steps.find(step=>step.name==='Verify runnable UI').run;
import {verifyFailureAnnotation} from './annotate-verify-failure.mjs';
const generic='::error title=npm verify failed::npm run verify failed; phase unavailable.';
const header=phase=>`> zasp-agent-security-console@0.1.0 ${phase}\n> synthetic command\n`;
test('latest exact failing phase annotation excludes all raw secret bytes',()=>{const raw=Buffer.from(header('dependencies:check')+'CANARY_secret ::error%0Aevil\n'+header('lint')+'credential=CANARY_secret\n');assert.equal(verifyFailureAnnotation(raw),'::error title=npm verify failed::npm run verify failed; latest observed phase: lint.');assert.doesNotMatch(verifyFailureAnnotation(raw),/CANARY|credential|evil/);});
test('missing, unknown, forged package and annotation-injection headers fall back safely',()=>{for(const raw of ['', 'CANARY_secret',header('unknown'),header('lint')+header('unknown'),header('lint')+'> zasp-agent-security-console@0.1.0 '+ 'x'.repeat(5000),'> fake@0.1.0 lint\n','> zasp-agent-security-console@0.1.0 lint%0A::error\n'])assert.equal(verifyFailureAnnotation(Buffer.from(raw)),generic);});
test('bounded read supports actual tail, rejects symlinks and never prints file errors',()=>{const dir=fs.mkdtempSync(path.join(os.tmpdir(),'verify-phase-'));try{const file=path.join(dir,'log');fs.writeFileSync(file,'x'.repeat(300000)+'\n'+header('build')+'CANARY_secret\n');for(const target of [file,path.join(dir,'missing'),path.join(dir,'link')]){if(target.endsWith('link'))fs.symlinkSync(file,target);const r=spawnSync(process.execPath,[new URL('./annotate-verify-failure.mjs',import.meta.url).pathname,target],{encoding:'utf8',timeout:3000,maxBuffer:4096});assert.equal(r.status,0);assert.equal(r.stderr,'');assert.equal(r.stdout.trim(),target===file?'::error title=npm verify failed::npm run verify failed; latest observed phase: build.':generic);assert.doesNotMatch(r.stdout,/CANARY|ENOENT|verify-phase-/);} }finally{fs.rmSync(dir,{recursive:true,force:true});}});
test('candidate shell keeps actual failing subprocess status and fail-fast chain',()=>{const dir=fs.mkdtempSync(path.join(os.tmpdir(),'verify-shell-'));try{const npm=path.join(dir,'npm');fs.writeFileSync(npm,"#!/bin/bash\nprintf '> zasp-agent-security-console@0.1.0 dependencies:check\\n'\n/bin/bash -c 'printf \"> zasp-agent-security-console@0.1.0 health:contract:test\\nCANARY_secret\\n\"; exit 37' && printf 'UNREACHED_LATER_PHASE\\n'\n",{mode:0o700});const shell=parsedVerifyRun().replace('node scripts/annotate-verify-failure.mjs',`${JSON.stringify(process.execPath)} ${JSON.stringify(new URL('./annotate-verify-failure.mjs',import.meta.url).pathname)}`);const r=spawnSync('/bin/bash',['--noprofile','--norc','-e','-o','pipefail','-c',shell],{env:{PATH:dir+':/usr/bin:/bin',RUNNER_TEMP:dir},encoding:'utf8',timeout:5000,maxBuffer:4096});assert.equal(r.status,37);assert.doesNotMatch(r.stdout,/UNREACHED_LATER_PHASE/);assert.match(r.stdout,/::error title=npm verify failed::npm run verify failed; latest observed phase: health:contract:test\./);assert.equal((shell.match(/npm run verify/g)||[]).length,1);assert.match(shell,/task_verify_status=\$\{PIPESTATUS\[0\]\}/);assert.equal(r.stderr,'');}finally{fs.rmSync(dir,{recursive:true,force:true});}});

test('diagnostic failure and success cannot replace verifier exit status',()=>{const dir=fs.mkdtempSync(path.join(os.tmpdir(),'verify-status-'));try{const npm=path.join(dir,'npm');const block=parsedVerifyRun().replace('node scripts/annotate-verify-failure.mjs', 'false');for(const code of [0,29]){fs.writeFileSync(npm,`#!/bin/bash\nprintf '> zasp-agent-security-console@0.1.0 lint\n'\nexit ${code}\n`,{mode:0o700});const r=spawnSync('/bin/bash',['--noprofile','--norc','-e','-o','pipefail','-c',block],{env:{PATH:dir+':/usr/bin:/bin',RUNNER_TEMP:dir},encoding:'utf8',timeout:5000,maxBuffer:4096});assert.equal(r.status,code);if(code===0)assert.doesNotMatch(r.stdout,/::error/);else assert.match(r.stdout,/::error title=npm verify failed::Verification failed; phase unavailable\./);}}finally{fs.rmSync(dir,{recursive:true,force:true});}});


test('portable workflow binds exact original chain and phase roster',()=>{const run=parsedVerifyRun(),pkg=JSON.parse(fs.readFileSync(packageFile,'utf8'));assert.equal(pkg.name,'zasp-agent-security-console');assert.equal(pkg.version,'0.1.0');assert.equal(pkg.scripts.verify,"npm run dependencies:check && npm run health:contract:test && npm run openapi:test && npm run openapi:lint && npm run openapi:check && npm run ui-api:test && npm run ui-api:check && npm run raw-fetch:test && npm run saas:tenancy:test && npm run graph:neo4j:test && npm run db:tenant-rls:test && npm test && npm run typecheck && npm run lint && npm run production:imports:test && npm run production:imports:source && npm run staging:gate:test && npm run production:release:test && npm run build && npm run production:imports:compiled && npm run implementation:status:check");const phases=pkg.scripts.verify.split(' && ').map(command=>command.startsWith('npm run ')?command.slice(8):'test');assert.equal(phases.length,21);const helper=fs.readFileSync(new URL('./annotate-verify-failure.mjs',import.meta.url),'utf8');assert.deepEqual(JSON.parse(helper.match(/Object.freeze\((\[.*\])\)/)[1]),phases);assert.equal((run.match(/npm run verify/g)||[]).length,1);assert.match(run,/set \+e\nnpm run verify 2>&1 \| tee "\$task_verify_log"\ntask_verify_status=\$\{PIPESTATUS\[0\]\}\nset -e/);});

test('actual parsed workflow equals both exact TypeScript contract expectations',()=>{const actual=parsedVerifyRun();for(const name of ['runnable-ui-workflow.test.ts','dependency-lock-contract.test.ts']){const source=fs.readFileSync(new URL('../app/quality/'+name,import.meta.url),'utf8');const match=/const verifyDiagnosticRun = ("[^\n]*");/.exec(source);assert.ok(match);const expected=JSON.parse(match[1]);assert.equal(actual,expected);assert.throws(()=>assert.equal(actual+'\n',expected));}});

const releaseName='API build dependency stage resolves its copied local health module';
const releasePrefix='::error title=npm verify failed::npm run verify failed; latest observed phase: production:release:test.';
test('release diagnostics identify exact TAP and spec failures without raw child detail',()=>{
 for(const row of [`not ok 12 - ${releaseName}`,`✖ ${releaseName} (123.456ms)`]){
 const result=verifyFailureAnnotation(Buffer.from(header('production:release:test')+row+'\nCANARY_SECRET assertion stack\n# tests 285\n# pass 284\n# fail 1\n# cancelled 0\n# skipped 0\n# todo 0\n'));
 assert.equal(result,releasePrefix+` Observed failed tests: ${releaseName}. Observed summary: tests=285, pass=284, fail=1, cancelled=0, skipped=0, todo=0.`);assert.doesNotMatch(result,/CANARY|assertion|stack/);
 }
});
test('release diagnostics reset phase and refuse arbitrary names or counter text',()=>{
 assert.equal(verifyFailureAnnotation(Buffer.from(header('test')+`not ok 1 - ${releaseName}\n`+header('production:release:test'))),releasePrefix+' Observed failed tests: unavailable. Observed summary: unavailable.');
 for(const name of ['CANARY_SECRET',releaseName+'%0A::error',releaseName+' extra'])assert.equal(verifyFailureAnnotation(Buffer.from(header('production:release:test')+'not ok 1 - '+name+'\n# tests 1\n# pass 0\n# fail 1000001\n# cancelled 0\n# skipped 0\n# todo 0\n')),releasePrefix+' Observed failed tests: unavailable. Observed summary: unavailable.');
 assert.equal(verifyFailureAnnotation(Buffer.from(header('production:release:test')+`not ok 1 - ${releaseName}\n`+header('lint'))),'::error title=npm verify failed::npm run verify failed; latest observed phase: lint.');
 for(const count of ['01','-1','1e3','NaN','2 CANARY_SECRET','999999999999999999999'])assert.match(verifyFailureAnnotation(Buffer.from(header('production:release:test')+'# tests '+count+'\n')),/Observed summary: unavailable\.$/);
});
test('release diagnostics bound names, deduplicate, and require complete coherent summary',()=>{
 const src=fs.readFileSync(new URL('./annotate-verify-failure.mjs',import.meta.url),'utf8');const names=JSON.parse(src.match(/const RELEASE_TEST_NAMES = (\[[^\n]*\]);/)[1]);assert.ok(names.length>100);const rows=names.slice(0,8).map((name,i)=>`not ok ${i+1} - ${name}\n`).join('');const result=verifyFailureAnnotation(Buffer.from(header('production:release:test')+rows+rows));assert.ok(Buffer.byteLength(result)<=4096);for(const n of names.slice(0,4))assert.ok(result.includes(n));for(const n of names.slice(4,8))assert.ok(!result.includes(n));
 for(const summary of ['# tests 285\n# pass 284\n# fail 1\n','# tests 2\n# pass 2\n# fail 1\n# cancelled 0\n# skipped 0\n# todo 0\n','# tests 1\n# tests 2\n# pass 0\n# fail 1\n# cancelled 0\n# skipped 0\n# todo 0\n'])assert.match(verifyFailureAnnotation(Buffer.from(header('production:release:test')+summary)),/Observed summary: unavailable\.$/);
});

const healthPrefix = '::error title=npm verify failed::npm run verify failed; latest observed phase: health:contract:test.';
const goPackage = 'github.com/zasp-ai/zasp-sec/services/';
const goTest = 'TestComponentConstructionAndValidation';
const healthFile = 'services/health/aggregate_test.go';
function sourceLine(file, marker) {
 const lines = fs.readFileSync(new URL('../' + file, import.meta.url), 'utf8').split('\n');
 const index = lines.findIndex(line => line.includes(marker));
 assert.ok(index >= 0, marker);
 return index + 1;
}

test('health diagnostics resolve a failed subtest to a tracked test and assertion without its input', () => {
 const location = sourceLine(healthFile, 't.Fatalf("NewComponent returned error');
 const raw = Buffer.from(header('health:contract:test') + [
  `--- FAIL: ${goTest} (0.01s)`,
  `    --- FAIL: ${goTest}/CANARY_secret (0.00s)`,
  '        untracked_test.go:99: CANARY_bad_file',
  '        aggregate_test.go:9999999: CANARY_bad_line',
  `        aggregate_test.go:${location}: CANARY_raw_assertion`,
  `FAIL\t${goPackage}health\t0.5s`,
  'FAIL',
 ].join('\n'));
 assert.equal(verifyFailureAnnotation(raw), healthPrefix + ` Failed checks: health ${goTest} (aggregate_test.go:${location}).`);
});

test('health diagnostics retain tracked package build failures and ignore foreign and passing packages', () => {
 const raw = Buffer.from(header('health:contract:test') + [
  `--- FAIL: ${goTest} (0.00s)`,
  `ok  \t${goPackage}health\t0.5s`,
  '--- FAIL: TestCANARY_secret/foo (0.00s)',
  `FAIL\t${goPackage}CANARY_secret [setup failed]`,
  `FAIL\t${goPackage}platform/agentsec-api [setup failed]`,
  `FAIL\t${goPackage}runtime-gateway [build failed]`,
  `--- FAIL: ${goTest} (0.00s)`,
  `FAIL\t${goPackage}event-ingest\t1.2s`,
 ].join('\n'));
 assert.equal(verifyFailureAnnotation(raw), healthPrefix + ' Failed checks: agentsec-api [setup failed]; runtime-gateway [build failed]; event-ingest.');
});

test('health diagnostics handle both Node reporters and clear stale evidence on a new phase', () => {
 const name = 'registers exactly four commands with one shared lifecycle';
 const file = 'openapi/internal-health.test.mjs';
 const line = sourceLine(file, `it("${name}"`);
 for (const fail of [`    not ok 2 - ${name}`, `  ✖ ${name} (1.25ms)`]) {
  const log = header('health:contract:test') + fail + '\nnot ok 3 - CANARY_secret\n';
  assert.equal(verifyFailureAnnotation(Buffer.from(log)), healthPrefix + ` Failed checks: ${name} (${file}:${line}).`);
  assert.equal(verifyFailureAnnotation(Buffer.from(log + header('lint'))), '::error title=npm verify failed::npm run verify failed; latest observed phase: lint.');
 }
});

test('push and full workflows report a health test and preserve the npm exit status', () => {
 const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'health-failure-'));
 try {
  const fixture = path.join(dir, 'verify-output');
  const outputs = path.join(dir, 'github-output');
  fs.writeFileSync(fixture, header('health:contract:test') + `--- FAIL: ${goTest}/CANARY_secret (0.00s)\nFAIL\t${goPackage}health\t1.0s\n`);
  fs.writeFileSync(path.join(dir, 'npm'), '#!/bin/sh\ncat "$FIXTURE"\nexit 37\n', {mode: 0o700});
  const pr = load(fs.readFileSync(new URL('../.github/workflows/runnable-ui.yml', import.meta.url), 'utf8'));
  for (const run of [parsedVerifyRun(), pr.jobs.verify.steps.find(step => step.name === 'Verify runnable UI').run]) {
   const result = spawnSync('/bin/bash', ['--noprofile', '--norc', '-e', '-o', 'pipefail', '-c', run], {
    cwd: new URL('..', import.meta.url), encoding: 'utf8', timeout: 10000,
    env: {PATH: dir + ':' + process.env.PATH, RUNNER_TEMP: dir, FIXTURE: fixture, GITHUB_OUTPUT: outputs},
   });
   assert.equal(result.status, 37, result.stderr);
   const annotation = result.stdout.split('\n').find(line => line.startsWith('::error'));
   assert.equal(annotation, healthPrefix + ` Failed checks: health ${goTest} (aggregate_test.go:${sourceLine(healthFile, 'func ' + goTest + '(')}).`);
  }
  const label = fs.readFileSync(outputs, 'utf8');
  assert.match(label, /failure=.*TestComponentConstructionAndValidation \(aggregate_test\.go:\d+\)/);
  assert.doesNotMatch(label, /CANARY_secret/);
 } finally {
  fs.rmSync(dir, {recursive: true, force: true});
 }
});
