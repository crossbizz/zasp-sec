import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('./site-worker.Dockerfile', import.meta.url), 'utf8');
const instructions = source.replace(/\\\r?\n/g, ' ').split('\n').map(line => line.trim());
const stages = instructions.filter(line => /^FROM /i.test(line));
const runtime = instructions.slice(instructions.lastIndexOf(stages.at(-1))).join('\n');

test('the site image ships the tagged worker for the chart and its permission reconciler', () => {
  const workerBuilds = instructions.flatMap(line => line.match(/go build\b[^;&]*\.\/agentsec-worker\b/g) ?? []);
  assert.equal(workerBuilds.length, 1);
  assert.match(workerBuilds[0], /-tags[= ]+["']?siteworker\b/);
  assert.match(workerBuilds[0], /-o\s+\/out\/agentsec-worker\b/);
  assert.match(source, /\.\/cmd\/zasp-authorization-reconcile\b/);
  assert.match(source, /\.\/cmd\/zasp-healthcheck\b/);
  assert.match(source, /verify-site-worker\.sh/);
  assert.match(runtime, /^WORKDIR \/app$/m);
  assert.match(runtime, /^USER 65532:65532$/m);
  assert.match(runtime, /^ENTRYPOINT\s+\["\/app\/agentsec-worker"\]$/m);
  assert.match(runtime, /^HEALTHCHECK .*\/app\/zasp-healthcheck.*\/healthz/m);
});

test('the image includes locked inventory tools and excludes the general worker toolchain', () => {
  for (const stage of stages) assert.match(stage, /@sha256:[0-9a-f]{64}(?:\s|$)/);
  assert.match(stages.at(-1), /^FROM python:[^ ]*slim-bookworm@sha256:/);
  for (const name of ['cartography', 'prowler']) {
    assert.match(source, new RegExp('pip install [^&\\n]*--require-hashes[^&\\n]*/' + name + '/requirements\\.lock'));
  }
  assert.match(runtime, /^COPY .*\/opt\/zasp\/security\b/m);
  for (const line of instructions.filter(line => /^(FROM|COPY|ADD|RUN) /.test(line))) {
    assert.doesNotMatch(line, /promptfoo|workers\/redteam-node|agentsec-attack-lab-proxy|redteam-runner\.mjs/i);
  }
});
