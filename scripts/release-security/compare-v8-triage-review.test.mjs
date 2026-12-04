import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(new URL('./compare-v8-triage-review.mjs', import.meta.url));
const id = n => `pid_7b5464ad-3c29-4c91-8daf-${String(n).padStart(12, '0')}`;

function fixture() {
  const snapshot = {
    scope: { organization_id: id(1), workspace_id: id(2), environment_id: id(3) },
    observed_at: '2026-12-03T13:15:00Z', rule_version: 'code-cloud-v1',
    baseline: [id(10), id(11), id(12), id(13), id(14)],
    refined: [id(10), id(11), id(12), id(15), id(16)],
    omitted: [{ id: id(13), bucket: 'shadow_suppression' }, { id: id(17), bucket: 'fully_suppressed' }],
    groups: [10, 11, 12, 13, 14, 15, 16, 17].map(n => ({ id: id(n), evidence_ids: [id(n + 100)] })),
  };
  const actionable = [10, 11, 12, 13, 15];
  const reviews = snapshot.groups.map(({ id: group }, index) => ({
    id: group,
    security_lead: { actionable: actionable.includes(index + 10), elapsed_seconds: 20 },
    app_owner: { actionable: actionable.includes(index + 10), elapsed_seconds: 30 },
  }));
  return { snapshot, reviews };
}

function run(t, snapshot, reviews, updateLabels = () => {}) {
  const dir = mkdtempSync(join(tmpdir(), 'zasp-triage-review-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const raw = JSON.stringify(snapshot);
  const labels = { snapshot_digest: `sha256:${createHash('sha256').update(raw).digest('hex')}`, reviews };
  updateLabels(labels);
  const snapshotFile = join(dir, 'snapshot.json');
  const reviewFile = join(dir, 'reviews.json');
  writeFileSync(snapshotFile, raw);
  writeFileSync(reviewFile, JSON.stringify(labels));
  return spawnSync(process.execPath, [script, '--snapshot', snapshotFile, '--reviews', reviewFile], { encoding: 'utf8' });
}

test('T-P07 fixture compares equal queues and preserves omitted actionable evidence', t => {
  const { snapshot, reviews } = fixture();
  const result = run(t, snapshot, reviews);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.review_complete, true);
  assert.equal(report.baseline.precision, 0.8);
  assert.equal(report.refined.precision, 0.8);
  assert.equal(report.actionable_hypothesis, 'met');
  assert.deepEqual(report.missed_actionable_groups, [id(13)]);
  assert.deepEqual(report.refined.elapsed, { security_lead_seconds: 100, app_owner_seconds: 150 });
  assert.deepEqual(report.omission_samples, snapshot.omitted);
  assert.deepEqual(report.groups.find(row => row.id === id(13)).evidence_ids, [id(113)]);
});

test('T-P07 fixture retains disagreement and missing review without passing the hypothesis', t => {
  const { snapshot, reviews } = fixture();
  reviews[0].app_owner.actionable = false;
  delete reviews[1].app_owner;
  const result = run(t, snapshot, reviews);
  assert.equal(result.status, 0, result.stderr);
  const report = JSON.parse(result.stdout);
  assert.equal(report.review_complete, false);
  assert.equal(report.refined.precision, null);
  assert.equal(report.refined.reviewed, 4);
  assert.deepEqual(report.refined.disagreement, [id(10)]);
  assert.deepEqual(report.refined.missing, [id(11)]);
  assert.equal(report.actionable_hypothesis, 'unresolved');
});

test('T-P07 fixture refuses unequal queues, evidence outside the snapshot, and changed snapshot bytes', t => {
  const { snapshot, reviews } = fixture();
  const unequal = run(t, { ...snapshot, refined: snapshot.refined.slice(1) }, reviews);
  assert.equal(unequal.status, 1);
  assert.match(unequal.stderr, /equal queues/);
  const absent = run(t, { ...snapshot, groups: snapshot.groups.slice(0, -1) }, reviews);
  assert.equal(absent.status, 1);
  assert.match(absent.stderr, /absent from the scoped snapshot/);
  const changed = run(t, snapshot, reviews, labels => { labels.snapshot_digest += '0'; });
  assert.equal(changed.status, 1);
  assert.match(changed.stderr, /different snapshot/);
});

test('T-P07 malformed private input stays out of diagnostics', t => {
  const dir = mkdtempSync(join(tmpdir(), 'zasp-triage-invalid-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const file = join(dir, 'input.json');
  writeFileSync(file, 'private fixture content');
  const result = spawnSync(process.execPath, [script, '--snapshot', file, '--reviews', file], { encoding: 'utf8' });
  assert.equal(result.status, 1);
  assert.equal(result.stderr, 'Invalid review labels JSON\n');
  assert.equal(result.stdout, '');
});
