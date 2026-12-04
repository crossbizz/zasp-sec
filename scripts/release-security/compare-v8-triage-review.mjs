import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';

const productID = /^pid_[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const omittedBuckets = new Set(['awaiting_context', 'fully_suppressed', 'shadow_suppression']);

function demand(condition, message) {
  if (!condition) throw new Error(message);
}

function readJSON(raw, label) {
  try {
    return JSON.parse(raw);
  } catch {
    throw new Error(`Invalid ${label} JSON`);
  }
}

function readIDs(rows, label) {
  demand(Array.isArray(rows) && rows.every(id => typeof id === 'string' && productID.test(id)), `Invalid ${label} IDs`);
  const unique = new Set(rows);
  demand(unique.size === rows.length, `Duplicate ${label} IDs`);
  return unique;
}

function validLabel(label) {
  return label && typeof label.actionable === 'boolean' && Number.isSafeInteger(label.elapsed_seconds) && label.elapsed_seconds >= 0;
}

function summarize(ids, reviews) {
  const missing = [];
  const disagreement = [];
  const actionable = [];
  const time = { security_lead_seconds: 0, app_owner_seconds: 0 };
  let reviewed = 0;
  for (const id of ids) {
    const row = reviews.get(id);
    if (!row?.security_lead || !row.app_owner) {
      missing.push(id);
      continue;
    }
    reviewed++;
    time.security_lead_seconds += row.security_lead.elapsed_seconds;
    time.app_owner_seconds += row.app_owner.elapsed_seconds;
    if (row.security_lead.actionable !== row.app_owner.actionable) {
      disagreement.push(id);
    } else if (row.security_lead.actionable) {
      actionable.push(id);
    }
  }
  demand(Object.values(time).every(Number.isSafeInteger), 'Review elapsed time is out of range');
  const complete = ids.size > 0 && missing.length === 0 && disagreement.length === 0;
  return {
    sample_size: ids.size, reviewed, actionable, missing, disagreement, elapsed: time,
    precision: complete ? actionable.length / ids.size : null,
  };
}

function compare(snapshotBytes, labels) {
  const snapshot = readJSON(snapshotBytes, 'snapshot');
  const digest = `sha256:${createHash('sha256').update(snapshotBytes).digest('hex')}`;
  demand(labels?.snapshot_digest === digest, 'Review labels identify a different snapshot');
  const scope = snapshot?.scope;
  demand([scope?.organization_id, scope?.workspace_id, scope?.environment_id].every(id => typeof id === 'string' && productID.test(id)), 'Invalid snapshot scope');
  demand(typeof snapshot.observed_at === 'string' && Number.isFinite(Date.parse(snapshot.observed_at)), 'Invalid snapshot time');
  demand(typeof snapshot.rule_version === 'string' && snapshot.rule_version.trim().length > 0, 'Missing refinement rule version');
  const baseline = readIDs(snapshot.baseline, 'baseline');
  const refined = readIDs(snapshot.refined, 'refined');
  demand(baseline.size === refined.size && baseline.size > 0 && baseline.size <= 10, 'Review equal queues of up to ten groups');
  demand(Array.isArray(snapshot.omitted), 'Missing omitted sample');
  const omitted = readIDs(snapshot.omitted.map(row => row?.id), 'omitted');
  for (const row of snapshot.omitted) {
    demand(!refined.has(row.id) && omittedBuckets.has(row.bucket), 'Omitted samples must be outside the refined queue and have a known omission reason');
  }

  demand(Array.isArray(snapshot.groups) && Array.isArray(labels.reviews), 'Missing groups or reviewer labels');
  const sampled = new Set([...baseline, ...refined, ...omitted]);
  const groupIDs = readIDs(snapshot.groups.map(row => row?.id), 'snapshot group');
  demand([...sampled].every(id => groupIDs.has(id)), 'A sampled group is absent from the scoped snapshot');
  const groups = snapshot.groups.filter(row => sampled.has(row.id)).map(row => {
    demand(readIDs(row.evidence_ids, 'original evidence').size > 0, 'Sampled groups require original evidence');
    return { id: row.id, evidence_ids: row.evidence_ids };
  });
  const reviews = new Map();
  for (const row of labels.reviews) {
    demand(sampled.has(row?.id) && !reviews.has(row.id), 'Duplicate or unsampled review');
    demand([row.security_lead, row.app_owner].every(label => label === undefined || validLabel(label)), 'Invalid reviewer label');
    reviews.set(row.id, row);
  }

  const baselineResult = summarize(baseline, reviews);
  const refinedResult = summarize(refined, reviews);
  const omittedResult = summarize(omitted, reviews);
  return {
    scope: { organization_id: scope.organization_id, workspace_id: scope.workspace_id, environment_id: scope.environment_id },
    snapshot_digest: digest, observed_at: snapshot.observed_at, rule_version: snapshot.rule_version,
    groups, baseline: baselineResult, refined: refinedResult, omitted: omittedResult,
    omission_samples: snapshot.omitted.map(({ id, bucket }) => ({ id, bucket })),
    missed_actionable_groups: omittedResult.actionable,
    review_complete: [baselineResult, refinedResult, omittedResult].every(result => result.precision !== null),
    actionable_hypothesis: refinedResult.precision === null ? 'unresolved' : refinedResult.precision >= 0.8 ? 'met' : 'below_target',
  };
}

async function main() {
  const { values } = parseArgs({ options: { snapshot: { type: 'string' }, reviews: { type: 'string' } } });
  demand(values.snapshot && values.reviews, 'Usage: node scripts/release-security/compare-v8-triage-review.mjs --snapshot FILE --reviews FILE');
  const [snapshot, labels] = await Promise.all([readFile(values.snapshot), readFile(values.reviews, 'utf8')]);
  process.stdout.write(`${JSON.stringify(compare(snapshot, readJSON(labels, 'review labels')), null, 2)}\n`);
}

main().catch(error => {
  process.stderr.write(`${error.message}\n`);
  process.exitCode = 1;
});
