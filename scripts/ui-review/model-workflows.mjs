import assert from 'node:assert/strict';
import { bootstrap, id } from './fixtures.mjs';

// This response is generated inside the browser test context. It never invokes a model.
export function investigationStream(route) {
  const request = route.request();
  assert(request.headers()['x-csrf-token'] && request.headers()['x-zasp-expected-scope']);
  const frames = [
    { type: 'start', messageId: id(805) }, { type: 'text-start', id: 'review' },
    { type: 'text-delta', id: 'review', delta: 'The recorded receipt confirms the block.' },
    { type: 'text-end', id: 'review' }, { type: 'finish', finishReason: 'stop' },
  ];
  return route.fulfill({ status: 200, headers: { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', 'x-vercel-ai-ui-message-stream': 'v1' },
    body: frames.map(frame => 'data: ' + JSON.stringify(frame) + '\n\n').join('') + 'data: [DONE]\n\n' });
}

export async function reviewModelWorkflows(page, open, capture) {
  await open('/protect/guardrails');
  await page.getByRole('tab', { name: 'Calibration' }).click();
  await page.getByText('Detection reliability', { exact: true }).waitFor();
  await page.locator('[_echarts_instance_]').first().waitFor();
  await page.getByText('Confidence bins', { exact: true }).click();
  await page.getByRole('columnheader', { name: 'Observed rate' }).waitFor();
  await capture('Calibration confidence bins', '/protect/guardrails', 'Model review', page.getByRole('columnheader', { name: 'Observed rate' }));

  await open('/protect/security-agents');
  await page.getByRole('tab', { name: 'Workflow Studio' }).click();
  await page.getByRole('button', { name: 'Session review' }).click();
  await page.getByLabel('Runtime session ID').fill(id(802));
  await page.getByRole('button', { name: 'Investigate session' }).click();
  await page.getByRole('button', { name: /Investigation from/ }).click();
  await page.getByText(/^The reviewed session has one blocked action\.\s+Evidence:/).filter({hasText:id(200)}).waitFor();
  await page.getByLabel('Question about this session').fill('Which outcome was recorded?');
  await page.getByRole('button', { name: 'Send question' }).click();
  const answer = page.locator('.analyst-message').filter({ has: page.getByText('The recorded receipt confirms the block.', { exact: true }) });
  await answer.waitFor();
  await capture('Saved workflow investigation', '/protect/security-agents', 'Model review', answer);
}

export async function reviewGuardrailSetup(page, open, capture, fixture) {
  const guardrails = '/protect/guardrails';
  await open('/');
  await page.getByText('Scan this device', { exact: true }).click();
  const scan = page.getByRole('button', { name: 'Copy scan command', exact: true });
  await scan.waitFor();
  assert.equal(await page.getByRole('button', { name: 'Copy preview command', exact: true }).isVisible(), false);
  await capture('Scan an add-on from Overview', '/', 'Device scanner', scan);

  await open(guardrails);
  await page.route('**/api/v1/gateway/policy', route => route.fulfill({
    json: fixture(new URL(route.request().url())),
    headers: { ETag: 'W/"1"', 'Cache-Control': 'private, no-store', 'Content-Encoding': 'gzip' },
  }), { times: 1 });
  await page.getByRole('tab', { name: 'Hosted gateway', exact: true }).click();
  await page.getByText('Gateway available', { exact: true }).waitFor();
  const unapproved = page.getByRole('combobox', { name: 'Unapproved MCP servers', exact: true });
  await unapproved.selectOption('allow');
  const save = page.getByRole('button', { name: 'Save gateway policy', exact: true });
  assert(await save.isEnabled());
  await capture('Edit hosted gateway policy', guardrails, 'Gateway policy', unapproved);
  await page.getByRole('tab', { name: 'Activity', exact: true }).click();
  const setup = page.getByRole('button', { name: 'View gateway setup', exact: true });
  await setup.waitFor();
  await capture('Gateway activity before the first decision', guardrails, 'Empty activity', setup);
  await page.getByRole('combobox', { name: 'Decision', exact: true }).selectOption('block');
  await page.getByText('No matching decisions', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Clear filters', exact: true }).click();
  await setup.click();
  const hosted = page.getByRole('button', { name: 'Hosted gateway', exact: true });
  assert.equal(await hosted.getAttribute('aria-expanded'), 'true');
  assert.equal(await page.getByLabel('MCP configuration example', { exact: true }).isVisible(), false);
  await page.getByText('Show MCP configuration', { exact: true }).click();
  const copy = page.getByRole('button', { name: 'Copy configuration', exact: true });
  await copy.waitFor();
  const example = await page.getByLabel('MCP configuration example', { exact: true }).textContent();
  assert.match(example, /X-Zasp-Upstream-Authorization/);
  await page.context().grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(page.url()).origin });
  await copy.click();
  await page.getByText('Copied to clipboard.', { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), example);
  await capture('Copy a hosted gateway configuration', guardrails, 'Gateway setup', copy);
  await page.getByRole('tab', { name: 'Hosted gateway', exact: true }).click();
  assert.equal(await unapproved.inputValue(), 'allow');
  await page.getByRole('button', { name: 'Discard changes', exact: true }).click();
  assert.equal(await unapproved.inputValue(), 'refuse');
  assert(await save.isDisabled());
}

export async function reviewCoreGuardrails(page, open, capture, fixture) {
  const bootstrapURL = '**/api/v1/session/bootstrap';
  const gatewayURL = '**/api/v1/gateway/**';
  const policyURL = '**/api/v1/guardrails/policy';
  const gatewayRequests = [];
  await page.route(bootstrapURL, route => route.fulfill({
    json: { ...bootstrap, capabilities: bootstrap.capabilities.filter(value => value !== 'gateway.read') },
  }));
  await page.route(gatewayURL, route => {
    gatewayRequests.push(new URL(route.request().url()).pathname);
    return route.abort();
  });
  await page.route(policyURL, route => route.fulfill({
    json: { ...fixture(new URL(route.request().url())), version: 0, updated_at: null },
    headers: { ETag: 'W/"0"', 'Cache-Control': 'private, no-store', 'Content-Encoding': 'gzip' },
  }));
  try {
    const path = '/protect/guardrails';
    await open(path);
    await page.getByRole('table', { name: 'Guardrail rules', exact: true }).waitFor();
    await page.getByText('Defaults', { exact: true }).waitFor();
    assert.deepEqual(await page.getByRole('tab').allTextContents(), ['Rules', 'Calibration', 'Suggestions']);
    await capture('Guardrail rules on Core', path, 'Core profile');
    await open('/inventory/tools?tab=gateway');
    assert.equal(await page.getByRole('tab', { name: 'Gateway servers' }).count(), 0);
    await page.getByRole('tab', { name: 'MCP servers', exact: true }).waitFor();
    assert.deepEqual(gatewayRequests, []);
  } finally {
    await page.unroute(bootstrapURL);
    await page.unroute(gatewayURL);
    await page.unroute(policyURL);
  }
}

export async function reviewQualification(page, open, capture, fixture) {
  const group = '**/api/v1/organization/ai-controls', controls = '**/api/v1/settings/ai-controls', jobs = '**/api/v1/ai/qualifications**';
  const model = 'review-model', provider = 'zasp_vpc_slm', purpose = 'indirect_injection_screen';
  const at = '2026-11-01T00:00:00Z', record = {id:id(810),environment_id:id(3),purpose,provider,model,requested_at:at};
  let passed = false;
  const reads = (route, patch) => route.fulfill({ json: { ...fixture(new URL(route.request().url())), ...patch }, headers: { 'Cache-Control': 'no-store' } });
  await page.route(group, route => reads(route, { ai_enabled:true, allowed_residency:'us_eu', allowed_modes:['deterministic_only',provider] }));
  await page.route(controls, route => reads(route, {mode:provider,effective_mode:provider,tier2_profile:model,monthly_budget_nano_credits:1000}));
  await page.route(jobs, async route => {
    const request = route.request(), path = new URL(request.url()).pathname;
    if (request.method() === 'POST' && path.endsWith('/run')) {
      assert.equal(request.headers()['x-zasp-expected-scope'], [id(1), id(2), id(3)].join('/'));
      assert(request.headers()['idempotency-key'] && request.headers()['x-csrf-token']);
      assert.deepEqual(request.postDataJSON(), {purpose,provider,model});
      return route.fulfill({status:202,json:{...record,status:'queued',finished_at:null}});
    }
    assert.equal(request.method(),'GET');
    if (path.endsWith('/runs/' + record.id)) { passed=true; return route.fulfill({json:{...record,status:'passed',finished_at:at}}); }
    return route.fulfill({json:{items:passed?[{purpose,provider,model,qualified:true,checked_at:at,evidence_digest:'sha256:'+'a'.repeat(64)}]:[]}});
  });
  try {
    await open('/administration/ai-controls');
    await page.getByRole('button', {name:'Run qualification'}).click();
    await page.getByText(/Qualification passed/).waitFor();
    await page.getByRole('cell', {name:'Qualified',exact:true}).waitFor();
    await capture('Qualified model job', '/administration/ai-controls', 'Model review', page.getByRole('cell', {name:'Qualified',exact:true}));
  } finally { await page.unroute(group); await page.unroute(controls); await page.unroute(jobs); }
}
