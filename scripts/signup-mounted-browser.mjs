import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const plansPath = "/administration/plan";
const freeHome = "Your Free organization";
const termIDs = {
  startup: "pid_10000001-0000-4000-8000-000000000001",
  enterprise: "pid_90000001-0000-4000-8000-000000000001",
};
const canonicalID = /^pid_[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;

async function evaluate(cdp, expression) {
  const result = await cdp.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
  return result.exceptionDetails ? undefined : result.result?.value;
}

async function eventually(check, message, budget = 25_000) {
  const deadline = Date.now() + budget;
  do {
    const found = await check();
    if (found) return found;
    await delay(100);
  } while (Date.now() < deadline);
  throw new Error(message);
}

export async function runMountedSignupJourneys({ cdp, publicOrigin, fixture, sql, project, startProduct, browserConsoleErrors, requestHTTPSJSON }) {
  const evidence = await mkdtemp(path.join(os.tmpdir(), "zasp-v10-signup-evidence-"));
  const move = route => cdp.send("Page.navigate", { url: publicOrigin + route });
  const arrivedHome = () => eventually(() => evaluate(cdp, "location.pathname === '/'"), "browser did not complete organization sign-in");
  const view = (width, height, mobile) => cdp.send("Emulation.setDeviceMetricsOverride", { width, height, mobile, deviceScaleFactor: 1 });
  const waitText = text => eventually(() => evaluate(cdp, `document.body?.innerText.includes(${JSON.stringify(text)})`), `signup browser did not display ${text}`);
  const click = label => eventually(() => evaluate(cdp, `(() => {
    const node = Array.from(document.querySelectorAll('button,a,input[type=radio]')).find(element =>
      !element.disabled && (element.textContent.trim() === ${JSON.stringify(label)} || element.labels?.[0]?.textContent.trim() === ${JSON.stringify(label)}));
    if (!node || node.matches('button,input') && !Object.keys(node).some(key => key.startsWith('__reactProps$'))) return false;
    node.click();
    return true;
  })()`), `signup browser could not activate ${label}`);
  const capture = async name => {
    const result = await cdp.send("Page.captureScreenshot", { format: "png" });
    await writeFile(path.join(evidence, `${name}.png`), Buffer.from(result.data, "base64"), { flag: "wx", mode: 0o600 });
  };
  const fitsMobile = async () => {
    const metrics = await evaluate(cdp, `({ width: innerWidth, height: innerHeight, document: document.documentElement.scrollWidth })`);
    assert.deepEqual(metrics, { width: 375, height: 812, document: 375 }, "signup browser overflowed a 375 × 812 viewport");
  };
  const verifyScrubbed = async () => {
    const fragments = await evaluate(cdp, `({ search: location.search, hash: location.hash, referrer: document.referrer, storage: JSON.stringify({...sessionStorage, ...localStorage}) })`);
    assert.ok(fragments?.search === "" && fragments.hash === "", "provider proof remained in the callback address");
    assert.ok(!/[?&](?:token|state|stytch_token_type)=/.test(fragments.referrer) && !/example\.test|discovery_oauth/.test(fragments.storage), "provider proof entered referrer or browser storage");
    const history = await cdp.send("Page.getNavigationHistory");
    assert.ok(history.entries.every(entry => !entry.url.startsWith(`${publicOrigin}/auth/discovery/callback?`)), "provider proof remained in browser navigation history");
  };
  const plan = async (tier, org) => {
    await project(org);
    await move(plansPath);
    await waitText("Plan & usage");
    await waitText(tier[0].toUpperCase() + tier.slice(1));
    const scope = await eventually(async () => {
      const value = await evaluate(cdp, `(async()=>{
      const r = await fetch('/api/v1/session/bootstrap', { cache: 'no-store' });
      const b = await r.json();
      return r.ok ? [b.organization_id, b.workspace_id, b.environment_id].join('/') : null;
      })()`);
      return typeof value === "string" && value.startsWith(`${org}/`) && value;
    }, "browser plan scope does not match selected organization");
    const current = await evaluate(cdp, `(async()=>{
      const r = await fetch('/api/v1/organization/plan', { cache: 'no-store', headers: {'X-Zasp-Expected-Scope': ${JSON.stringify(scope)}} });
      const b = await r.json();
      return {ok:r.ok, organization: b.organization_id, tier: b.tier, slots: b.limits?.discovery_connections, active: b.usage?.active_connections, reserved: b.usage?.reserved_connections};
    })()`);
    assert.deepEqual(current, { ok: true, organization: org, tier, slots: { free: 0, startup: 5, enterprise: 20 }[tier], active: tier === "startup" ? 4 : 0, reserved: tier === "startup" ? 1 : 0 });
    return scope;
  };
  const createConnection = scope => evaluate(cdp, `(async()=>{
    const bootstrap = await fetch('/api/v1/session/bootstrap',{cache:'no-store'}).then(r=>r.json());
    const response = await fetch('/api/v1/integrations', {
      method: 'POST',
      headers: {'X-Zasp-Expected-Scope':${JSON.stringify(scope)},'X-CSRF-Token':bootstrap.csrf_token,'Idempotency-Key':crypto.randomUUID(),'Content-Type':'application/json'},
      body: JSON.stringify({connector_key:'github',name:'Disallowed fixture connector',configuration:{ authorization_mode:'github_app' }}),
    });
    const body = await response.json();
    return {status:response.status,code:body.code,resource:body.resource,limit:body.limit,use:body.use};
  })()`);
  const providerOrganization = name => eventually(async () => {
    const id = await sql(`SELECT organization_id FROM public.zasp_identity_memberships WHERE organization_reference='organization-signup-${name}' AND role='organization_admin' AND active`);
    if (!id) return false;
    assert.match(id, canonicalID, "invalid signup fixture organization identity");
    return id;
  }, "signup browser did not provision an organization");
  const proveNewRows = async (id, expectPending) => {
    assert.match(id, canonicalID);
    const { pending, ...rows } = JSON.parse(await sql(`SELECT json_build_object(
      'organizations',(SELECT count(*) FROM public.zasp_organizations WHERE id='${id}'),
      'owners',(SELECT count(*) FROM public.zasp_identity_memberships WHERE organization_id='${id}' AND role='organization_admin' AND active),
      'workspaces',(SELECT count(*) FROM public.zasp_workspaces WHERE organization_id='${id}' AND name='Default'),
      'environments',(SELECT count(*) FROM public.zasp_environments WHERE organization_id='${id}'),
      'controls',(SELECT count(*) FROM public.zasp_data_controls WHERE organization_id='${id}' AND collection_mode='metadata_only'),
      'plans',(SELECT count(*) FROM zasp_org_plan.grants WHERE organization_id='${id}' AND tier='free' AND source='signup'),
      'pending',(SELECT count(*) FROM zasp_authorization79.outbox WHERE organization_id='${id}'));`));
    assert.deepEqual(rows, { organizations: 1, owners: 1, workspaces: 1, environments: 3, controls: 3, plans: 1 });
    if (expectPending) assert.equal(pending, 1, "signup must queue a single authorization projection");
  };
  const signedInCookie = async () => {
    const cookies = await cdp.send("Network.getCookies", { urls: [publicOrigin] });
    const session = cookies.cookies.find(item => item.name === "__Host-zasp_session");
    assert.ok(session?.secure && session.httpOnly && session.sameSite === "Lax", "missing host-only secure session cookie");
    return session.value;
  };
  const finishSignup = async organization => {
    await project(organization);
    await waitText("Your organization is ready");
    await click("Continue");
    await arrivedHome();
    // Verified session issue can update identity state. The deployed
    // projector would pick up this follow-up revision on its next pass.
    await project(organization);
    await waitText(freeHome);
  };

  console.log("signup browser: desktop Personal signup and pending authorization");
  await view(1366, 900, false);
  await eventually(() => evaluate(cdp, `location.origin === ${JSON.stringify(publicOrigin)} && document.body?.innerText.includes('Sign in to Zasp')`), "browser did not open the owned product sign-in page");
  await waitText("Create free account");
  await click("Create free account");
  await waitText("Continue with Google");
  const key = async (name, code) => {
    await cdp.send("Input.dispatchKeyEvent", { type: "keyDown", key: name, code: name, windowsVirtualKeyCode: code });
    await cdp.send("Input.dispatchKeyEvent", { type: "keyUp", key: name, code: name, windowsVirtualKeyCode: code });
  };
  let reachedGoogle = false;
  for (let index = 0; index < 5 && !reachedGoogle; index++) {
    await key("Tab", 9);
    reachedGoogle = await evaluate(cdp, `(() => {
      const active = document.activeElement;
      const focus = getComputedStyle(active);
      return active?.textContent.trim() === 'Continue with Google' && active.matches(':focus-visible') &&
        (parseFloat(focus.outlineWidth) > 0 || focus.boxShadow !== 'none');
    })()`);
  }
  assert.equal(reachedGoogle, true, "keyboard did not reach a visible Google sign-in control");
  await capture("desktop-signup");
  await view(375, 812, true);
  await fitsMobile();
  await capture("mobile-signup-first-screen");
  await view(1366, 900, false);
  await click("Continue with Google");
  await waitText("Create your organization");
  await verifyScrubbed();
  await cdp.send("Page.reload");
  await waitText("Create your organization");
  await click("Create organization");
  await waitText("Preparing access");
  const personal = await providerOrganization("personal");
  await proveNewRows(personal, true);
  await cdp.send("Page.reload");
  await waitText("Preparing access");
  await finishSignup(personal);
  await capture("free-home");
  const freeScope = await plan("free", personal);
  const freeDenied = await createConnection(freeScope);
  assert.equal(freeDenied?.status, 403);
  assert.equal(freeDenied?.code, "plan_required");
  assert.equal(await sql(`SELECT count(*) FROM public.zasp_integrations WHERE organization_id='${personal}'`), "0");

  console.log("signup browser: 375 × 812 Team signup and invalid callback recovery");
  await click("Sign out");
  await waitText("Sign in to Zasp");
  fixture.useIdentity("team");
  fixture.breakNextCallback();
  await view(375, 812, true);
  await click("Create free account");
  await waitText("Continue with Google");
  await fitsMobile();
  await capture("mobile-signup");
  const beforeInvalid = fixture.counts().verifies;
  await click("Continue with Google");
  await waitText("Sign-in needs attention");
  await eventually(() => evaluate(cdp, `document.activeElement?.getAttribute('role') === 'alert'`), "callback error did not receive focus");
  await verifyScrubbed();
  assert.equal(fixture.counts().verifies, beforeInvalid, "a mismatched browser state reached the provider");
  await click("Start again");
  await click("Create free account");
  await waitText("Continue with Google");
  await click("Continue with Google");
  await waitText("Create your organization");
  await click("Team");
  await eventually(() => evaluate(cdp, `(() => {
    const field = [...document.querySelectorAll('input')].find(node => node.labels?.[0]?.textContent.trim() === 'Organization name');
    if (!field) return false;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, 'Sample Team');
    field.dispatchEvent(new Event('input', { bubbles: true }));
    return true;
  })()`), "Team name input unavailable");
  await fitsMobile();
  await capture("mobile-team-choice");
  await click("Create organization");
  await waitText("Preparing access");
  const team = await providerOrganization("team");
  assert.notEqual(team, personal);
  await proveNewRows(team, true);
  await finishSignup(team);
  await fitsMobile();
  assert.equal(fixture.counts().creates, 2, "provider creation was repeated or omitted");

  console.log("signup browser: Free return, paid selection, and old-session revocation");
  await view(1366, 900, false);
  await click("Sign out");
  fixture.useIdentity("personal");
  fixture.includePaidMemberships();
  await waitText("Sign in to Zasp");
  await click("Sign in");
  await click("Continue with Google");
  await waitText("Choose an organization");
  const personalName = await sql(`SELECT name FROM public.zasp_organizations WHERE id='${personal}'`);
  assert.equal(await evaluate(cdp, `document.querySelectorAll('ul[aria-label=Organizations] li').length`), 3, "chooser exposed a provider-only organization");
  await click(personalName);
  await arrivedHome();
  assert.equal(await plan("free", personal), freeScope);
  let oldCookie = await signedInCookie();
  await click("Switch organization");
  await waitText("Choose an organization");
  await capture("organization-switch");
  await click("E2E Organization");
  await arrivedHome();
  const startupScope = await plan("startup", termIDs.startup);
  await waitText("5 of 5 connections used");
  await waitText("Connection capacity reached");
  await capture("startup-at-capacity");
  assert.deepEqual(await createConnection(startupScope), { status: 409, code: "plan_limit_reached", resource: "discovery_connections", limit: 5, use: 5 });
  assert.equal(await sql(`SELECT count(*) FROM public.zasp_integrations WHERE organization_id='${termIDs.startup}'`), "5");
  assert.notEqual(await signedInCookie(), oldCookie, "organization switch retained previous product session cookie");
  const rejected = await requestHTTPSJSON(publicOrigin + "/api/v1/organization/plan", { method: "GET", headers: { cookie: `__Host-zasp_session=${oldCookie}`, "X-Zasp-Expected-Scope": freeScope } });
  oldCookie = undefined;
  assert.equal(rejected.status, 401, "old product session retained plan access after switch");
  const wrongScope = await evaluate(cdp, `fetch('/api/v1/organization/plan', {headers: {'X-Zasp-Expected-Scope':${JSON.stringify(freeScope)}}}).then(r=>r.status)`);
  assert.equal(wrongScope, 409, "plan endpoint accepted a stale organization scope");

  fixture.useIdentity("foreign");
  await click("Switch organization");
  await waitText("Sign-in needs attention");
  assert.equal(await plan("startup", termIDs.startup), startupScope);
  fixture.useIdentity("personal");
  await click("Switch organization");
  await waitText("Choose an organization");
  await click("Foreign E2E Organization");
  await arrivedHome();
  await plan("enterprise", termIDs.enterprise);
  await click("Sign out");
  await waitText("Sign in to Zasp");

  console.log("signup browser: frozen signup and legacy pinned sign-in");
  await startProduct(false);
  await move("/sign-in");
  await eventually(() => evaluate(cdp, "location.pathname === '/sign-in' && document.body?.innerText.includes('Sign in to Zasp')"), "browser did not reopen sign-in after pausing signup");
  assert.equal(await evaluate(cdp, `!!document.querySelector('a[href="/sign-up"]')`), false, "signup CTA remained visible after disabling signup");
  const disabled = await evaluate(cdp, `fetch('/api/v1/session/discovery/start',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({mode:'signup'})}).then(r=>r.status)`);
  assert.equal(disabled, 404);
  await click("Continue with Google");
  await waitText("Choose an organization");
  await click(personalName);
  await arrivedHome();
  await plan("free", personal);
  await click("Sign out");
  await waitText("Sign in to Zasp");
  await startProduct(false, false);
  await move("/api/v1/session/start?return_to=%2Fadministration%2Fplan");
  await eventually(async () => {
    const cookies = await cdp.send("Network.getCookies", { urls: [publicOrigin] });
    return cookies.cookies.some(item => item.name === "__Host-zasp_session");
  }, "pinned sign-in did not establish a browser session");
  await plan("startup", termIDs.startup);
  await click("Sign out");
  await waitText("Sign in to Zasp");
  await move(fixture.invitationPath());
  await waitText("Accept your invitation");
  assert.equal(fixture.counts().invitations, 0, "opening an invitation spent its provider token before confirmation");
  await click("Accept invitation");
  await arrivedHome();
  await plan("startup", termIDs.startup);
  assert.equal(fixture.counts().invitations, 1, "invitation confirmation did not exchange an exact provider token");
  await proveNewRows(personal, false);
  await proveNewRows(team, false);
  assert.equal(browserConsoleErrors.length, 0, "unexpected browser JavaScript error during signup");
  assert.equal(fixture.counts().creates, 2);
  assert.ok(fixture.counts().exchanges >= 3 && fixture.counts().verifiedSessions >= 5, "provider session proof or exchange was bypassed");
  console.log(`mounted signup browser passed: desktop, mobile, deduplication, tenant switching, frozen signup, pinned sign-in; screenshots ${evidence}`);
}
