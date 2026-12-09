import assert from 'node:assert/strict';
import { fixture, fixtureStatus, id } from './fixtures.mjs';

export async function assertBluePrimaryAction(action, description) {
  await action.waitFor();
  const colors = await action.evaluate(element => {
    const { backgroundColor, color } = getComputedStyle(element);
    return { backgroundColor, color };
  });
  assert.deepEqual(colors, { backgroundColor: 'rgb(0, 100, 237)', color: 'rgb(255, 255, 255)' },
    `${description} should have a blue fill and white label`);
}

export async function reviewEvidenceDisclosures(page) {
  await page.getByRole('button', { name: 'Open Public tool access', exact: true }).click();
  const drawer = page.getByRole('dialog', { name: 'Public tool access', exact: true });
  await drawer.getByRole('tab', { name: 'Relationships', exact: true }).click();
  const panel = drawer.getByRole('tabpanel', { name: 'Relationships', exact: true });
  const coverage = panel.locator('summary').filter({ hasText: /^Connector coverage \(2\)$/ });
  const evidence = panel.locator('summary').filter({ hasText: /^Path evidence \(1\)$/ });
  const measure = summary => summary.evaluate(node => {
    const { fontFamily, fontSize, fontWeight, lineHeight, paddingBlockStart, paddingInlineStart, color } = getComputedStyle(node);
    const { height, width } = node.getBoundingClientRect();
    return { fontFamily, fontSize, fontWeight, lineHeight, paddingBlockStart, paddingInlineStart, color, height, width };
  });
  const styles = await Promise.all([measure(coverage), measure(evidence)]);
  assert.deepEqual(styles[0], styles[1], 'Peer evidence disclosures must have the same typography and dimensions');
  assert(parseFloat(styles[0].fontSize) >= 14 && styles[0].height >= 38, 'Evidence disclosure titles must remain readable');
  for (const [summary, content] of [[coverage, 'Review workspace'], [evidence, id(200)]]) {
    const detail = summary.locator('..');
    const item = detail.getByText(content, { exact: true }).first();
    const isOpen = () => detail.evaluate(node => node.open);
    const itemIsRendered = () => item.evaluate(node => node.checkVisibility({ contentVisibilityAuto: true }));
    assert.equal(await isOpen(), false, 'Evidence starts collapsed');
    assert.equal(await itemIsRendered(), false, 'Collapsed evidence is hidden');
    await summary.focus();
    assert(await summary.evaluate(node => node === document.activeElement), 'Evidence summary must accept keyboard focus');
    await page.keyboard.press('Enter');
    assert.equal(await isOpen(), true, 'Enter expands the focused evidence');
    assert.equal(await itemIsRendered(), true, 'Expanded evidence is visible');
    assert(await detail.evaluate(node => node.scrollWidth <= node.clientWidth + 1), 'Expanded evidence must fit the drawer');
    assert(await summary.evaluate(node => node === document.activeElement), 'Evidence summary must keep keyboard focus');
    await page.keyboard.press('Enter');
    assert.equal(await isOpen(), false, 'Enter collapses the focused evidence');
    assert.equal(await itemIsRendered(), false, 'Collapsed evidence is hidden');
  }
  await page.keyboard.press('Escape');
  await drawer.waitFor({ state: 'detached' });
  return styles[0];
}

export async function inspectLayout(page, routes) {
  return page.evaluate(async (routes) => {
    const main = document.querySelector('main'), shell = document.querySelector('.production-app');
    const problems = [];
    const visuallyPresent = e => e.checkVisibility({visibilityProperty:true}) && e.getClientRects().length > 0;
    const name = e => (e.getAttribute('aria-label') || e.labels?.[0]?.innerText || e.innerText || e.getAttribute('type') || e.tagName).trim().slice(0,90);
    const colors = getComputedStyle(document.documentElement);
    const ink = document.createElement('canvas').getContext('2d', { willReadFrequently: true });
    function rgba(value) {
      ink.clearRect(0, 0, 1, 1);
      ink.fillStyle = value;
      ink.fillRect(0, 0, 1, 1);
      return Array.from(ink.getImageData(0, 0, 1, 1).data);
    }
    function composite(color, background) {
      const alpha = color[3] / 255;
      return color.slice(0, 3).map((channel, i) => channel * alpha + background[i] * (1 - alpha));
    }
    function contrast(foreground, background) {
      const luminance = color => color.reduce((sum, channel, i) => {
        const s = channel / 255;
        return sum + [0.2126, 0.7152, 0.0722][i] * (s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4);
      }, 0);
      const fg = luminance(composite(rgba(foreground), background));
      const bg = luminance(background);
      return (Math.max(fg, bg) + 0.05) / (Math.min(fg, bg) + 0.05);
    }
    const fills = ['--action-bg', '--action-hover'].map(token => rgba(colors.getPropertyValue(token).trim()).join());
    const primary = '.button--primary, .button[type=submit]:not(.button--danger), .global-search-submit, .auth-page > :is(a,button):not(.button)';
    const actions = document.querySelectorAll('.button, .icon-button, .global-search-submit, .avatar, .auth-page > a, .auth-page > button, .quick-prompts button, .notification-panel > div button, input[type=file]');
    for (const action of actions) {
      if (!visuallyPresent(action) || action.matches(':disabled') || action.closest('[inert]')) continue;
      const file = action.matches('input[type=file]');
      const style = getComputedStyle(action, file ? '::file-selector-button' : null);
      const fill = rgba(style.backgroundColor);
      if (fills.includes(fill.join()) !== action.matches(primary)) problems.push('Incorrect action emphasis: ' + name(action));
      const layers = [fill];
      for (let parent = action.parentElement; parent && layers.at(-1)[3] < 255; parent = parent.parentElement) {
        layers.push(rgba(getComputedStyle(parent).backgroundColor));
      }
      const background = layers.reverse().reduce((back, layer) => composite(layer, back), [255, 255, 255]);
      const labels = [...action.querySelectorAll('span')].filter(span => span.textContent.trim() && visuallyPresent(span));
      const fg = labels.length > 0 ? labels.map(span => getComputedStyle(span).color) : [style.color];
      if (fg.some(color => contrast(color, background) < (file || action.textContent.trim() ? 4.5 : 3))) {
        problems.push('Low-contrast action: ' + name(action));
      }
    }
    const receivesPointer = e => {
      const r = e.getBoundingClientRect(), hit = document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);
      return !!hit && e.contains(hit);
    };
    const panel = document.querySelector('[role=dialog]') || main || document.body;
    const controls = Array.from(panel.querySelectorAll('button,a[href],input:not([type=hidden]),select,textarea,summary')).filter(visuallyPresent);
    const scrollContainers = new Set();
    for (const e of controls) {
      const r = e.getBoundingClientRect();
      if (!r.width || !r.height) continue;
      let left = r.left, right = r.right, clipped = false;
      for (let parent=e.parentElement; parent && parent !== document.body; parent=parent.parentElement) {
        const rect = parent.getBoundingClientRect(), css = getComputedStyle(parent);
        if (['auto','scroll'].includes(css.overflowX) && parent.scrollWidth > parent.clientWidth + 1) {
          // Outside the current pane is reachable if it is inside its scroll extent.
          const origin = rect.left + parent.clientLeft - parent.scrollLeft;
          if (left < origin-2 || right > origin+parent.scrollWidth+2) clipped=true;
          scrollContainers.add(parent);
          left = rect.left; right = rect.right;
        } else if (['hidden','clip'].includes(css.overflowX) && (left < rect.left-2 || right > rect.right+2)) {
          clipped = true;
        }
      }
      if (clipped || left < -2 || right > innerWidth + 2) problems.push('Clipped control: '+name(e));
    }
    function inspectVisibleHitTargets(headerBottom) {
      for (const e of controls) {
        if (e.disabled || getComputedStyle(e).pointerEvents === 'none') continue;
        const r=e.getBoundingClientRect(), x=r.left+r.width/2, y=r.top+r.height/2;
        if (x<1 || x>innerWidth-1 || y<headerBottom+1 || y>innerHeight-1 || r.width<3 || r.height<3) continue;
        // A scrollable table can carry a row behind its own pane, including a
        // native scrollbar. Check only centers visible through every clip.
        let clipped=false;
        for(let parent=e.parentElement;parent&&parent!==document.body;parent=parent.parentElement) {
          const box=parent.getBoundingClientRect(),css=getComputedStyle(parent);
          if (css.overflowX!=='visible' && (x<box.left || x>box.left+parent.clientWidth) ||
              css.overflowY!=='visible' && (y<box.top || y>box.top+parent.clientHeight)) {clipped=true;break;}
        }
        if(clipped) continue;
        const hit=document.elementFromPoint(x,y);
        if (hit && (e.contains(hit) || [...(e.labels||[])].some(l=>l.contains(hit)) || hit.closest('.global-results,[role=menu]'))) continue;
        problems.push('Obscured control: '+name(e));
      }
    }
    const scroller = shell && main ? main : document.scrollingElement;
    const start = scroller.scrollTop, maxScroll = Math.max(0, scroller.scrollHeight - scroller.clientHeight);
    if (document.documentElement.scrollWidth>innerWidth+1) problems.push('Document overflows viewport');
    if (shell && !document.querySelector('[role=dialog]')) {
      const header=shell.querySelector('.topbar'), sidebar=shell.querySelector('.sidebar'), mobile=innerWidth<=760;
      const brand=header.querySelector('.brand'), toggle=header.querySelector('.mobile-menu');
      const nav=[...sidebar.querySelectorAll('nav a')];
      if (nav.filter(a=>a.getAttribute('aria-current')==='page').map(a=>a.getAttribute('href')).join()!==location.pathname) problems.push('Current navigation destination is missing');
      if (routes.some((path,i) => nav[i]?.getAttribute('href')!==path) || nav.length!==routes.length) problems.push('Navigation destinations incomplete');
      for (const stop of new Set([0,Math.round(maxScroll/2),maxScroll])) {
        scroller.scrollTo({top:stop,behavior:'instant'});
        await new Promise(done => requestAnimationFrame(done));
        const bounds = header.getBoundingClientRect();
        if (Math.abs(bounds.top)>1 || bounds.bottom>innerHeight || !receivesPointer(brand)) {
          problems.push('Header obscured after scrolling');
        }
        inspectVisibleHitTargets(bounds.bottom);
      }
      const bounds=header.getBoundingClientRect();
      if (mobile) {
        const expanded = toggle.getAttribute('aria-expanded') === 'true';
        if (visuallyPresent(sidebar) !== expanded || !visuallyPresent(toggle) || !receivesPointer(toggle)) problems.push('Incorrect mobile navigation visibility');
        if (expanded) {
          const before = sidebar.scrollTop;
          for (const [position, link] of [[0,nav[0]],[sidebar.scrollHeight,nav.at(-1)]]) {
            sidebar.scrollTop=position;
            if (!receivesPointer(link)) problems.push('Mobile destination unreachable: '+name(link));
          }
          sidebar.scrollTop=before;
        }
      } else {
        const edge=sidebar.getBoundingClientRect();
        if (!visuallyPresent(sidebar) || edge.top<bounds.bottom-1 || edge.bottom>innerHeight+1 || visuallyPresent(toggle)) problems.push('Sidebar displaced after scrolling');
        const position=sidebar.scrollTop;
        for (const [scroll,link] of [[0,nav[0]],[sidebar.scrollHeight,nav.at(-1)]]) {
          sidebar.scrollTop=scroll;
          if (!receivesPointer(link)) problems.push('Sidebar destination unreachable: '+name(link));
        }
        sidebar.scrollTop=position;
      }
      scroller.scrollTo({top:start,behavior:'instant'});
    } else if (!shell) inspectVisibleHitTargets(0);
    const alerts=[...panel.querySelectorAll('[role=alert]')].filter(visuallyPresent).map(e=>e.innerText.trim()).filter(Boolean);
    const emptyStates=[...panel.querySelectorAll('h2,h3,p,[role=status]')].filter(visuallyPresent).map(e=>e.innerText.trim())
      .filter(t=>t.length>0 && t.length<200 && /^(?:no |nothing |there (?:are|is) no )/i.test(t)).slice(0,12);
    const unavailable=[...panel.querySelectorAll('h2,h3,p,[role=status]')].filter(visuallyPresent).map(e=>e.innerText.trim())
      .filter(t=>t.length>0 && t.length<300 && /(?:^(?:Could not|Unable to|Failed to) (?:load|fetch|refresh|read)|service (?:is )?unavailable|API unavailable|invalid response)/i.test(t));
    const dataRows=[...panel.querySelectorAll('tbody tr')].filter(visuallyPresent).length;
    return {controls:controls.length, scrollContainers:scrollContainers.size, maxScroll, alerts, unavailable, emptyStates, dataRows,
      status:alerts.length || unavailable.length?'unavailable':dataRows?'data_rows':emptyStates.length?'empty_state':'rendered_controls',problems:[...new Set(problems)]};
  }, routes);
}

export async function visitTabs(page, visit) {
  const visited=new Set();
  for (;;) {
    const groups=await page.getByRole('tablist').evaluateAll(lists=>lists.map((list,index)=>{
      const ancestors=[]; for(let node=list.parentElement;node;node=node.parentElement)
        if(node.getAttribute('role')==='tabpanel') ancestors.unshift(node.getAttribute('aria-label') || document.getElementById(node.getAttribute('aria-labelledby'))?.textContent?.trim() || 'panel');
      const tabs=[...list.querySelectorAll(':scope > [role=tab]')].map((tab,i)=>({
        index:i,name:tab.innerText.trim().replace(/\s+\d+$/,''),selected:tab.getAttribute('aria-selected')==='true',disabled:tab.disabled,
      }));
      return {index,ancestors,tabs};
    }));
    const candidates=groups.flatMap(g=>g.tabs.filter(t=>!t.disabled).map(t=>({...t,group:g.index,depth:g.ancestors.length,
      key: JSON.stringify([g.ancestors,g.tabs.map(x=>x.name),t.name])}))).sort((a,b)=>b.depth-a.depth||Number(b.selected)-Number(a.selected));
    const next=candidates.find(c=>!visited.has(c.key));
    if(!next) return;
    assert(visited.size<80,'Unexpected number of tab states on one route');
    visited.add(next.key);
    const tab=page.getByRole('tablist').nth(next.group).getByRole('tab').nth(next.index);
    if(!next.selected) {
      await tab.click();
      await page.waitForLoadState('networkidle');
    }
    assert.equal(await tab.getAttribute('aria-selected'),'true',`Tab did not activate: ${next.name}`);
    await visit(next.name,tab);
  }
}

export async function inspectDrawer(page, dialog) {
  await dialog.waitFor({state:'visible'});
  await dialog.evaluate(el=>Promise.allSettled(el.getAnimations().filter(a=>Number.isFinite(a.effect?.getComputedTiming().endTime)).map(a=>a.finished)));
  const r = await dialog.boundingBox(), viewport = page.viewportSize();
  assert(r && r.x>=-1 && r.y>=-1 && r.x+r.width<=viewport.width+1 && r.y+r.height<=viewport.height+1, `Drawer exceeds viewport: ${JSON.stringify(r)} at ${JSON.stringify(viewport)}`);
  const pos=await page.evaluate(()=>({top:scrollY, max:Math.max(0,document.documentElement.scrollHeight-innerHeight)}));
  // Wheel the exposed backdrop in both directions, including from the page bottom.
  const outside=r.x>4 ? 2 : r.x+r.width<viewport.width-4 ? viewport.width-2 : null;
  if (outside !== null) {
    await page.mouse.move(outside,viewport.height/2);
    for(const direction of [480,-480]){
      await page.mouse.wheel(0,direction);
      await page.waitForTimeout(100);
      assert.equal(await page.evaluate(()=>scrollY),pos.top,'Backdrop wheel scrolled the underlying page');
    }
  }
  const close=dialog.getByRole('button',{name:/close/i}).first();
  const actions=dialog.locator(':is(a[href],button,input,select,textarea,summary,[tabindex="0"]):not(:disabled):not([tabindex="-1"]):visible');
  const last=actions.last();
  await close.focus();
  // Use real tabbing through the scrollable body; programmatic focus on a
  // clipped last link would miss unreachable items or a premature wrap.
  const count = await actions.count();
  let tabStops = 0;
  while (!(await last.evaluate(el => el === document.activeElement))) {
    assert(tabStops < count, 'Keyboard navigation did not reach the final drawer action');
    await page.keyboard.press('Tab');
    tabStops++;
  }
  const reachable = loc => loc.evaluate(e=>{
    const b=e.getBoundingClientRect(),hit=document.elementFromPoint(b.x+b.width/2,b.y+b.height/2);
    return !!hit && e.contains(hit);
  });
  assert(await reachable(last),'Last drawer control cannot be reached');
  assert(await reachable(close),'Close control is obscured while reading the drawer bottom');
  await page.keyboard.press('Tab');
  assert(await dialog.evaluate(d=>d.contains(document.activeElement)),'Keyboard focus escaped drawer');
  return {lastControl:await last.textContent(),tabStops,closeAtBottom:true,backgroundScrollRange:pos.max,backdropTested:outside!==null};
}

export async function inspectSignOutFailure(browser, origin, viewport, touch) {
  const context = await browser.newContext({ viewport, isMobile: touch, hasTouch: touch, reducedMotion: 'reduce' });
  let attempts = 0;
  try {
    await context.route('**/*', async route => {
      const request = route.request(), url = new URL(request.url());
      if (url.origin !== new URL(origin).origin) return route.abort();
      if (!url.pathname.startsWith('/api/v1/')) return route.continue();
      if (request.method() === 'POST' && url.pathname === '/api/v1/session/sign-out') {
        if (++attempts === 2) return route.fulfill({status:204});
        return route.fulfill({status:503, json:{code:'provider_unavailable', message:'Review sign out failure',
          retryable:true, correlation_id:'pid_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'}});
      }
      if (request.method() !== 'GET') return route.fulfill({status:405});
      return route.fulfill({status:fixtureStatus(url), json:fixture(url), headers:{'Cache-Control':'no-store', ETag:'"1"'}});
    });
    const page = await context.newPage();
    await page.goto(new URL('/policies', origin).href);
    await page.getByRole('heading', {name:'Policies', exact:true}).waitFor();
    const header = page.locator('.topbar');
    const signOut = header.getByRole('button', {name:'Sign out', exact:true});
    // Inspect the layout in the DOM update that reveals the alert. Waiting for
    // a screenshot can hide a transient overlap if a layout transition runs.
    const probe = await header.evaluateHandle(bar => ({
      shown: new Promise(resolve => {
        const observer = new MutationObserver(() => {
          const alert = bar.querySelector('[role="alert"]');
          if (!alert) return;
          observer.disconnect();
          const headerBox = bar.getBoundingClientRect();
          const targets = [...bar.querySelectorAll('button, input, [role="alert"]'), document.querySelector('.theme-control')]
            .filter(node => node && node.checkVisibility({visibilityProperty:true}) && node.getClientRects().length);
          const obscured = targets.filter(node => {
            const box = node.getBoundingClientRect();
            const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
            return !node.contains(hit) || box.width < 1 || box.height < 1 ||
              box.left < 0 || box.right > innerWidth + 1 || box.top < 0 || box.bottom > headerBox.bottom + 1;
          }).map(node => node.getAttribute('aria-label') || node.textContent.trim());
          const heading = document.querySelector('main h1').getBoundingClientRect();
          resolve({obscured, contentClear:heading.top >= headerBox.bottom - 1});
        });
        observer.observe(bar, {childList:true, subtree:true});
      }),
    }));
    const activate = () => touch ? signOut.tap() : signOut.click();
    await activate();
    await header.getByRole('alert').filter({hasText:'Sign out failed'}).waitFor();
    const result = await probe.evaluate(value => value.shown);
    assert.deepEqual(result.obscured, [], `Header controls are clipped or covered at ${viewport.width}px`);
    assert(result.contentClear, `Sign-out feedback covers page content at ${viewport.width}px`);
    await activate();
    await page.getByRole('heading', {name:'Sign in to Zasp'}).waitFor();
    assert.equal(attempts, 2);
  } finally {
    await context.close();
  }
}
