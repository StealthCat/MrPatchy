const assert = require('node:assert/strict');

module.exports = async function overviewLoading(page) {
  const host = {id:'overview-fixture', name:'Overview fixture', address:'192.0.2.51',
    port:22, state:'online', enabled:true, integrity:[], last_seen:Date.now()/1000};
  const summary = {host, system:{machine_id:'fixture-machine'}, collector:{},
    counts:{packages:12, held:0, updates:2, overdue:1, unapproved:0, pending_ai:0}, jobs:{}};
  const url = new URL('/', page.url()).href;
  const path = '**/api/hosts/' + host.id + '/*';
  let releaseSpool, releaseSummary, summaryCalls = 0, spoolCalls = 0;
  const spoolGate = new Promise(resolve => { releaseSpool = resolve; });
  const summaryGate = new Promise(resolve => { releaseSummary = resolve; });
  const hosts = route => route.fulfill({json:[host]});
  const detail = async route => {
    if (route.request().url().endsWith('/summary')) {
      if (++summaryCalls === 2) await summaryGate;
      return route.fulfill({json:summary});
    }
    if (route.request().url().endsWith('/spool-health')) {
      if (++spoolCalls === 1) {
        await spoolGate;
        return route.fulfill({status:503, json:{detail:'Telemetry temporarily unavailable'}});
      }
      return route.fulfill({json:{status:'unavailable', reason:'No stored spool counters.'}});
    }
    return route.fallback();
  };
  await page.route('**/api/hosts', hosts);
  await page.route(path, detail);
  try {
    await page.goto(url + '#servers/' + host.id + '/overview');
    await page.getByText('fixture-machine', {exact:true}).waitFor({timeout:5000});
    await page.getByText('Loading spool health…', {exact:true}).waitFor();
    await page.evaluate(() => {void refreshInBackground();});
    releaseSpool();
    await page.getByRole('button', {name:'Retry spool health'}).click();
    await page.locator('[data-spool-health=unavailable]').waitFor();
    assert.equal(summaryCalls, 1, 'retry and concurrent polling must leave the summary alone');

    // Quiet refresh retains readable data while the summary request is in flight.
    await page.evaluate(() => {void refreshInBackground();});
    await page.locator('[data-overview-panel=summary][aria-busy=true]').waitFor();
    await page.getByText('fixture-machine', {exact:true}).waitFor();
    await page.locator('[data-overview-panel=spool][data-loaded]').waitFor();
    await page.evaluate(() => {void refreshInBackground();});
    const skip = page.getByRole('link', {name:'Skip to workspace'});
    for (const hash of ['#files', '#overview/files']) {
      await page.goto(url + hash);
      // Both routes share a heading; wait for the new route, not its predecessor.
      await page.waitForFunction(expected => activeRender === 0 && page === expected,
        hash === '#files' ? 'files' : 'overview');
      await page.getByRole('heading', {name:'File status', level:1}).waitFor();
      await skip.focus();
      await page.keyboard.press('Enter');
      assert.equal(await page.evaluate(() => document.activeElement.id), 'page-title');
      assert.equal(new URL(page.url()).hash, hash);
    }
    releaseSummary();
    assert.equal(summaryCalls, 2);
    // A loading screen or older view may have no page heading yet.
    await page.locator('#page-title').evaluate(title => title.removeAttribute('id'));
    await skip.focus();
    await page.keyboard.press('Enter');
    assert.equal(await page.evaluate(() => document.activeElement.id), 'content');
    assert.equal(new URL(page.url()).hash, '#overview/files');
    assert.equal(await page.getByText('fixture-machine', {exact:true}).count(), 0);
  } finally {
    releaseSpool(); releaseSummary();
    await page.unroute(path, detail);
    await page.unroute('**/api/hosts', hosts);
  }
};
