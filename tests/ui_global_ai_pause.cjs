const assert = require('node:assert/strict');

module.exports = async function globalPause(page) {
  const url = new URL('/#settings/ai', page.url()).href;
  let paused = false, discovery = 0;
  const settings = route => route.fulfill({json:{
    ai_integration_paused:paused, ai_pause_revision:'original',
    ai_enabled:true, ai_model:'fixture', api_key_configured:true, ai_control_mode:'rate',
    ai_rate_per_hour:20,ai_daily_cap_usd:10,ai_budget_timezone:'UTC',ai_daily_cap_warning_percent:80
  }});
  const models = route => {
    discovery++;
    return route.fulfill({json:{models:['fixture']}});
  };
  const routes = [['**/api/settings',settings],['**/api/settings/ai-models',models]];
  for (const [path,handler] of routes) await page.route(path,handler);
  try {
    await page.goto(url);
    await page.locator('#ai-model-status').filter({hasText:'available model IDs loaded'}).waitFor();
    assert.equal(await page.locator('#ai-pause-toggle').count(),0);
    paused=true;
    await page.reload();
    await page.locator('#ai-model-status').filter({hasText:'AI is paused'}).waitFor();
    assert.equal(await page.locator('#ai-test').isEnabled(),false);
    assert.equal(await page.locator('#ai-model-refresh').isEnabled(),false);
    assert.equal(discovery,1);
    await page.goto(url+'/limits');
    const enable=page.getByRole('checkbox',{name:'Enable AI',exact:true});
    await enable.waitFor();
    assert.equal(await enable.isChecked(),false);
    assert.equal(await page.locator('#ai-legacy-pause').isVisible(),true);
    paused=false;
    await page.reload();
    await page.locator('#ai-settings-form').waitFor();
    assert.equal(await enable.isChecked(),true);
    assert.equal(await page.locator('#ai-legacy-pause').isVisible(),false);
  } finally {
    for (const [path,handler] of routes) await page.unroute(path,handler);
  }
};
