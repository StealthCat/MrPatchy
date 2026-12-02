const assert = require('node:assert/strict');

module.exports = async function globalPause(page) {
  const url = new URL('/#settings/ai', page.url()).href;
  let paused = false, revision = '', discovery = 0;
  const writes = [];
  const settings = route => route.fulfill({json:{
    ai_integration_paused:paused, ai_pause_revision:revision,
    ai_enabled:true, ai_model:'fixture', api_key_configured:true, ai_control_mode:'rate'
  }});
  const models = route => {
    discovery++;
    return route.fulfill({json:{models:['fixture']}});
  };
  const toggle = route => {
    const body = route.request().postDataJSON();
    writes.push(body);
    if (body.expected_revision !== revision) {
      return route.fulfill({status:409, json:{detail:'AI pause setting changed.'}});
    }
    paused = body.paused;
    revision = 'revision-' + writes.length;
    return route.fulfill({json:{paused, revision}});
  };
  const routes = [['**/api/settings',settings],['**/api/settings/ai-pause',toggle],['**/api/settings/ai-models',models]];
  for (const [path,handler] of routes) await page.route(path,handler);
  try {
    await page.goto(url);
    const pause = page.getByRole('button',{name:'Pause all AI',exact:true});
    const resume = page.getByRole('button',{name:'Resume AI integration',exact:true});
    await page.locator('#ai-model-status').filter({hasText:'available model IDs loaded'}).waitFor();
    await page.getByLabel('Model ID',{exact:true}).selectOption('__manual__');
    await page.getByLabel('Exact model ID').fill('unsaved-fixture');
    await pause.focus();
    await page.keyboard.press('Enter');
    await resume.waitFor();
    assert.equal(await page.getByLabel('Exact model ID').inputValue(),'unsaved-fixture');
    assert.equal(await page.locator('#ai-test').isEnabled(),false);
    assert.equal(await page.locator('#ai-model-refresh').isEnabled(),false);
    page.once('dialog', dialog => dialog.accept());
    await page.reload();
    await resume.waitFor();
    assert.equal(discovery,1);
    assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
    revision = 'other-admin'; // A second administrator changed the saved revision.
    await resume.click();
    await page.locator('#ai-pause-feedback').filter({hasText:'changed'}).waitFor();
    assert.equal(paused,true);
    await resume.click();
    await pause.waitFor();
    assert.equal(await page.locator('#ai-test').isEnabled(),true);
    assert.equal(await page.locator('#ai-model-refresh').isEnabled(),true);
    assert.deepEqual(writes,[
      {paused:true,expected_revision:''},{paused:false,expected_revision:'revision-1'},
      {paused:false,expected_revision:'other-admin'}
    ]);
  } finally {
    for (const [path,handler] of routes) await page.unroute(path,handler);
  }
};
