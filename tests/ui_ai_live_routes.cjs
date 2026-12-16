const assert=require('assert/strict');

// Settings → AI & models: activate a staged model for a live-routed feature,
// see the effective model and its source, survive a stale staged revision and
// return the feature to the inherited default (#1939).
module.exports=async(page,capture)=>{
 const path='/settings/ai-connections',url=new URL('/#settings/ai/usage',page.url()).href;
 const request=(method='GET',body,target=path)=>page.evaluate(({target,method,body})=>api(target,method,body),{target,method,body});
 const baseline=await request();
 assert.ok(baseline.live_routing_features.includes('startup_plan'));
 assert.deepEqual(baseline.active_feature_routes.overrides,{});
 await page.goto(url);
 const routes=page.locator('#ai-live-routes-form');
 await routes.waitFor({timeout:5000});
 const status=routes.getByRole('status');
 const apply=routes.getByRole('button',{name:'Apply live routes'});
 const startup=routes.getByRole('checkbox',{name:/Startup-file plans/});
 assert.equal(await routes.getByRole('checkbox').count(),baseline.live_routing_features.length);
 assert.equal(await startup.isDisabled(),true,'no staged model to activate yet');
 const row=name=>page.getByRole('row').filter({has:page.getByRole('cell',{name,exact:true})});
 const defaultModel=baseline.connections[0].default_model||'None';
 assert.equal(await row('Startup-file plans').locator('code').textContent(),defaultModel);
 await row('Startup-file plans').getByRole('cell',{name:'Inherits default'}).waitFor();
 for(const feature of ['First-pass behavior triage','Update scoring']){
  await row(feature).getByRole('cell',{name:'Inherits default'}).waitFor();
 }
 const followup=row('Follow-up triage');
 await followup.getByRole('cell',{name:'Inherits default'}).waitFor();
 assert.equal(await followup.locator('code').textContent(),defaultModel);

 // Saving a staged model enables its activation without changing live routing.
 const staged=page.locator('#ai-staged-models-form');
 await staged.getByRole('combobox',{name:'Startup-file plans'}).selectOption('gpt-4.1-mini');
 await staged.getByRole('button',{name:'Save staged models'}).click();
 await staged.getByRole('status').filter({hasText:'Staged models saved'}).waitFor();
 assert.equal(await startup.isEnabled(),true);
 assert.match(await routes.textContent(),/staged gpt-4\.1-mini · live now default/);
 assert.deepEqual((await request()).active_feature_routes,baseline.active_feature_routes);

 // An unsaved staged draft survives a successful apply and is not activated.
 const draft=staged.getByRole('combobox',{name:'Startup-file plans'});
 await draft.selectOption('gpt-4.1');
 await startup.check();
 await apply.click();
 await status.filter({hasText:'Live routes applied.'}).waitFor();
 assert.equal(await draft.inputValue(),'gpt-4.1');
 const applied=await request();
 assert.deepEqual(applied.active_feature_routes.overrides,{startup_plan:'gpt-4.1-mini'});
 assert.equal(await row('Startup-file plans').locator('code').textContent(),'gpt-4.1-mini');
 await row('Startup-file plans').getByRole('cell',{name:'Feature override'}).waitFor();
 assert.equal(await startup.isChecked(),true);
 assert.equal(await apply.evaluate(button=>document.activeElement===button),true);

 // A staged edit made elsewhere after the page loaded must not be activated blindly.
 await request('PUT',{expected_revision:applied.staged_feature_routes.revision,
  overrides:{...applied.staged_feature_routes.overrides,startup_plan:'gpt-4o-mini'}});
 await startup.uncheck();
 await apply.click();
 await status.filter({hasText:'The staged model overrides changed'}).waitFor();
 assert.equal(await apply.isDisabled(),true);
 assert.deepEqual((await request()).active_feature_routes,applied.active_feature_routes);
 assert.equal(await draft.inputValue(),'gpt-4.1');
 await routes.getByRole('button',{name:'Reload routes'}).click();
 await page.waitForFunction(()=>/staged gpt-4o-mini · live now gpt-4\.1-mini \(override\)/.test(document.querySelector('#ai-live-routes-form')?.textContent||''));
 await status.filter({hasText:'Routes reloaded.'}).waitFor();
 // Reloading routes must not replace the staged draft, and the staged editor
 // keeps its own revision: saving the draft over the newer staged edit is a 409.
 assert.equal(await draft.inputValue(),'gpt-4.1');
 await staged.getByRole('button',{name:'Save staged models'}).click();
 await staged.getByRole('status').filter({hasText:'The staged model overrides changed'}).waitFor();
 assert.equal(await draft.inputValue(),'gpt-4.1');
 assert.equal((await request()).staged_feature_routes.overrides.startup_plan,'gpt-4o-mini');
 await staged.getByRole('button',{name:'Discard edits and reload'}).click();
 await page.waitForFunction(()=>document.querySelector('#ai-staged-models-form [name=startup_plan]')?.value==='gpt-4o-mini');

 for(const width of [320,768,1440]){
  await page.setViewportSize({width,height:1000});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'viewport overflow at '+width);
  assert.ok(await startup.isVisible());
  await capture?.('settings-ai-live-routes-'+width);
 }

 // Unchecking returns the feature to the inherited default.
 await startup.uncheck();
 await apply.click();
 await status.filter({hasText:'Live routes applied.'}).waitFor();
 assert.deepEqual((await request()).active_feature_routes.overrides,{});
 await row('Startup-file plans').getByRole('cell',{name:'Inherits default'}).waitFor();
 const beforeTriage=await request();
 await request('PUT',{expected_revision:beforeTriage.staged_feature_routes.revision,overrides:{triage_first:'gpt-4.1-mini',triage_followup:'gpt-4o-mini'}});
 await page.reload();
 const first=routes.getByRole('checkbox',{name:/First-pass behavior triage/});
 await first.check();
 await apply.click();
 await row('First-pass behavior triage').getByRole('cell',{name:'Feature override'}).waitFor();
 await followup.getByRole('cell',{name:'Inherits default'}).waitFor();
 assert.equal(await followup.locator('code').textContent(),defaultModel);
 const second=routes.getByRole('checkbox',{name:/Follow-up triage/});
 await second.check();
 await apply.click();
 await followup.getByRole('cell',{name:'Feature override'}).waitFor();
 assert.equal(await followup.locator('code').textContent(),'gpt-4o-mini');
 assert.equal(await row('First-pass behavior triage').locator('code').textContent(),'gpt-4.1-mini');
 await second.uncheck();
 await first.uncheck();
 await apply.click();
 await row('First-pass behavior triage').getByRole('cell',{name:'Inherits default'}).waitFor();
 assert.equal(await followup.locator('code').textContent(),defaultModel);
 const current=await request();
 await request('PUT',{expected_revision:current.staged_feature_routes.revision,overrides:baseline.staged_feature_routes.overrides});
};
