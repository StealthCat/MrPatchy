const assert=require('assert/strict');

module.exports=async(page,capture)=>{
 const path='/settings/ai-connections',url=new URL('/#settings/ai/usage',page.url()).href;
 const request=(method='GET',body)=>page.evaluate(({path,method,body})=>api(path,method,body),{path,method,body});
 const baseline=await request();
 await page.goto(url);
 const form=page.locator('#ai-staged-models-form');
 await form.waitFor({timeout:5000});
 const field=form.getByRole('textbox',{name:'First-pass behavior triage'});
 const status=form.getByRole('status');
 const save=form.getByRole('button',{name:'Save staged models'});
 assert.equal(await form.getByRole('textbox').count(),6);
 assert.match(await form.textContent(),/Live requests continue to use/);
 const liveRow=page.getByRole('row').filter({has:page.getByRole('cell',{name:'First-pass behavior triage',exact:true})});
 const liveModel=baseline.features.find(feature=>feature.id==='triage_first').model||'None';
 assert.equal(await liveRow.locator('code').textContent(),liveModel);

 await field.fill('unpriced-example');
 await save.click();
 await status.filter({hasText:'no verified price'}).waitFor();
 assert.equal(await field.inputValue(),'unpriced-example');
 assert.deepEqual((await request()).staged_feature_routes,baseline.staged_feature_routes);

 await field.fill('gpt-4.1-mini');
 await field.press('Enter');
 await status.filter({hasText:'Staged models saved'}).waitFor();
 assert.equal(await field.evaluate(input=>document.activeElement===input),true);
 const saved=await request();
 assert.equal(saved.staged_feature_routes.overrides.triage_first,'gpt-4.1-mini');
 assert.deepEqual(saved.features,baseline.features);
 await page.reload();
 await field.waitFor();
 assert.equal(await field.inputValue(),'gpt-4.1-mini');

 // Make a real edit through the API after the form has loaded. A stale save
 // must keep the attempted value visible and leave the newer selection intact.
 await request('PUT',{expected_revision:saved.staged_feature_routes.revision,
  overrides:{...saved.staged_feature_routes.overrides,triage_first:'gpt-4o-mini'}});
 await field.fill('gpt-4.1');
 await save.click();
 await status.filter({hasText:'The staged model overrides changed'}).waitFor();
 assert.equal(await field.inputValue(),'gpt-4.1');
 assert.equal((await request()).staged_feature_routes.overrides.triage_first,'gpt-4o-mini');
 await form.getByRole('button',{name:'Discard edits and reload'}).click();
 await page.waitForFunction(()=>document.querySelector('#ai-staged-models-form [name=triage_first]')?.value==='gpt-4o-mini');
 assert.equal(await field.evaluate(input=>document.activeElement===input),true);

 for(const width of [320,768,1440]){
  await page.setViewportSize({width,height:1000});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'viewport overflow at '+width);
  assert.ok(await field.isVisible());
  await capture?.('settings-staged-ai-models-'+width);
 }
 await field.fill('');
 await save.click();
 await status.filter({hasText:'Staged models saved'}).waitFor();
 assert.deepEqual((await request()).staged_feature_routes.overrides,baseline.staged_feature_routes.overrides);
};
