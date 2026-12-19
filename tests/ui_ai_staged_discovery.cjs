const assert=require('node:assert/strict');
module.exports=async page=>{
 const usage=new URL('/#settings/ai/usage',page.url()).href;
 const baseline=await page.evaluate(()=>api('/settings/ai-connections'));
 baseline.connections[0].credential_saved=true;
 let paused=false,calls=0,release;
 const wait=new Promise(resolve=>{release=resolve;});
 const routes=[
  ['**/api/settings/ai-connections',route=>route.fulfill({json:{...baseline,ai_integration_paused:paused}})],
  ['**/api/settings/ai-models',async route=>{
   calls++;
   if(calls===1)await wait;
   return calls===2?route.fulfill({status:502,json:{detail:'Offline'}}):
    route.fulfill({json:{models:['gpt-4.1-mini','ft:private:model','ft:private:model','a'.repeat(100)]}});
  }]
 ];
 for(const pair of routes)await page.route(...pair);
 try{
  // The preceding editor test can leave this same hash mounted with its real connection.
  if(page.url()===usage)await page.reload();
  else await page.goto(usage);
  const form=page.locator('#ai-staged-models-form'),field=form.locator('select').first();
  await field.selectOption('gpt-4.1-mini');
  release();
  await form.getByText(/3 models listed/).waitFor();
  assert.equal(await field.inputValue(),'gpt-4.1-mini');
  assert.equal(await form.locator('option[value="ft:private:model"]').count(),6);
  assert.equal(await form.locator('option[value="gpt-4.1-mini"]').count(),6);
  await field.selectOption('ft:private:model');
  const warning=form.locator('[data-model-pricing]');
  await warning.getByText(/cannot calculate spend for ft:private:model/).waitFor();
  assert.match(await warning.innerText(),/excluded from spend totals and the daily cap/);
  await form.getByLabel('Filter models').fill('4.1-mini');
  assert.equal(await field.inputValue(),'ft:private:model');
  assert.equal(await form.locator('option[value="ft:private:model"]').count(),1);
  await form.getByLabel('Filter models').fill('');
  await form.getByText('Refresh models').click();
  await form.getByText(/Could not refresh/).waitFor();
  assert.equal(await field.inputValue(),'ft:private:model');
  await page.setViewportSize({width:320,height:800});
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
  paused=true;
  await page.reload();
  await form.getByText(/AI is paused/).waitFor();
  assert(await form.getByText('Refresh models').isDisabled());
  assert.equal(calls,2);
 }finally{
  release();
  for(const pair of routes)await page.unroute(...pair);
  await page.setViewportSize({width:1440,height:1000});
  await page.goto(new URL('/#overview',page.url()).href);
 }
};
