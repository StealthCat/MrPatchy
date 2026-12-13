const assert=require('assert/strict');
module.exports=async(page,capture=async()=>{})=>{
 const go=path=>page.goto(new URL('/#settings'+path,page.url()).href);
 const nav=page.locator('.settings-nav');
 let requests=0,release,finished;
 const done=new Promise(resolve=>{finished=resolve;});
 const pending=new Promise(resolve=>{release=resolve;});
 const outage=async route=>{
  requests++;
  if(requests===1)await pending;
  try{await route.fulfill({status:503,json:{detail:'Temporary outage <b>retry</b>'}});}finally{finished();}
 };
 await page.route('**/api/settings',outage);
 try{
  await go('/patching');
  await page.locator('#settings-section [role=status]').filter({hasText:'Loading'}).waitFor();
  await nav.locator('a[href="#settings/database"]').click();
  await page.locator('#database-form').waitFor();
  release();await done;
  await go('');
  await page.locator('#settings-search').waitFor();
  assert.equal(requests,1);
  await page.locator('#settings-search').fill('repository checks');
  await page.locator('#settings-search').press('Enter');
  await page.locator('#retry-settings-section').waitFor();
  await page.locator('#settings-section').getByText('Temporary outage <b>retry</b>',{exact:false}).waitFor();
  assert.equal(await page.locator('#settings-section b').count(),0);
  assert.equal(await nav.isVisible(),true);
 }finally{release();if(requests)await done;await page.unroute('**/api/settings',outage);}
 await page.locator('#retry-settings-section').click();
 const minutes=page.locator('[name=repo_minutes]');
 await minutes.waitFor();
 const before=await minutes.inputValue();
 const edit=before==='51'?'52':'51';
 await minutes.fill(edit);
 const reject=route=>route.fulfill({status:422,json:{detail:'Check policy values'}});
 await page.route('**/api/settings/patching',reject);
 try{
  await page.locator('#patch-settings-form [type=submit]').click();
  await page.locator('#section-save-result').filter({hasText:'Check policy values'}).waitFor();
  assert.equal(await minutes.inputValue(),edit);
  assert.equal(await minutes.isEnabled(),true);
 }finally{await page.unroute('**/api/settings/patching',reject);}
 await minutes.fill(before);
 for(const width of [390,768,1440]){
  await page.setViewportSize({width,height:960});
  await go('/patching');
  await minutes.waitFor();
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  await page.evaluate(()=>window.scrollTo(0,0));
  await capture('accept-patch-'+width);
 }
 const summary=page.locator('.policy-help summary');
 await summary.focus();await summary.press('Enter');
 await page.locator('.policy-help p').first().waitFor();
 const filter=page.locator('#settings-nav-filter');
 await filter.fill('daily cap');
 await filter.press('Enter');
 await page.locator('#ai-settings-form').waitFor();
 await filter.fill('csv');
 await filter.press('Enter');
 await page.locator('#ai-spend-history').waitFor();
 await go('/constructor');
 await page.locator('#settings-search').waitFor();
 await go('/ai/toString');
 await page.locator('#ai-model-form').waitFor();
 await go('');
 await page.locator('#settings-search').waitFor();
};
