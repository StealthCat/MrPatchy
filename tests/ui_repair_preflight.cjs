const assert=require('assert/strict');
// Advisory preflight in the package recovery review (#2505, #342). It never blocks the repair or changes its request.
module.exports=async(page,hosts)=>{
 const now=Date.now()/1000,id=hosts[0].id;let answer=null,repairs=0,release;
 const preflight=async route=>{if(answer==='hold'){await new Promise(resolve=>release=resolve);return route.fulfill({json:{state:'clear',threshold_percent:10,collected:now,warnings:[],gaps:[]}}).catch(()=>{});}
  if(answer==='fail')return route.fulfill({status:403,json:{detail:'Forbidden'}});return route.fulfill({json:answer});};
 const repair=async route=>{repairs++;assert.equal(route.request().method(),'POST');assert.equal(route.request().postData()||'','');await route.fulfill({json:{job_id:'repair-1'}});};
 await page.route('**/api/hosts/'+id+'/patch-preflight',preflight);
 await page.route('**/api/hosts/'+id+'/actions/repair',repair);
 const manage=async()=>{if(await page.evaluate(()=>document.querySelector('#modal').open))await page.keyboard.press('Escape');await page.locator('[data-nav=servers]').click();// The previous overview can still show the same name twice during navigation.
  const card=page.locator('.server-directory-card').filter({has:page.locator('.server-name[href="#servers/'+id+'/overview"]')});
  await card.getByRole('button',{name:'Manage ↗'}).click();await page.locator('#repair-packages').waitFor();};
 try{
  // Warning: the fixed server text is shown, escaped, and the repair request is unchanged.
  answer={state:'attention',threshold_percent:10,collected:now-60,warnings:[{code:'var-space-low',title:'The /var file system space is low',guidance:'Free space under /var. <b>x</b>',available_percent:2}],gaps:['These warnings are advisory.']};
  await manage();await page.locator('#repair-packages').click();await page.locator('#confirm-repair').waitFor();
  const summary=page.locator('#modal-body .preflight-summary');
  assert.equal(await summary.getAttribute('data-preflight-state'),'attention');
  assert.equal(await summary.getAttribute('role'),'alert');
  assert.match(await summary.innerText(),/The \/var file system space is low · 2% available/);
  assert.match(await summary.innerText(),/These warnings are advisory\./);
  assert.equal(await page.locator('#modal-body b').count(),0);
  assert.equal(await page.locator('#confirm-repair').isEnabled(),true);
  await page.locator('#confirm-repair').click();
  await page.locator('#toast').filter({hasText:'Package recovery queued'}).waitFor({state:'visible'});
  assert.equal(repairs,1);
  // Failed: the review continues with the unavailable note.
  answer='fail';await manage();await page.locator('#repair-packages').click();await page.locator('#confirm-repair').waitFor();
  assert.equal(await summary.getAttribute('data-preflight-state'),'unavailable');
  assert.match(await summary.innerText(),/could not be loaded/);
  await page.keyboard.press('Escape');
  // Held: the review opens within the deadline as unavailable.
  answer='hold';await manage();const started=Date.now();await page.locator('#repair-packages').click();
  await page.locator('#confirm-repair').waitFor({timeout:8000});assert.ok(Date.now()-started<8000);
  assert.equal(await summary.getAttribute('data-preflight-state'),'unavailable');
  release?.();await page.keyboard.press('Escape');
  // Stale: a preflight that settles after the dialog closed never reopens the review.
  release=null;await manage();await page.locator('#repair-packages').click();await page.keyboard.press('Escape');
  await page.waitForTimeout(2600);
  assert.equal(await page.evaluate(()=>document.querySelector('#modal').open),false);
  assert.equal(await page.locator('#confirm-repair').count(),0);
  assert.equal(repairs,1);
 }finally{release?.();await page.unroute('**/api/hosts/'+id+'/patch-preflight',preflight);await page.unroute('**/api/hosts/'+id+'/actions/repair',repair);}
};
