const assert=require('assert/strict');
// A failed, blocked or missed patch attempt shows on the dashboard, Servers and the server page (#3283).
module.exports=async(page,host)=>{
 const hostile='<img src=x onerror=window.patchInjected=1>';
 const refusal='Pre-patch health failed: automatic reboot/rollback requires clean service health; no package changes attempted: ["logrotate.service"]'+hostile;
 const item={host_id:host,name:'ignored',state:'failed',label:'Patching failed',at:Date.now()/1000-600,source:'schedule',schedule_id:'s1',schedule_name:'Nightly'+hostile,job_id:'j1',
  summary:'Patching did not run: logrotate.service is in a failed state. No package changes were attempted.',detail:refusal,units:['logrotate.service']};
 let body={items:[item],total:1,more:0},status=200;
 const route=r=>status===200?r.fulfill({json:body}):r.fulfill({status,json:{detail:'unavailable'}});
 await page.route('**/api/patch-attention',route);
 const go=async hash=>{await page.evaluate(h=>{location.hash=h;return render();},hash);};
 try{
  await go('#overview');
  const card=page.locator('[data-fleet-patching="review"]');await card.waitFor();
  const text=await card.innerText();
  assert.match(text,/Patching attention/);assert.match(text,/1 server\b/);
  assert.match(text,/Patching did not run: logrotate\.service is in a failed state/);
  assert.match(text,/Schedule “Nightly/);
  for(const tab of ['overview','patching','packages'])assert.equal(await card.locator('a[href="#servers/'+host+'/'+tab+'"]').count(),1);
  assert.equal(await card.evaluate(node=>node.scrollWidth<=node.clientWidth+1),true,'dashboard card overflows');

  // Server attention carries the outcome too, next to any contact gap.
  await go('#overview/review');
  await page.locator('#fleet-review-cards .fleet-observation',{hasText:'logrotate.service is in a failed state'}).first().waitFor();

  await go('#servers');
  const badge=page.locator('[data-server-patch="failed"]');await badge.first().waitFor();
  assert.match(await badge.first().innerText(),/Patching failed[\s\S]*logrotate\.service is in a failed state/);

  await go('#servers/'+host);
  const notice=page.locator('[data-patch-attention="failed"]');await notice.waitFor();
  assert.equal(await notice.getByText('Review patching timeline →').getAttribute('href'),'#servers/'+host+'/patching');
  assert.equal(await notice.getByText('Review packages →').getAttribute('href'),'#servers/'+host+'/packages');
  const shown=await notice.innerText();
  assert.match(shown,/Patching failed · Schedule “Nightly/);
  assert.match(shown,/Failed units named: logrotate\.service/);
  assert.match(shown,/starts and retries nothing/);
  await notice.locator('pre').waitFor({state:'visible'});
  assert.match(await notice.locator('pre').innerText(),/no package changes attempted: \["logrotate\.service"\]/);
  assert.equal(await notice.evaluate(node=>node.scrollWidth<=node.clientWidth+1),true,'server notice overflows');
  await notice.locator('summary').click();
  await notice.locator('pre').waitFor({state:'hidden'});
  // The notice follows the server across tabs.
  await go('#servers/'+host+'/history');
  await page.locator('[data-patch-attention="failed"] pre').waitFor({state:'visible'});
  assert.equal(await page.evaluate(()=>window.patchInjected),undefined,'recorded text was interpreted as markup');
  assert.equal(await page.locator('[data-patch-attention] img, [data-fleet-patching] img').count(),0);

  body={items:[{...item,state:'blocked',label:'Patching blocked',detail:'Recovery policy differs from the approved schedule.'}],total:1,more:0};
  await go('#servers/'+host+'/packages');
  const reason=page.locator('[data-patch-attention="blocked"] pre');
  await reason.waitFor({state:'visible'});
  assert.equal(await reason.innerText(),body.items[0].detail);

  // A failure outside the first results page must still reach the server.
  body={items:[{...item,host_id:'first'}],total:2,more:1};
  const second=r=>r.fulfill({json:{items:[item],total:2,more:0}});
  await page.route('**/api/patch-attention?offset=1',second);
  try{
   await go('#servers/'+host);
   await page.locator('[data-patch-attention="failed"]').waitFor();
  }finally{await page.unroute('**/api/patch-attention?offset=1',second);}
  // A clean fleet says so; a server page shows no notice.
  body={items:[],total:0,more:0};
  await go('#overview');await page.locator('[data-fleet-patching="ok"]').waitFor();
  await go('#servers/'+host);await page.locator('#server-tab-body').waitFor();
  assert.equal(await page.locator('[data-patch-attention]').count(),0);
  // A failed read is stated, never shown as "nothing wrong".
  status=503;
  await go('#overview');
  assert.match(await page.locator('[data-fleet-patching="unavailable"]').innerText(),/could not be loaded[\s\S]*not evidence that patching succeeded/);
  // The Servers list and the server page say so too; an absent notice alone would read as a clean server (#3421).
  const unavailable=page.locator('[data-patch-outcomes="unavailable"]');
  for(const hash of ['#servers','#servers/'+host,'#servers/'+host+'/patching']){
   await go(hash);await page.locator(hash==='#servers'?'#server-list-count':'#server-tab-body').waitFor();
   assert.equal(await unavailable.count(),1,hash+' hides the failed read');
   assert.match(await unavailable.innerText(),/could not be loaded[\s\S]*not evidence that patching succeeded/);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,hash+' scrolls sideways');
  }
  assert.equal(await page.locator('[data-server-patch],[data-patch-attention]').count(),0);
  // A successful read restores the plain pages.
  status=200;
  for(const hash of ['#servers','#servers/'+host]){await go(hash);await page.locator(hash==='#servers'?'#server-list-count':'#server-tab-body').waitFor();assert.equal(await unavailable.count(),0,hash+' keeps the unavailable text');}
 }finally{
  await page.unroute('**/api/patch-attention',route);
  await go('#overview');
 }
};
