const assert=require('assert/strict');
// Deferred plans by purpose show how long the oldest plan has been queued (#2767).
module.exports=async(page,capture)=>{
 const now=Date.now()/1000;let mode='present';
 const base={pending:0,active:0,queued:0,ready:0,blocked:0,paused:0,hourly_limit:20,recent_attempts:0,worker_seen:now,enabled:true,
  reason:'backoff',message:'Advisory AI planning is queued until shared AI eligibility.',retry_at:now+600,last_error:'',
  plan_deferred:3,plan_ready:0,plan_next_at:now+600,plan_next_eligible_at:now+600};
 const rows={
  present:{'release-plan':{deferred:0,ready:0,next_at:null,oldest_queued_at:null},
   'security-plan':{deferred:2,ready:0,next_at:now+600,oldest_queued_at:now-(3*3600+7*60+5)},
   'startup-plan':{deferred:1,ready:0,next_at:now+900,oldest_queued_at:now-90}},
  legacy:{'release-plan':{deferred:0,ready:0,next_at:null},'security-plan':{deferred:2,ready:0,next_at:now+600},'startup-plan':{deferred:1,ready:0,next_at:now+900}},
  malformed:{'release-plan':{deferred:0,ready:0,next_at:null,oldest_queued_at:now-60},
   'security-plan':{deferred:2,ready:0,next_at:now+600,oldest_queued_at:'<img src=x onerror=window.__planAgeInjected=true>'},
   'startup-plan':{deferred:1,ready:0,next_at:now+900,oldest_queued_at:-5}},
 };
 const status=route=>route.fulfill({json:{...base,plan_oldest_queued_at:mode==='present'?now-(3*3600+7*60+5):null,plan_deferred_by_action:rows[mode]}});
 const list=route=>route.fulfill({json:[]});
 await page.route('**/api/investigation-status',status);await page.route('**/api/investigations?*',list);
 try{
  await page.goto(new URL('/#investigations',page.url()).href);await page.reload();
  const card=page.locator('#content .card').filter({has:page.getByRole('heading',{name:'AI worker status',exact:true})});
  await card.getByText('3 plans deferred',{exact:false}).waitFor();
  await card.getByText('Deferred plans by purpose',{exact:true}).click();
  const item=label=>card.locator('li').filter({hasText:label});
  assert.match(await item('Incident plans').innerText(),/2 deferred · 0 queue-ready · oldest queued since .+ \(about 3h 7m ago\) · Recorded retry/);
  assert.match(await item('Startup plans').innerText(),/oldest queued since .+ \(about 1m ago\)/);
  assert.doesNotMatch(await item('Release plans').innerText(),/queued since/);
  assert.match(await card.innerText(),/Queued-since times are job age, not time since the latest deferral\./);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   await capture('ai-plan-queue-age-'+width);
  }
  await page.setViewportSize({width:1440,height:1000});
  for(mode of ['legacy','malformed']){
   await page.reload();
   await card.getByText('3 plans deferred',{exact:false}).waitFor();
   await card.getByText('Deferred plans by purpose',{exact:true}).click();
   await item('Incident plans').waitFor();
   for(const label of ['Release plans','Incident plans','Startup plans'])assert.doesNotMatch(await item(label).innerText(),/queued since/);
  }
  assert.equal(await page.locator('#content img[src=x]').count(),0);
  assert.equal(await page.evaluate(()=>window.__planAgeInjected),undefined);
 }finally{
  await page.unroute('**/api/investigation-status',status);await page.unroute('**/api/investigations?*',list);
 }
};
