const assert=require('assert/strict');
// The Investigations page shows the shared AI start-gate snapshot (#727, API from #546).
module.exports=async(page,capture)=>{
 const now=Date.now()/1000;let mode='open',requests=0;
 const limitations=['A call-specific conservative price quote can still refuse capped admission.','Provider policy, finite concurrency, per-server pause and lifecycle checks still apply.'];
 const snapshots={
  open:{generated_at:now,mode:'rate',can_start_now:true,next_start_at:null,blockers:[],limitations},
  finite:{generated_at:now,mode:'rate_and_daily',can_start_now:false,next_start_at:now+1800,blockers:[
   {code:'provider_backoff',message:'Provider Retry-After floor is active.',next_at:now+600,recheck_at:null},
   {code:'rate_throttle',message:'The shared smooth-rate throttle is waiting for its next start.',next_at:now+1800,recheck_at:null}],limitations},
  indefinite:{generated_at:now,mode:'daily_cap',can_start_now:false,next_start_at:null,blockers:[
   {code:'disabled',message:'Central AI provider calls are disabled by an administrator.',next_at:null,recheck_at:null},
   {code:'daily_cap',message:'The daily spend cap has no remaining recorded headroom; retained prior windows make the configured reset a recheck boundary only.',next_at:null,recheck_at:now+7200},
   {code:'daily_cap_below_minimum',message:'The daily spend cap of $0.01 is smaller than the smallest conservative reservation of $0.08015 that any paid AI call with the saved model needs, so no paid call can be admitted and the daily reset does not help. Raise the cap, change the model or change the mode.',next_at:null,recheck_at:null}],limitations},
  paused:{generated_at:now,mode:'rate',can_start_now:false,next_start_at:null,blockers:[
   {code:'paused',message:'AI integration is paused for this workspace. Resume it in Settings → AI & models to send new provider requests.',next_at:null,recheck_at:null}],limitations},
  legacy:{generated_at:now,mode:'legacy',can_start_now:true,next_start_at:null,blockers:[],limitations,purpose_limits:[
   {purpose:'triage',limit:20,used:20,state:'exhausted',next_at:now+900},
   {purpose:'update_scoring',limit:20,used:3,state:'disabled',next_at:null},
   {purpose:'automatic_plans',limit:10,used:2,state:'available',next_at:null},
   {purpose:'<img src=x onerror=window.__gateInjected=true>',limit:'x',used:-1,state:'exhausted',next_at:'soon'}]},
  malformed:{can_start_now:false,next_start_at:'<b>x</b>',blockers:[{code:'<img src=x onerror=window.__gateInjected=true>',message:'<img src=x onerror=window.__gateInjected=true>',next_at:'soon'}],limitations:['<img src=x onerror=window.__gateInjected=true>']},
 };
 const status={pending:2,active:0,queued:2,reported_capacity:2,ready:2,blocked:0,paused:0,hourly_limit:20,recent_attempts:0,worker_seen:now,enabled:true,reason:'ready',message:'Waiting for shared admission.',retry_at:null,last_error:'',admission:{mode:'rate',rate_per_hour:12}};
 const gates=route=>{requests++;return mode==='error'?route.fulfill({status:500,json:{detail:'boom'}}):route.fulfill({json:snapshots[mode]});};
 const pauseMessage=snapshots.paused.blockers[0].message;
 const statusRoute=route=>route.fulfill({json:mode==='paused'?{
  ...status,enabled:false,workspace_paused:true,reason:'paused',message:pauseMessage,
 }:status});
 const scoring=route=>route.fulfill({json:{
  current_updates:1,counts:{complete:0,running:0,eligible:1,deferred:0,retry_wait:0,blocked:0},
  scheduler:mode==='paused'?'ai_paused':'enabled',
 }});
 const rows=route=>route.fulfill({json:[]});
 await page.route('**/api/update-scores/status',scoring);
 await page.route('**/api/settings/ai-control-status',gates);await page.route('**/api/investigation-status',statusRoute);await page.route('**/api/investigations?*',rows);
 try{
  await page.goto(new URL('/#investigations',page.url()).href);await page.reload();
  const card=page.locator('#ai-control-gates');
  await card.getByText('All shared global gates are open now.',{exact:false}).waitFor();
  assert.equal(await card.locator('.badge').innerText(),'open');
  assert.match(await card.innerText(),/finite concurrency, per-server pause and lifecycle checks still apply/);
  // The queue status and investigations list render independently of the snapshot.
  await page.getByRole('heading',{name:'AI worker status',exact:true}).waitFor();

  mode='finite';await page.reload();
  await card.getByText('held by 2 shared gates',{exact:false}).waitFor();
  const finite=await card.innerText();
  assert.match(finite,/Shared provider backoff/);assert.match(finite,/Smooth-rate throttle/);
  assert.match(finite,/Provider Retry-After floor is active/);
  assert.match(finite,/Next eligible start:/);
  assert.equal((finite.match(/Next eligible /g)||[]).length,3);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   await card.scrollIntoViewIfNeeded();
   await capture('ai-control-gates-'+width);
  }
  await page.setViewportSize({width:1440,height:1000});

  // Legacy per-purpose allowances (#860) are listed apart from the shared gates.
  mode='legacy';await page.reload();
  await card.getByText('Legacy hourly allowances',{exact:false}).waitFor();
  assert.equal(await card.locator('.badge').innerText(),'open');
  const legacy=await card.locator('[data-ai-purpose-limits]').innerText();
  assert.match(legacy,/Process triage · 20 of 20 in the last hour/);
  assert.match(legacy,/Allowance used up\. Next eligible /);
  assert.match(legacy,/Update scoring · 3 of 20 in the last hour\s+Disabled in Settings/);
  assert.match(legacy,/Automatic incident and startup plans · 2 of 10 in the last hour\s+Allowance available/);
  assert.match(legacy,/Unavailable of Unavailable in the last hour\s+Allowance used up\. No scheduled reopening/);
  assert.equal(await page.locator('#content img[src=x]').count(),0);
  assert.equal(await page.evaluate(()=>window.__gateInjected),undefined);
  for(const width of [320,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   await card.scrollIntoViewIfNeeded();
   await capture('ai-control-legacy-allowances-'+width);
  }
  await page.setViewportSize({width:1440,height:1000});
  mode='open';await page.reload();
  await card.getByText('All shared global gates are open now.',{exact:false}).waitFor();
  assert.equal(await card.locator('[data-ai-purpose-limits]').count(),0);

  mode='indefinite';await page.reload();
  await card.getByText('No automatic next start.',{exact:false}).waitFor();
  const indefinite=await card.innerText();
  assert.match(indefinite,/Central AI disabled/);assert.match(indefinite,/No scheduled end/);
  // #2737: a cap below the smallest paid call is labelled and never given a reset time.
  assert.match(indefinite,/Daily cap below smallest call · The daily spend cap of \$0\.01 [^\n]*daily reset does not help[^\n]*\n\s*No scheduled end/);
  assert.match(indefinite,/Recheck at .*not a promised start/);
  assert.doesNotMatch(indefinite,/Next eligible start:/);

  mode='paused';await page.reload();
  await card.getByText('Workspace AI paused',{exact:true}).waitFor();
  const resumeLink=card.getByRole('link',{name:'Open AI settings'});
  assert.equal(await resumeLink.getAttribute('href'),'#settings/ai');
  assert.match(await card.innerText(),/Resume it in Settings → AI & models/);
  assert.equal(await card.getByText('Central AI disabled',{exact:true}).count(),0);
  assert.match(await card.innerText(),/No automatic next start/);
  const workerCard=page.locator('.card').filter({has:page.getByRole('heading',{name:'AI worker status',exact:true})});
  await workerCard.getByText(pauseMessage,{exact:true}).waitFor();
  await page.getByText(/Queue: 2 pending.*workspace AI paused/).waitFor();
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   await workerCard.scrollIntoViewIfNeeded();
   await capture('ai-control-workspace-pause-'+width);
  }

  mode='error';await page.reload();
  await card.getByText('Shared AI start gates are unavailable right now.',{exact:false}).waitFor();
  assert.equal(await card.locator('.badge').innerText(),'unavailable');
  await page.getByRole('heading',{name:'AI worker status',exact:true}).waitFor();
  mode='open';const before=requests;
  await card.getByRole('button',{name:'Retry start gates'}).click();
  await card.getByText('All shared global gates are open now.',{exact:false}).waitFor();
  assert.equal(requests,before+1);

  mode='malformed';await page.reload();
  await card.getByText('held by 1 shared gate',{exact:false}).waitFor();
  assert.match(await card.innerText(),/No automatic next start/);
  assert.equal(await page.locator('#content img[src=x]').count(),0);
  assert.equal(await page.evaluate(()=>window.__gateInjected),undefined);

  // Viewers never request the administrator-only snapshot.
  const identity=async route=>{const response=await route.fetch();return route.fulfill({response,json:{...await response.json(),role:'viewer'}});};
  await page.route('**/api/identity',identity);
  try{
   mode='paused';
   const calls=requests;await page.reload();
   await page.getByText(/Queue: 2 pending.*workspace AI paused/).waitFor();
   assert.equal(await page.getByRole('heading',{name:'AI worker status',exact:true}).count(),0);
   assert.equal(await page.locator('#ai-control-gates').count(),0);
   assert.equal(requests,calls);
  }finally{await page.unroute('**/api/identity',identity);}
  mode='malformed';await page.reload();await card.getByText('held by 1 shared gate',{exact:false}).waitFor();

  // The fleet AI activity page shows the same snapshot above its run filters.
  mode='finite';
  await page.goto(new URL('/#ai-logs',page.url()).href);
  const activityCard=page.getByRole('region',{name:'Shared AI start gates',exact:true});
  mode='paused';await page.reload();
  await activityCard.getByText('Workspace AI paused',{exact:true}).waitFor();
  await workerCard.getByText(pauseMessage,{exact:true}).waitFor();
  const scoringQueue=page.locator('#ai-scoring-queue');
  await scoringQueue.getByText(/Workspace AI is paused.*Settings/).waitFor();
  assert.doesNotMatch(await scoringQueue.innerText(),/Central AI provider calls are disabled/);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   await scoringQueue.scrollIntoViewIfNeeded();
   await capture('ai-activity-scoring-pause-'+width);
  }
  await page.setViewportSize({width:1440,height:1000});
  mode='finite';await page.reload();
  await activityCard.getByText('held by 2 shared gates',{exact:false}).waitFor();
  assert.equal(await page.locator('#ai-control-gates').count(),1);
  const activity=await activityCard.innerText();
  assert.match(activity,/Shared provider backoff/);assert.match(activity,/Next eligible start:/);
  // Placed after the worker status card and before the timing panel and run filters.
  assert(await page.evaluate(()=>{const gates=document.querySelector('#ai-control-gates'),toolbar=document.querySelector('#ai-log-purpose').closest('.toolbar');
   const timing=document.querySelector('#ai-triage-timing-title').closest('section');
   return !!(gates.compareDocumentPosition(toolbar)&Node.DOCUMENT_POSITION_FOLLOWING)&&!!(gates.compareDocumentPosition(timing)&Node.DOCUMENT_POSITION_FOLLOWING);}));
  await page.getByRole('heading',{name:'AI worker status',exact:true}).waitFor();
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   await activityCard.scrollIntoViewIfNeeded();
   await capture('ai-activity-control-gates-'+width);
  }
  await page.setViewportSize({width:1440,height:1000});
  mode='open';let calls=requests;
  await activityCard.getByRole('button',{name:'Refresh start gates'}).click();
  await activityCard.getByText('All shared global gates are open now.',{exact:false}).waitFor();
  assert.equal(requests,calls+1);
  mode='malformed';await page.reload();
  await activityCard.getByText('held by 1 shared gate',{exact:false}).waitFor();
  assert.equal(await page.locator('#content img[src=x]').count(),0);
  assert.equal(await page.evaluate(()=>window.__gateInjected),undefined);
  mode='error';await page.reload();
  await activityCard.getByText('Shared AI start gates are unavailable right now.',{exact:false}).waitFor();
  // The run list still loads when the snapshot fails.
  await page.locator('#ai-log-table').waitFor();

  // A response that arrives after the administrator leaves the page is discarded.
  mode='open';let release;const held=new Promise(resolve=>release=resolve);
  const slow=async route=>{await held;return gates(route);};
  await page.unroute('**/api/settings/ai-control-status',gates);await page.route('**/api/settings/ai-control-status',slow);
  try{
   await page.reload();await page.locator('#ai-control-gates [role=status]').waitFor();
   await page.locator('[data-nav=overview]').click();
   await page.getByRole('heading',{name:'Fleet overview'}).waitFor();
   release();await page.waitForTimeout(200);
   assert.equal(await page.locator('#ai-control-gates').count(),0);
   assert.doesNotMatch(await page.locator('#content').innerText(),/shared global gates/);
  }finally{release();await page.unroute('**/api/settings/ai-control-status',slow);await page.route('**/api/settings/ai-control-status',gates);}

  // Viewers are routed away from AI activity and never request the snapshot.
  await page.route('**/api/identity',identity);
  try{
   calls=requests;await page.goto(new URL('/#ai-logs',page.url()).href);await page.reload();
   await page.getByRole('heading',{name:'Fleet overview'}).waitFor();
   assert.equal(await page.locator('#ai-control-gates').count(),0);
   assert.equal(requests,calls);
  }finally{await page.unroute('**/api/identity',identity);}
  await page.goto(new URL('/#investigations',page.url()).href);await page.reload();
  await card.getByText('All shared global gates are open now.',{exact:false}).waitFor();
 }finally{
  await page.unroute('**/api/update-scores/status',scoring);
  await page.unroute('**/api/settings/ai-control-status',gates);await page.unroute('**/api/investigation-status',statusRoute);await page.unroute('**/api/investigations?*',rows);
 }
};
