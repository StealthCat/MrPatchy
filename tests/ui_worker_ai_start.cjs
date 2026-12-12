const assert=require('assert/strict');
// Activity → Workers shows each worker's AI start eligibility (#2781). Display-only,
// derived from the last heartbeat; it never promises a start.
module.exports=async(page,capture)=>{
 const now=Date.now()/1000;
 const base={boot_id:'a'.repeat(32),role:'worker',deployment_type:'docker',version:'1.0.0',reason:'Fresh report',heartbeat:now,uptime_seconds:60,coordinator:false,active_jobs:[],job_capacity:4,active_polls:0,poll_capacity:4,pending_polls:0,notification_active:false,ai_capacity:4,ai_http_capacity:16,control:{revision:0,action:'resume'},controllable:true,removable:false,readiness:'not_assessed'};
 const open='AI task slots were free at the last heartbeat. Fleet-wide start gates still decide whether a provider call starts.';
 const rows=[
  {...base,id:'worker-open',state:'reporting',active_ai_tasks:1,ai_start:{state:'open',free_slots:3,reason:open}},
  {...base,id:'worker-full',state:'reporting',active_ai_tasks:4,ai_start:{state:'full',free_slots:0,reason:'All AI task slots were in use at the last heartbeat.'}},
  {...base,id:'worker-drain',state:'draining',active_ai_tasks:2,ai_start:{state:'draining',free_slots:0,reason:'Draining: this worker submits no new AI tasks.'}},
  {...base,id:'worker-legacy',state:'reporting',active_ai_tasks:0},
  {...base,id:'worker-hostile',state:'reporting',active_ai_tasks:0,ai_start:{state:'<img src=x onerror="window.__aiStartInjected=true">',free_slots:'<b>9</b>',reason:'<img src=x onerror="window.__aiStartInjected=true">'}},
 ];
 const workers=route=>route.fulfill({json:{items:rows,more:false,gaps:[],fresh_seconds:120,expected:[],expected_count:0,expectation_source:'registrations'}});
 const controllers=route=>route.fulfill({json:{items:[],expected:[],gaps:[]}});
 const gates=route=>route.fulfill({json:{generated_at:now,mode:'rate',can_start_now:true,next_start_at:null,blockers:[],limitations:[]}});
 await page.route('**/api/operations/workers?*',workers);await page.route('**/api/operations/controllers*',controllers);
 await page.route('**/api/settings/ai-control-status',gates);
 try{
  await page.goto(new URL('/#activity/workers',page.url()).href);await page.reload();
  await page.getByRole('heading',{name:'Registered runtimes',exact:true}).waitFor();
  const facts=page.locator('.worker-registry-table .worker-ai-start');
  assert.equal(await facts.count(),5);
  assert.deepEqual(await facts.evaluateAll(nodes=>nodes.map(node=>node.dataset.aiStart)),['open','full','draining','unknown','unknown']);
  assert.equal(await facts.nth(0).innerText(),'AI start: free AI task slots (3). '+open);
  assert.match(await facts.nth(1).innerText(),/^AI start: all AI task slots in use\. /);
  assert.match(await facts.nth(2).innerText(),/^AI start: not starting AI tasks \(draining\)\. Draining/);
  assert.equal(await facts.nth(3).innerText(),'AI start: unknown. This registration did not include AI start eligibility.');
  assert.match(await facts.nth(4).innerText(),/^AI start: unknown\. <img src=x/);
  assert.equal(await page.locator('#content img[src=x]').count(),0);
  assert.equal(await page.evaluate(()=>window.__aiStartInjected),undefined);
  // The existing per-row capacity facts are unchanged.
  await page.getByText('AI HTTP connections: 16 process limit',{exact:false}).first().waitFor();
  assert.doesNotMatch(await page.locator('.worker-registry-table').innerText(),/will start/i);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   await facts.first().scrollIntoViewIfNeeded();
   await capture('worker-ai-start-'+width);
  }
  await page.setViewportSize({width:1440,height:1000});
 }finally{
  await page.unroute('**/api/operations/workers?*',workers);await page.unroute('**/api/operations/controllers*',controllers);
  await page.unroute('**/api/settings/ai-control-status',gates);
  await page.goto(new URL('/#overview',page.url()).href);await page.reload();
 }
};
