const assert=require('assert/strict');
module.exports=async(page,capture)=>{
 const id='spool-ui-host',now=Date.now()/1000,acknowledgedAt=Math.floor(now)-95;let mode='warning';
 const host={id,name:'Spool UI server',address:'192.0.2.77',port:22,state:'online',enabled:true,deleted_at:0,integrity:[],last_seen:now,error:'',repo_error:'',package_manager:'apt',architecture:'amd64'};
 host.os_upgrade={status:'available',distribution:'ubuntu',from_version:'22.04',to_version:'24.04',
  offered_version:'24.04.3',checked:now-600,offer_checked:now-60,message:'<img src=x onerror=alert(1)> release'};
 const health=()=>{
  if(mode==='fail')return null;
  if(mode==='unavailable')return {host_id:id,status:'unavailable',pressure:'unavailable',reason:'No spool counters have been collected from this server.',collected:null};
  const queue=['ok','empty','legacy','invalid'].includes(mode)?{pending_batches:2,queued_bytes:100,capacity_bytes:1000,utilization_percent:10}:{pending_batches:9,queued_bytes:950,capacity_bytes:1000,utilization_percent:95};
  if(mode==='empty')queue.pending_batches=0;
  const age=mode==='legacy'?{}:mode==='empty'?{oldest_age_seconds:null,oldest_age_status:'empty'}:mode==='invalid'?{oldest_age_seconds:null,oldest_age_status:'unavailable',oldest_age_reason:'<img src=x onerror=window.__ageInjected=true>'}:mode==='stale'?{oldest_age_seconds:null,oldest_age_status:'stale'}:{oldest_age_seconds:120,oldest_age_status:'available'};
  let delivery={status:'available',oldest_batch_delay_ms:650,last_acknowledged_at:acknowledgedAt,acknowledged_batches:42};
  if(mode==='stale')delivery={...delivery,status:'stale'};
  if(mode==='empty')delivery={status:'no_receipt',last_acknowledged_at:null,acknowledged_batches:0};
  if(mode==='legacy')delivery=undefined;
  if(mode==='invalid')delivery={status:'available',last_acknowledged_at:'<img src=x onerror=window.__deliveryInjected=true>',acknowledged_batches:false};
  return {...age,evictions:mode==='warning'?{exec:3,snapshot:1,invalid:0}:undefined,invalid_batches:mode==='warning'?1:0,storage:mode==='warning'?{allocated_bytes:512,database_bytes:512,wal_bytes:0,shared_memory_bytes:0,journal_bytes:0}:null,reserve_exhausted:mode==='warning',flow:mode==='warning'?{pending_observations:34,ingest_per_second:1.5,flush_per_second:2,observed_lost_observations:46,received_at:now,reported_at:now,continuity:'continuous'}:undefined,host_id:id,status:mode==='stale'?'stale':'fresh',pressure:mode==='ok'?'ok':mode==='stale'?'ok':'critical',collected:now,queue,delivery,
   loss:mode==='ok'?{dropped_batches:0,lost_observations:0,by_reason:{oversize:{batches:0,observations:0},capacity:{batches:0,observations:0}},unclassified_batches:0}:{dropped_batches:3,lost_observations:12,by_reason:{oversize:{batches:1,observations:4},capacity:{batches:2,observations:8}},unclassified_batches:null}};
 };
 const handler=async route=>{
  const url=new URL(route.request().url()),p=url.pathname;
  if(p==='/api/hosts')return route.fulfill({json:[host]});
  if(p==='/api/hosts/'+id+'/spool-health'){const body=health();return body?route.fulfill({json:body}):route.fulfill({status:500,json:{detail:'boom'}});}
  if(p==='/api/hosts/'+id+'/summary')return route.fulfill({json:{host,system:{os:'Fixture OS',architecture:'amd64'},collector:{processes:0,managed_files:0},counts:{packages:0,updates:0,held:0,overdue:0,unapproved:0,pending_ai:0},jobs:{},last_patch:null}});
  if(p.endsWith('/security/ai-policy'))return route.fulfill({json:{paused:false,state:'eligible',global_enabled:true,revision:'',reason:''}});
  return route.fallback();
 };
 await page.route('**/api/**',handler);
 try{
  const open=async()=>{await page.goto(new URL('/#servers',page.url()).href);await page.goto(new URL('/#servers/'+id+'/overview',page.url()).href);await page.reload();};
  await open();
  const notice=page.locator('.upgrade-notice');
  const offer='Distribution upgrade available: ubuntu 22.04 to 24.04.3';
  assert.equal(await page.getByRole('img',{name:offer,exact:true}).first().getAttribute('title'),offer);
  await notice.locator('summary').click();
  assert.match(await notice.innerText(),/Inventory collected[\s\S]*Offer checked[\s\S]*Offered release\s*24\.04\.3/);
  assert.equal(await notice.locator('img').count(),0);
  host.os_upgrade={status:'supported',distribution:'rhel',from_version:'9.8',to_version:'10.2',
   message:'Leapp <img src=x> path',checked:now-300};
  const card=page.locator('[data-spool-health]');
  await card.waitFor();
  assert.equal(await card.getAttribute('data-spool-health'),'fresh');
  assert.equal(await card.getAttribute('data-spool-pressure'),'critical');
  const text=await card.innerText();
  assert.match(text,/1 malformed event batch/);
  assert.match(text,/3 eBPF exec .*1 snapshot .*0 malformed/);
  assert.match(text,/Spool files on disk\s*512 bytes/);assert.match(text,/at or below the configured reserve/);
  assert.match(text,/95% of capacity used/);assert.match(text,/Lost observations \(cumulative\)\s*12/);
  assert.match(text,/oversize: 1 batches, 4 observations/);
  assert.equal(await card.locator('[role=alert]').filter({hasText:'disk space'}).count(),1);
  assert.equal(await card.locator('[role=alert]').filter({hasText:'Spool use'}).count(),1);
  assert.match(text,/Oldest queued observation\s*120 seconds at agent report/);
  assert.match(text,/Pending observations\s*34/);
  assert.match(text,/Ingest rate\s*1.5 observations\/s/);
  assert.match(text,/Lost observations across tracked spools\s*46/);
  assert.match(text,/Oldest observation to acknowledgment\s*650 ms/);
  const deliveryTime=card.getByText('Last acknowledged delivery',{exact:true}).locator('..').locator('dd');
  const deliveredBatches=card.getByText('Acknowledged batches (current spool)',{exact:true}).locator('..').locator('dd');
  const expectedDate=await page.evaluate(t=>new Date(t*1000).toLocaleString(),acknowledgedAt);
  assert.equal(await deliveryTime.count(),1,'server Overview shows the delivery receipt');
  assert.equal(await deliveryTime.innerText(),expectedDate);
  assert.equal(await deliveredBatches.innerText(),'42');
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   await capture('spool-backlog-age-'+width);
  }
  await capture('spool-health-critical');
  mode='ok';await page.reload();await card.waitFor();
  await page.locator('.upgrade-path summary').click();
  assert.match(await page.locator('.upgrade-path').innerText(),/offer unverified/);
  assert.equal(await page.locator('.upgrade-path img,.upgrade-notice,.upgrade-badge').count(),0);
  assert.equal(await card.getAttribute('data-spool-pressure'),'ok');
  assert.equal(await card.locator('[role=alert],[role=status].notice').count(),0);
  mode='stale';await page.reload();await card.waitFor();
  assert.equal(await card.getAttribute('data-spool-health'),'stale');assert.match(await card.innerText(),/stale/);
  assert.match(await card.innerText(),/Stale — await fresh telemetry/);
  assert.equal(await deliveryTime.innerText(),expectedDate+' (stale)');
  assert.equal(await deliveredBatches.innerText(),'42 (stale)');
  mode='empty';await page.reload();await card.waitFor();assert.match(await card.innerText(),/No pending observations/);
  assert.equal(await deliveryTime.innerText(),'No acknowledgment recorded yet');
  assert.equal(await deliveredBatches.innerText(),'0');
  mode='legacy';await page.reload();await card.waitFor();assert.match(await card.innerText(),/Unavailable — This agent did not report backlog age/);
  assert.equal(await deliveryTime.innerText(),'Unavailable from this agent report');
  assert.equal(await deliveredBatches.innerText(),'Not reported');
  mode='invalid';await page.reload();await card.waitFor();assert.equal(await card.locator('img[src=x]').count(),0);assert.equal(await page.evaluate(()=>window.__ageInjected),undefined);
  assert.equal(await deliveryTime.innerText(),'Unavailable from this agent report');
  assert.equal(await deliveredBatches.innerText(),'Not reported');
  assert.equal(await page.evaluate(()=>window.__deliveryInjected),undefined);
  mode='unavailable';await page.reload();await card.waitFor();
  assert.equal(await card.getAttribute('data-spool-health'),'unavailable');assert.match(await card.innerText(),/No spool counters/);
  mode='fail';await page.reload();await card.waitFor();
  assert.equal(await card.getAttribute('data-spool-health'),'unavailable');assert.match(await card.innerText(),/could not be loaded/);
  await page.getByRole('heading',{name:'Integrity findings'}).waitFor();
 }finally{await page.unroute('**/api/**',handler);await page.setViewportSize({width:1440,height:1000});}
};
