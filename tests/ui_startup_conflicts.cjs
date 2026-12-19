const assert=require('assert/strict');
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await (await fetch('/api/hosts')).json())[0].id);
 const url='**/api/hosts/'+host+'/security/automation-conflicts';
 const entry={entry_id:'/etc/cron.d/nightly#2',mechanism:'cron_entry',reason:'Stored job',state:'insufficient_evidence',behaviors:[],evidence:[],command:'EXCLUDED_COMMAND'};
 const findings=Array.from({length:11},(_,i)=>({...entry,entry_id:'/etc/cron.d/test#'+i}));
 findings.push({...entry,behaviors:['runs_package_manager']},
  {...entry,entry_id:'/etc/cron.d/<img src=x>#7',state:'observed',behaviors:['runs_package_manager'],
   evidence:[{kind:'package_lock',job_id:'job-123',operation:'patch',observed_at:1700000000}]});
 let empty=false;
 const handler=route=>{
  assert.equal(route.request().method(),'GET');
  return route.fulfill({json:{state:empty?'unavailable':'available',findings,collected:1700000000,unlinked_evidence:2,gaps:['Timer contents unavailable.']}});
 };
 await page.route(url,handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/conflicts',page.url()).href);
  const view=page.locator('#startup-file-view'),cards=view.locator('article'),filter=page.locator('#conflict-filter');
  await view.getByText('Job evidence (1)').click();
  assert.match(await cards.first().innerText(),/job-123/);
  assert.equal(await cards.count(),2);
  assert.equal(await cards.first().evaluate(card=>getComputedStyle(card).overflowWrap),'anywhere');
  assert.equal(await view.locator('img').count(),0);
  assert.doesNotMatch(await view.innerHTML(),/EXCLUDED_COMMAND/);
  await capture('startup-conflict-evidence');
  await filter.selectOption('all');
  assert.equal(await cards.count(),10);
  await view.locator('[data-next]').click();
  assert.equal(await cards.count(),3);
  await filter.selectOption('observed');
  assert.equal(await cards.count(),1);
  empty=true;
  await page.locator('#refresh-conflicts').click();
  await page.getByText(/No stored startup inventory/).waitFor();
  assert.equal(await cards.count(),0);
  await page.getByRole('link',{name:'Files',exact:true}).click();
  await page.locator('#startup-file-search').waitFor();
 }finally{
  await page.unroute(url,handler);
  // Leave Files so the next inventory fixture can mount with its own route.
  await page.goto(new URL('/#activity',page.url()).href);
 }
};
