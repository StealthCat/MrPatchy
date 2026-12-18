const assert=require('assert/strict');
// A second activation while a host action is still being sent must not queue a second job.
// Each response is held briefly, as on any deployment that is not on the same machine.
module.exports=async page=>{
 const jobId='11111111-2222-3333-4444-555555555555',writes=[];
 const hosts=r=>r.fulfill({json:[{id:'h0',name:'alpha',address:'example.test',port:22,fingerprint:'SHA256:'+'A'.repeat(43),state:'online',enabled:true,integrity:[],package_manager:'apt'}]});
 const jobs=r=>r.fulfill({json:[{id:jobId,host_id:'h0',action:'patch',state:'recovery_required',created:Date.now()/1000-30,output:''}]});
 const preflight=r=>r.fulfill({json:{state:'unknown',warnings:[]}});
 const slow=async r=>{writes.push(r.request().method()+' '+new URL(r.request().url()).pathname);await new Promise(done=>setTimeout(done,400));await r.fulfill({json:{job_id:'j1',ok:true}}).catch(()=>{});};
 const patterns=['**/api/hosts/h0/actions/*','**/api/operations/jobs/*/reconcile'];
 await page.route('**/api/hosts',hosts);await page.route('**/api/jobs?*',jobs);await page.route('**/api/hosts/h0/patch-preflight',preflight);
 for(const pattern of patterns)await page.route(pattern,slow);
 const closeModal=async()=>{if(await page.locator('#modal').evaluate(node=>node.open))await page.locator('#close-modal').click();};
 const twice=async(locator,expected,label)=>{
  writes.length=0;
  await locator.click();
  // The control is unavailable while its request is in flight.
  assert.equal(await locator.isDisabled(),true,label+' stays enabled while its request is in flight');
  // A real pointer click, sent without waiting for the control to become usable again.
  await locator.click({force:true});
  await page.waitForTimeout(900);
  assert.deepEqual(writes,[expected],label+' sent more than one request');
 };
 try{
  await page.evaluate(()=>{location.hash='#activity';return render();});
  await page.locator('details.source summary').first().waitFor();

  await page.evaluate(()=>inspect('h0'));
  const refresh=page.locator('#modal [data-action=refresh]');
  await twice(refresh,'POST /api/hosts/h0/actions/refresh','Check repositories');
  assert.equal(await refresh.isDisabled(),false,'Check repositories is usable again after the request');

  await page.locator('#repair-packages').click();
  await twice(page.locator('#confirm-repair'),'POST /api/hosts/h0/actions/repair','Run recovery');
  await closeModal();

  await page.evaluate(()=>advancedControls());
  const rotate=page.locator('#rotate-key');await rotate.waitFor();
  await twice(rotate,'POST /api/hosts/h0/actions/rotate-key','Rotate key');
  assert.equal(await rotate.isDisabled(),false,'Rotate key is usable again after the request');
  await closeModal();

  await page.locator('details.source summary').first().click();
  await page.locator('.reconcile-job').click();
  await page.locator('#reconcile-form input[type=checkbox]').check();
  writes.length=0;
  await page.evaluate(()=>{const form=document.querySelector('#reconcile-form');form.requestSubmit();form.requestSubmit();});
  await page.waitForTimeout(900);
  assert.deepEqual(writes,['POST /api/operations/jobs/'+jobId+'/reconcile'],'Reconcile sent more than one request');
  assert.equal(await page.locator('#modal').evaluate(node=>node.open),false,'the reconcile dialog closes after a successful request');
 }finally{
  await page.waitForTimeout(500);
  await closeModal();
  await page.unroute('**/api/hosts',hosts);await page.unroute('**/api/jobs?*',jobs);await page.unroute('**/api/hosts/h0/patch-preflight',preflight);
  for(const pattern of patterns)await page.unroute(pattern,slow);
  await page.evaluate(()=>{location.hash='#overview';return render();});
 }
};
