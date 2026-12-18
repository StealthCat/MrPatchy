const assert=require('assert/strict');
// "Review interrupted operation" must open only its own dialog. The button once carried the job's
// action in data-action, which the document-level action dispatcher also reads, so a repository-check
// job sent POST /hosts/<job id>/actions/refresh and showed "Server not found" in the dialog.
module.exports=async page=>{
 const jobId='11111111-2222-3333-4444-555555555555';
 const hosts=r=>r.fulfill({json:[{id:'h0',name:'alpha',address:'example.test',port:22,state:'online',enabled:true,integrity:[]}]});
 let action='refresh';const writes=[];
 const jobs=r=>r.fulfill({json:[{id:jobId,host_id:'h0',action,state:'running',created:Date.now()/1000-30,output:''}]});
 const reconcile=r=>r.fulfill({json:{ok:true}});
 const observe=r=>{if(new URL(r.url()).pathname.startsWith('/api/')&&r.method()!=='GET')writes.push(r.method()+' '+new URL(r.url()).pathname);};
 await page.route('**/api/hosts',hosts);await page.route('**/api/jobs?*',jobs);await page.route('**/api/operations/jobs/*/reconcile',reconcile);
 page.on('request',observe);
 try{
  for(const [name,advisory] of [['refresh',false],['security-plan',true]]){
   action=name;writes.length=0;
   await page.evaluate(()=>{location.hash='#activity';return render();});
   await page.locator('details.source summary').first().click();
   const button=page.locator('.reconcile-job');
   await button.click();
   await page.locator('#reconcile-form').waitFor();
   await page.waitForTimeout(300);
   assert.deepEqual(writes,[],'opening the review sent a request for a '+name+' job');
   assert.equal(await page.evaluate(()=>document.querySelector('.reconcile-job').getAttribute('data-action')),null,'the job action must not use the dispatcher attribute');
   assert.equal(await page.locator('#modal-title').innerText(),'Reconcile interrupted operation');
   assert.equal((await page.locator('#modal-message').innerText()).trim(),'');
   assert.equal(/retained AI run/.test(await page.locator('#modal-body').innerText()),advisory,'wrong review text for a '+name+' job');
   await page.locator('#reconcile-form input[type=checkbox]').check();
   await page.locator('#reconcile-form button').click();
   await page.locator('#modal').waitFor({state:'hidden'});
   assert.deepEqual(writes,['POST /api/operations/jobs/'+jobId+'/reconcile']);
  }
 }finally{
  page.off('request',observe);
  await page.unroute('**/api/hosts',hosts);await page.unroute('**/api/jobs?*',jobs);await page.unroute('**/api/operations/jobs/*/reconcile',reconcile);
  if(await page.locator('#modal').evaluate(node=>node.open))await page.locator('#close-modal').click();
  await page.evaluate(()=>{location.hash='#overview';return render();});
 }
};
