const assert=require('assert/strict');
module.exports=async(page,host)=>{
 const base='**/api/hosts/'+host;
 const jobs=[{id:'queued',action:'release-plan',state:'queued',ai_wait:'server_ai_off'},
  {id:'other',action:'refresh',state:'queued',can_prioritize:true},
  {id:'running',action:'patch',state:'running'}].map(j=>({...j,created:1700000000}));
 const actions=[];
 let busy=true;
 const routes=[
  [base+'/releases',route=>route.request().method()==='GET'?route.fulfill({json:[]}):
   route.fulfill({status:409,json:{detail:'Wait for existing host operations before preparing a release plan'}})],
  [base+'/release-blockers',route=>route.fulfill({json:{jobs,busy}})],
  [base+'/release-blockers/other/run-next',route=>{
   actions.push('priority');Object.assign(jobs[1],{priority:true,can_prioritize:false});return route.fulfill({json:{ok:true}});
  }],
  ['**/api/operations/jobs/queued/cancel',route=>{
   actions.push('cancel');jobs.shift();return route.fulfill({json:{ok:true}});
  }]
 ];
 for(const [path,handler] of routes)await page.route(path,handler);
 try{
  await page.evaluate(id=>releasePanel(id),host);
  await page.locator('#build-release').click();
  const panel=page.locator('.release-blockers');
  await panel.getByText(/Server AI is off/).waitFor();
  assert.equal(await panel.locator('[data-clear]').count(),0);
  busy=false;jobs.pop();
  await panel.locator('[data-refresh]').click();
  await panel.locator('[data-prioritize]').waitFor();
  assert.equal(await panel.locator('[data-clear]').count(),2);
  assert.equal(await panel.locator('[data-prioritize]').count(),1);
  await panel.locator('[data-prioritize]').click();
  assert.deepEqual(actions,[]);
  await panel.locator('[data-commit]').click();
  await panel.getByText(/Prioritized for/).waitFor();
  await panel.locator('[data-clear="0"]').click();
  await panel.locator('[data-back]').click();
  assert.deepEqual(actions,['priority']);
  await panel.locator('[data-clear="0"]').click();
  await panel.locator('[data-commit]').click();
  await panel.getByText(/Cancelled 1 queued operation/).waitFor();
  assert.deepEqual(actions,['priority','cancel']);
  assert.equal(await panel.locator('[data-clear]').count(),1);
 }finally{
  if(await page.locator('#close-modal').isVisible())await page.locator('#close-modal').click();
  for(const [path,handler] of routes)await page.unroute(path,handler);
 }
};
