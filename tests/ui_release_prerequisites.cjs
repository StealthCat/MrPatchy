const assert=require('assert/strict');
// Pending updates and a pending reboot are reviewed steps of the release plan, shown above GO (#3197). They are display only: the decision request is unchanged.
module.exports=async(page,host)=>{
 const now=Date.now()/1000,planId='8'.repeat(36),digest='8'.repeat(64);
 let prerequisites=[];const decisions=[];
 const plan=()=>({target:{distribution:'Ubuntu',from_version:'22.04',version:'24.04'},expires:now+3600,blockers:[],warnings:[],transaction:[],prerequisites,authorization:'GO authorizes the steps listed under Before the upgrade and this reviewed plan.'});
 await page.route('**/api/hosts/'+host+'/patch-preflight',route=>route.fulfill({json:{state:'clear',threshold_percent:10,collected:now,warnings:[],gaps:[]}}));
 await page.route('**/api/hosts/'+host+'/releases/'+planId,route=>route.fulfill({json:{id:planId,state:'ready',digest,job_id:'',plan:plan()}}));
 await page.route('**/api/hosts/'+host+'/releases/'+planId+'/decision',route=>{decisions.push(route.request().postDataJSON());return route.fulfill({json:{state:'declined',job_id:''}});});
 const open=async()=>{await page.evaluate(({host,planId})=>{reviewRelease(host,planId);},{host,planId});await page.locator('#approve-release').waitFor();};
 const close=async()=>{if(await page.evaluate(()=>document.querySelector('#modal').open))await page.locator('#close-modal').click();};
 const section=page.locator('#modal-body .release-prerequisites');
 try{
  // Updates and reboot: two ordered steps before the package transaction and GO, with the exact package versions escaped.
  prerequisites=[{step:'updates',packages:[{action:'install',package:'openssl',version:'3.0.2-0ubuntu1.19'},{action:'install',package:'<b>x</b>',version:'1'}]},{step:'reboot'}];
  await open();
  assert.equal(await section.getAttribute('data-release-prerequisites'),'2');
  assert.equal(await section.locator('h3').innerText(),'Before the upgrade');
  const steps=section.locator('ol > li');assert.equal(await steps.count(),2);
  assert.match(await steps.nth(0).locator('strong').innerText(),/^Install 2 pending updates on Ubuntu 22\.04$/);
  assert.match(await steps.nth(1).locator('strong').innerText(),/^Reboot onto Ubuntu 22\.04$/);
  assert.match(await section.innerText(),/recovery snapshot is taken before the first step/);
  await steps.nth(0).locator('summary').click();
  assert.match(await steps.nth(0).locator('table').innerText(),/openssl\s+3\.0\.2-0ubuntu1\.19/);
  assert.match(await steps.nth(0).locator('table').innerText(),/<b>x<\/b>/);
  assert.equal(await page.locator('#modal-body b').count(),0);
  assert.ok(await page.evaluate(()=>{const s=document.querySelector('#modal-body .release-prerequisites'),go=document.querySelector('#approve-release'),tx=[...document.querySelectorAll('#modal-body > details')].find(d=>/Package transaction/.test(d.textContent));return !!(s.compareDocumentPosition(tx)&Node.DOCUMENT_POSITION_FOLLOWING)&&!!(s.compareDocumentPosition(go)&Node.DOCUMENT_POSITION_FOLLOWING);}));
  assert.match(await page.locator('#modal-body').innerText(),/GO authorizes the steps listed under Before the upgrade/);
  assert.equal(await page.locator('#approve-release').isEnabled(),true);
  assert.equal(await page.evaluate(()=>{const b=document.querySelector('#modal-body');return b.scrollWidth<=b.clientWidth+1;}),true);
  // Reboot only: one step.
  prerequisites=[{step:'reboot'}];await close();await open();
  assert.equal(await section.getAttribute('data-release-prerequisites'),'1');
  assert.equal(await section.locator('ol > li').count(),1);
  assert.match(await section.locator('ol > li strong').innerText(),/^Reboot onto Ubuntu 22\.04$/);
  // One update uses the singular.
  prerequisites=[{step:'updates',packages:[{action:'install',package:'tzdata',version:'2026a'}]},{step:'reboot'}];await close();await open();
  assert.match(await section.locator('ol > li').nth(0).locator('strong').innerText(),/^Install 1 pending update on Ubuntu 22\.04$/);
  // An unknown step is shown as unrecognised, escaped, never hidden.
  prerequisites=[{step:'<i>wipe</i>'}];await close();await open();
  assert.match(await section.innerText(),/Unrecognised step\s+<i>wipe<\/i>/);
  assert.equal(await page.locator('#modal-body i').count(),0);
  // Nothing pending: no section; the decision request carries only the decision and digest.
  prerequisites=[];await close();await open();
  assert.equal(await section.count(),0);
  await page.locator('#decline-release').click();
  for(let i=0;i<50&&!decisions.length;i++)await page.waitForTimeout(50);
  assert.deepEqual(decisions,[{decision:'no-go',digest}]);
 }finally{
  await close();
  await page.unroute('**/api/hosts/'+host+'/patch-preflight');
  await page.unroute('**/api/hosts/'+host+'/releases/'+planId);
  await page.unroute('**/api/hosts/'+host+'/releases/'+planId+'/decision');
 }
};
