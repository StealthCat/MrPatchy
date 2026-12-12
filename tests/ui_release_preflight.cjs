const assert=require('assert/strict');
// Advisory preflight in the release-upgrade go/no-go review (#2511, #342). It never blocks GO or changes the decision request.
module.exports=async(page,host)=>{
 const now=Date.now()/1000,planId='9'.repeat(36),digest='9'.repeat(64);
 let answer=null,state='ready',release,preflights=0;const decisions=[];
 const plan={target:{distribution:'Debian',from_version:'12',version:'13'},expires:now+3600,blockers:[],warnings:[],authorization:'GO authorizes this reviewed plan.'};
 const preflight=async route=>{preflights++;if(answer==='hold'){await new Promise(resolve=>release=resolve);return route.fulfill({json:{state:'clear',threshold_percent:10,collected:now,warnings:[],gaps:[]}}).catch(()=>{});}
  if(answer==='fail')return route.fulfill({status:403,json:{detail:'Forbidden'}});return route.fulfill({json:answer});};
 const planRoute=route=>route.fulfill({json:{id:planId,state,digest,job_id:'',plan:state==='blocked'?{...plan,blockers:['Unsupported migration']}:plan}});
 const decide=route=>{decisions.push(route.request().postDataJSON());state='complete';return route.fulfill({json:{state:'approved',job_id:''}});};
 await page.route('**/api/hosts/'+host+'/patch-preflight',preflight);
 await page.route('**/api/hosts/'+host+'/releases/'+planId,planRoute);
 await page.route('**/api/hosts/'+host+'/releases/'+planId+'/decision',decide);
 const open=async()=>{await page.evaluate(({host,planId})=>{reviewRelease(host,planId);},{host,planId});};
 const close=async()=>{if(await page.evaluate(()=>document.querySelector('#modal').open))await page.locator('#close-modal').click();};
 const summary=page.locator('#modal-body .preflight-summary');
 try{
  // Warning: fixed server text, escaped, shown above GO; GO stays enabled and its request is unchanged.
  answer={state:'attention',threshold_percent:10,collected:now-60,warnings:[{code:'boot-space-low',title:'The /boot file system space is low',guidance:'Remove old kernels. <b>x</b>',available_percent:3}],gaps:['These warnings are advisory.']};
  await open();await page.locator('#approve-release').waitFor();
  assert.equal(await summary.getAttribute('data-preflight-state'),'attention');
  assert.equal(await summary.getAttribute('role'),'alert');
  assert.match(await summary.innerText(),/The \/boot file system space is low · 3% available/);
  assert.match(await summary.innerText(),/These warnings are advisory\./);
  assert.equal(await page.locator('#modal-body b').count(),0);
  assert.ok(await page.evaluate(()=>{const s=document.querySelector('#modal-body .preflight-summary'),go=document.querySelector('#approve-release');return !!(s.compareDocumentPosition(go)&Node.DOCUMENT_POSITION_FOLLOWING);}));
  assert.equal(await page.locator('#approve-release').isEnabled(),true);
  await page.locator('#approve-release').click();
  await page.waitForFunction(()=>!document.querySelector('#approve-release'));
  assert.deepEqual(decisions,[{decision:'go',digest}]);
  // A finished plan makes no preflight request.
  let before=preflights;await close();await open();await page.locator('#release-progress').waitFor();
  assert.equal(preflights,before);assert.equal(await summary.count(),0);
  // Planning makes no preflight request.
  state='planning';before=preflights;await close();await open();await page.locator('#release-progress').waitFor();
  assert.equal(preflights,before);assert.equal(await summary.count(),0);
  // Blocked: the preflight is shown, but GO stays disabled by the blocker alone and No-go is unchanged.
  state='blocked';answer={state:'clear',threshold_percent:10,collected:now-30,warnings:[],gaps:[]};await close();await open();await page.locator('#decline-release').waitFor();
  assert.equal(await summary.getAttribute('data-preflight-state'),'clear');
  assert.equal(await summary.getAttribute('role'),null);
  assert.equal(await page.locator('#approve-release').isDisabled(),true);
  await page.locator('#decline-release').click();await page.waitForFunction(()=>!document.querySelector('#decline-release'));
  assert.deepEqual(decisions[1],{decision:'no-go',digest});
  // Failed: the review opens with the unavailable note.
  state='ready';answer='fail';await close();await open();await page.locator('#approve-release').waitFor();
  assert.equal(await summary.getAttribute('data-preflight-state'),'unavailable');
  assert.match(await summary.innerText(),/could not be loaded/);
  assert.equal(await page.locator('#approve-release').isEnabled(),true);
  // Held: the review opens within the deadline as unavailable.
  answer='hold';await close();const started=Date.now();await open();
  await page.locator('#approve-release').waitFor({timeout:8000});assert.ok(Date.now()-started<8000);
  assert.equal(await summary.getAttribute('data-preflight-state'),'unavailable');
  release?.();release=null;
  // Stale: a preflight that settles after the dialog closed never reopens the review.
  await close();await page.evaluate(()=>modal('Distribution upgrades','<p>Saved plans</p>'));await open();await page.waitForTimeout(100);await page.locator('#close-modal').click();
  await page.waitForTimeout(2600);
  assert.equal(await page.evaluate(()=>document.querySelector('#modal').open),false);
  assert.equal(await page.locator('#approve-release').count(),0);
  assert.equal(decisions.length,2);
 }finally{release?.();await close();await page.unroute('**/api/hosts/'+host+'/patch-preflight',preflight);await page.unroute('**/api/hosts/'+host+'/releases/'+planId,planRoute);await page.unroute('**/api/hosts/'+host+'/releases/'+planId+'/decision',decide);}
};
