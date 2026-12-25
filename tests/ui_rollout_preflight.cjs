const assert=require('assert/strict');
// Advisory per-server preflight in the staged rollout review (#2499, #342). It never blocks approval or changes the request.
module.exports=async(page)=>{
 const now=Date.now()/1000;let body=null;
 const policy=route=>route.fulfill({json:{}});
 const rollout=async route=>{body=route.request().postDataJSON();await route.fulfill({json:{jobs:['a','b','c','d'],canary:'a'}});};
 await page.route('**/api/hosts/*/patch-policy',policy);
 await page.route('**/api/operations/rollouts',rollout);
 let responses={},hold;const held=new Promise(resolve=>hold=resolve);
 const preflight=async route=>{const id=decodeURIComponent(route.request().url().split('/api/hosts/')[1].split('/')[0]);const answer=responses[id];
  if(answer==='hold'){await held;return route.fulfill({json:{state:'clear',threshold_percent:10,collected:now,warnings:[],gaps:[]}}).catch(()=>{});}
  if(answer==='fail')return route.fulfill({status:403,json:{detail:'Forbidden'}});
  return route.fulfill({json:answer});};
 await page.route('**/api/hosts/*/patch-preflight',preflight);
 try{
  const hosts=['pre-a','pre-b','pre-c','pre-d'];
  const open=async()=>{await page.getByRole('button',{name:'Account',exact:true}).click();await page.locator('#operations-panel').click();await page.locator('#expert-workflows').click();
   await page.locator('#rollout-form textarea[name=hosts]').fill(hosts.join('\n'));await page.locator('#rollout-form textarea[name=packages]').fill('openssl:amd64');};
  await open();
  const form=page.locator('#rollout-form'),requests=[];
  const track=request=>{if(/\/patch-(policy|preflight)$/.test(request.url()))requests.push(request.url());};
  page.on('request',track);
  try{
   for(const [field,value,message] of [
    ['hosts','pre-a',/2 to 50/],
    ['hosts','pre-a\n\n pre-a ',/Duplicate server ID on line 3/],
    ['hosts',Array.from({length:51},(_,i)=>'pre-'+i).join('\n'),/2 to 50/],
    ['packages',' \n',/1 to 500/],
    ['packages','openssl:amd64\n openssl:amd64 ',/Duplicate package on line 2/],
    ['packages',Array.from({length:501},(_,i)=>'pkg'+i).join('\n'),/1 to 500/]
   ]){
    const input=form.locator('textarea[name='+field+']');
    await input.fill(value);
    await form.locator('.primary').click();
    assert.equal(await input.count(),1);
    assert.match(await input.evaluate(el=>el.validationMessage),message);
    assert.equal(await input.inputValue(),value);
    assert.equal(await input.evaluate(el=>el===document.activeElement),true);
    await input.fill(field==='hosts'?hosts.join('\n'):'openssl:amd64');
   }
   assert.deepEqual(requests,[]);
   assert.equal(body,null);
  }finally{page.off('request',track);}
  responses={
   'pre-a':{state:'attention',threshold_percent:10,collected:now-30,warnings:[{code:'boot-space-low',title:'The /boot file system space is low',guidance:'Remove old kernels. <b>x</b>',available_percent:3}],gaps:['These warnings are advisory.']},
   'pre-b':{state:'clear',threshold_percent:10,collected:now-30,warnings:[],gaps:['These warnings are advisory.']},
   'pre-c':{state:'unknown',threshold_percent:10,collected:null,warnings:[],gaps:['No telemetry collection time is retained for this server.']},
   'pre-d':'fail'};
  await page.locator('#rollout-form button[type=submit], #rollout-form .primary').first().click();
  await page.locator('#confirm-rollout').waitFor();
  assert.match(await page.locator('#modal-body').innerText(),/results received within five minutes/);
  const summaries=page.locator('#modal-body .preflight-summary');
  assert.equal(await summaries.count(),4);
  assert.deepEqual(await summaries.evaluateAll(nodes=>nodes.map(n=>n.dataset.preflightState)),['attention','clear','unknown','unavailable']);
  // No stacked per-server alerts; the single count line carries the alert.
  assert.equal(await page.locator('#modal-body .preflight-summary[role=alert]').count(),0);
  const count=page.locator('#modal-body .preflight-count');
  assert.equal(await count.getAttribute('role'),'alert');
  assert.match(await count.innerText(),/1 of 4 servers has preflight warnings; 2 with unknown, partial or unavailable health/);
  assert.match(await summaries.first().innerText(),/The \/boot file system space is low · 3% available/);
  assert.equal(await page.locator('#modal-body b').count(),0);
  // Each summary follows its own server heading, in rollout order.
  assert.deepEqual(await page.locator('#modal-body h3').evaluateAll(nodes=>nodes.map(n=>{let e=n.nextElementSibling;while(e&&e.tagName!=='H3'&&!e.classList.contains('preflight-summary'))e=e.nextElementSibling;return e&&e.classList.contains('preflight-summary')?[n.textContent,e.dataset.preflightState]:null;})),[['pre-a','attention'],['pre-b','clear'],['pre-c','unknown'],['pre-d','unavailable']]);
  assert.equal(await page.locator('#confirm-rollout').isEnabled(),true);
  await page.locator('#confirm-rollout').click();
  await page.locator('#toast').filter({hasText:'Rollout queued: 4 servers'}).waitFor({state:'visible'});
  assert.deepEqual(Object.keys(body).sort(),['expected_recovery_policies','hosts','packages']);
  assert.deepEqual(body.hosts,hosts);assert.deepEqual(body.packages,['openssl:amd64']);
  // All clear: no alert, and the count line is not an all-clear when one server never answers within the deadline.
  responses={'pre-a':responses['pre-b'],'pre-b':responses['pre-b'],'pre-c':responses['pre-b'],'pre-d':'hold'};
  await open();
  const started=Date.now();
  await page.locator('#rollout-form button[type=submit], #rollout-form .primary').first().click();
  await page.locator('#confirm-rollout').waitFor({timeout:8000});
  assert.ok(Date.now()-started<8000);
  assert.equal(await count.getAttribute('role'),null);
  assert.match(await count.innerText(),/No preflight warnings from the reported signals on 4 servers; 1 with unknown, partial or unavailable health/);
  assert.equal(await page.locator('#modal-body .preflight-summary').nth(3).getAttribute('data-preflight-state'),'unavailable');
  assert.equal(await page.locator('#confirm-rollout').isEnabled(),true);
  await page.keyboard.press('Escape');
 }finally{hold();await page.unroute('**/api/hosts/*/patch-preflight',preflight);await page.unroute('**/api/hosts/*/patch-policy',policy);await page.unroute('**/api/operations/rollouts',rollout);}
};
