const assert=require('assert/strict');
// Select all matching fills the Re-triage selection from every page of the view without visiting it (#2254).
module.exports=async(page,capture)=>{
 const now=Date.now()/1000;
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const hex=n=>n.toString(16).padStart(64,'0');
 const make=(index,approved=false)=>({id:hex(index),host_id:host,evidence:{executable:'/srv/all/fixture-'+index+'<img src=x onerror=window.__allInjected=true>',uid:'1000'},verdict:'low',analysis:'Previous advisory result',approved,last_seen:now,revision:hex(index+1000)});
 const listed=[make(1),make(2,true),make(3)];
 // The server offers the visible rows (one with a newer revision than the page shows) plus rows on later pages.
 const offer=(row,revision=row.revision)=>({id:row.id,host_id:host,expected_revision:revision,approved:row.approved,executable:row.evidence.executable});
 let offered={limit:50,more:false,items:[offer(listed[0]),offer(listed[1]),offer(listed[2],hex(7777)),
  ...Array.from({length:5},(_,n)=>({id:hex(200+n),host_id:host,expected_revision:hex(1200+n),approved:false,executable:'/srv/all/later-'+n+'<b>x</b>'}))]};
 const queries=[],posts=[];
 const rows=route=>route.fulfill({json:listed});
 const candidates=route=>{queries.push(new URL(route.request().url()).search);return route.fulfill({json:offered});};
 const submit=async route=>{const data=route.request().postDataJSON();posts.push(data);await route.fulfill({json:{ok:true,queued:data.items.length,request_ids:data.items.map((_,n)=>'request-'+n),detail:`Fresh triage queued for ${data.items.length} investigation(s). Prior assessments retained; AI pause, model settings and admission limits still apply.`}});};
 await page.route('**/api/investigations?*',rows);await page.route('**/api/investigations/retriage-candidates*',candidates);await page.route('**/api/investigations/retriage',submit);
 const count=page.locator('#bulk-retriage-count'),scope=page.locator('#bulk-retriage-scope'),boxes=page.locator('[data-retriage-select]'),all=page.locator('#bulk-retriage-all');
 const waitCount=async n=>page.waitForFunction(n=>document.querySelector('#bulk-retriage-count')?.textContent===String(n),n);
 try{
  await page.goto(new URL('/#investigations',page.url()).href);
  // Wait for this module's rows, not a view left over from an earlier module.
  await page.waitForFunction(ids=>{const shown=[...document.querySelectorAll('[data-retriage-select]')].map(box=>box.dataset.id);return document.querySelector('#bulk-retriage-all')&&shown.length===ids.length&&ids.every((id,n)=>shown[n]===id);},listed.map(row=>row.id));
  await boxes.nth(0).check();await waitCount(1);
  await all.click();
  // Row 3 changed since this page loaded, so it is not selected behind the administrator's back.
  await waitCount(7);await scope.filter({hasText:'1 investigation(s) on this page changed since it loaded and were not selected.'}).waitFor();
  assert.deepEqual(queries,['']);
  assert.equal(await boxes.nth(0).isChecked(),true);assert.equal(await boxes.nth(1).isChecked(),true);assert.equal(await boxes.nth(2).isChecked(),false);
  await scope.filter({hasText:'5 selected on other pages or filters.'}).waitFor();
  await scope.filter({hasText:'Added 6 matching investigation(s) to the selection.'}).waitFor();
  for(const width of [390,768,1440]){await page.setViewportSize({width,height:1000});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));await capture('bulk-retriage-all-'+width);}
  await page.setViewportSize({width:1440,height:1000});
  // Submission is unchanged: exact revisions, approval withdrawal confirmed explicitly.
  await page.locator('#bulk-retriage').click();await page.locator('#bulk-retriage-form').waitFor();
  await page.locator('#bulk-retriage-form [name=reason]').fill('Threat context changed across the view');
  await page.locator('#bulk-retriage-form [name=withdraw]').check();
  await page.getByRole('button',{name:'Queue fresh triage for 7',exact:true}).click();
  await page.locator('#toast').filter({hasText:'Fresh triage queued for 7 investigation(s).'}).waitFor();
  assert.equal(posts.length,1);
  const sent=Object.fromEntries(posts[0].items.map(item=>[item.id,item.expected_revision]));
  assert.equal(sent[hex(1)],hex(1001));assert.equal(sent[hex(2)],hex(1002));assert.equal(sent[hex(3)],undefined);assert.equal(sent[hex(204)],hex(1204));
  assert.equal(posts[0].withdraw_approval,true);
  // The cached filter and a server's view each ask for their own scope; more than the limit is reported.
  offered={limit:50,more:true,items:Array.from({length:50},(_,n)=>({id:hex(300+n),host_id:host,expected_revision:hex(1300+n),approved:false,executable:'/srv/all/many-'+n}))};
  await page.goto(new URL('/#investigations/cached',page.url()).href);
  await page.waitForFunction(()=>document.querySelector('#investigation-filter')?.value==='cached'&&document.querySelector('#bulk-retriage-all')&&document.querySelector('#bulk-retriage-count')?.textContent==='0');
  await all.click();await waitCount(50);
  assert.equal(queries.at(-1),'?cached=true');
  await scope.filter({hasText:'More investigations match than can be re-triaged at once (at most 50).'}).waitFor();
  assert.equal(await all.isDisabled(),true);
  await page.locator('#bulk-retriage-clear').click();await waitCount(0);assert.equal(await all.isDisabled(),false);
  offered={limit:50,more:false,items:[]};
  await page.goto(new URL('/#servers/'+encodeURIComponent(host)+'/investigations',page.url()).href);
  await page.getByText('Investigations for this server only.').waitFor();await all.waitFor();
  await all.click();await scope.filter({hasText:'No investigation in this view can be re-triaged right now.'}).waitFor();
  assert.equal(queries.at(-1),'?host_id='+encodeURIComponent(host));assert.equal(await count.textContent(),'0');
  assert.equal(await page.evaluate(()=>window.__allInjected),undefined);
 }finally{
  await page.setViewportSize({width:1440,height:1000});await page.unroute('**/api/investigations?*',rows);await page.unroute('**/api/investigations/retriage-candidates*',candidates);await page.unroute('**/api/investigations/retriage',submit);await page.goto(new URL('/#overview',page.url()).href);
 }
};
