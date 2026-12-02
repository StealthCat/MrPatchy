const assert=require('assert/strict');
// Exact triage finding from a notification (#1979): #servers/<host>/investigations/finding/<id>
// asks the list API for that one row, renders the normal card, and explains a missing finding.
module.exports=async(page,capture)=>{
 const now=Date.now()/1000,seen=[];
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const row={id:'tool-55',host_id:host,evidence:{executable:'/usr/bin/tool-55',uid:0},verdict:'high',approved:false,last_seen:now,analysis:'Unexpected outbound connection.',retry:null,revision:'a'.repeat(64),known_good_reuse:null};
 const executable='/usr/bin/<fixture>';
 const otherHost='other-host';
 const pending=Array.from({length:50},(_,n)=>({id:'pending-'+n,host_id:n===0?otherHost:host,
  executable:n===0?executable:'/usr/bin/pending-'+n,verdict:'pending',last_seen:now,
  retry_state:n===0?'paused':'ready',next_at:0}));
 const review={id:row.id,host_id:host,executable:row.evidence.executable,verdict:'high',
  last_seen:now,retry_state:null,next_at:0};
 const hostPattern='**/api/hosts';
 const hostsHandler=async route=>{
  const original=await route.fetch();
  await route.fulfill({response:original,json:[...(await original.json()),{id:otherHost,name:'Server <two>',enabled:true}]});
 };
 await page.route(hostPattern,hostsHandler);
 await page.route('**/api/investigations?*',route=>{
  const {searchParams:q}=new URL(route.request().url());seen.push(q);
  const filters={open:[...pending,review],pending,review:[review],failed:[]};
  const results=q.has('queue')?filters[q.get('queue')]||[]:q.get('id')==='tool-55'?[row]:[];
  const offset=Number(q.get('offset')||0),limit=Number(q.get('limit')||50);
  return route.fulfill({json:results.slice(offset,offset+limit)});
 });
 const base='#servers/'+encodeURIComponent(host)+'/investigations';
 try{
  const heading=()=>page.getByRole('heading',{name:'Triage queue',exact:true});
  const table=page.getByRole('table',{name:'Open triage findings'});
  await page.locator('[data-nav=triage-queue]').click();
  await heading().waitFor();
  assert.equal(await page.locator('[data-nav=triage-queue]').getAttribute('aria-current'),'page');
  assert.equal(await table.getByRole('row').count(),51);
  assert.equal(seen.at(-1).get('limit'),'51');
  const escaped=table.getByRole('row',{name:/Server <two>/});
  await escaped.getByText(executable,{exact:true}).waitFor();
  await escaped.getByText('AI paused',{exact:true}).waitFor();
  assert.equal(await escaped.locator('fixture, two').count(),0);
  assert.equal(await page.locator('#content [data-admin]').count(),0);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   assert(await escaped.getByRole('link').evaluate(link=>{
    const bounds=link.getBoundingClientRect();
    const viewport=link.closest('.table-wrap').getBoundingClientRect();
    return bounds.left>=viewport.left&&bounds.right<=viewport.right;
   }),'the finding link stays in view without horizontal scrolling');
   if(capture)await capture('triage-queue-'+width,false);
  }
  await page.getByRole('button',{name:'Next',exact:true}).click();
  await table.getByText('High risk',{exact:true}).waitFor();
  assert.equal(await page.evaluate(()=>location.hash),'#triage-queue?page=2');
  assert.equal(seen.at(-1).get('offset'),'50');
  assert.equal(await page.getByRole('button',{name:'Next',exact:true}).isDisabled(),true);
  const open=table.getByRole('link',{name:/Open \/usr\/bin\/tool-55/});
  assert.equal(await open.getAttribute('href'),base+'/finding/tool-55');
  await open.click();
  const card=page.locator('#investigation-finding .card.investigation.investigation-target');
  await card.waitFor();
  const query=seen.at(-1);
  assert.equal(query.get('host_id'),host);assert.equal(query.get('id'),'tool-55');assert.equal(query.get('limit'),'1');
  assert.equal(await card.locator('code').first().textContent(),'/usr/bin/tool-55');
  assert.equal(await page.evaluate(()=>document.activeElement?.classList.contains('investigation-target')),true);
  // Administrators keep the same exact-identity actions as the list card; no bulk checkbox.
  assert.equal(await card.getByRole('button',{name:'Review & approve'}).count(),1);
  assert.equal(await card.locator('input[type=checkbox]').count(),0);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   if(capture)await capture('investigation-finding-'+width);
  }
  await page.setViewportSize({width:1440,height:1000});
  await page.goBack();
  await table.getByText('High risk',{exact:true}).waitFor();
  assert.equal(await page.evaluate(()=>location.hash),'#triage-queue?page=2');
  await page.getByRole('combobox',{name:'Status'}).selectOption('review');
  await page.getByRole('button',{name:'Apply filters'}).click();
  await page.waitForFunction(()=>location.hash==='#triage-queue?status=review');
  await page.reload();
  await table.getByText('High risk',{exact:true}).waitFor();
  assert.equal(await page.getByRole('combobox',{name:'Status'}).inputValue(),'review');
  assert.equal(seen.at(-1).get('queue'),'review');
  assert.equal(await page.getByRole('link',{name:'Investigation history'}).getAttribute('href'),'#investigations');
  await page.getByRole('combobox',{name:'Status'}).selectOption('failed');
  await page.getByRole('button',{name:'Apply filters'}).click();
  await page.getByText('No matching open findings',{exact:true}).waitFor({timeout:10000});
  await page.goto(new URL('/'+base+'/finding/tool-55',page.url()).href);
  await card.waitFor();
  // The server list stays reachable.
  await page.getByRole('link',{name:'← All investigations for this server'}).click();
  await page.waitForFunction(expected=>location.hash===expected,base);
  // A finding that no longer exists explains itself instead of showing an empty list.
  await page.goto(new URL('/'+base+'/finding/removed',page.url()).href);
  await page.getByText('Finding unavailable',{exact:true}).waitFor();
  assert.equal(seen.at(-1).get('id'),'removed');
  await page.goto(new URL('/'+base+'/finding/a%2Fb',page.url()).href);
  await page.getByText('Invalid finding link',{exact:true}).waitFor();
 }finally{await page.unroute('**/api/investigations?*');await page.unroute(hostPattern,hostsHandler);}
};
