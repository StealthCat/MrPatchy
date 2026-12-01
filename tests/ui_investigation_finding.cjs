const assert=require('assert/strict');
// Exact triage finding from a notification (#1979): #servers/<host>/investigations/finding/<id>
// asks the list API for that one row, renders the normal card, and explains a missing finding.
module.exports=async(page,capture)=>{
 const now=Date.now()/1000,seen=[];
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const row={id:'tool-55',host_id:host,evidence:{executable:'/usr/bin/tool-55',uid:0},verdict:'high',approved:false,last_seen:now,analysis:'Unexpected outbound connection.',retry:null,revision:'a'.repeat(64),known_good_reuse:null};
 await page.route('**/api/investigations?*',route=>{const url=new URL(route.request().url());seen.push(url.searchParams);return route.fulfill({json:url.searchParams.get('id')==='tool-55'?[row]:[]});});
 const base='#servers/'+encodeURIComponent(host)+'/investigations';
 try{
  await page.goto(new URL('/'+base+'/finding/tool-55',page.url()).href);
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
   await capture('investigation-finding-'+width);
  }
  await page.setViewportSize({width:1440,height:1000});
  // The server list stays reachable.
  await page.getByRole('link',{name:'← All investigations for this server'}).click();
  await page.waitForFunction(expected=>location.hash===expected,base);
  // A finding that no longer exists explains itself instead of showing an empty list.
  await page.goto(new URL('/'+base+'/finding/removed',page.url()).href);
  await page.getByText('Finding unavailable',{exact:true}).waitFor();
  assert.equal(seen.at(-1).get('id'),'removed');
  await page.goto(new URL('/'+base+'/finding/a%2Fb',page.url()).href);
  await page.getByText('Invalid finding link',{exact:true}).waitFor();
 }finally{await page.unroute('**/api/investigations?*');}
};
