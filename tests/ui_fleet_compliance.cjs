const assert=require('assert/strict');
const fs=require('node:fs/promises');
// Servers page patch-compliance card (#1950): counts, honest unknowns, drill-down and layout.
module.exports=async(page,capture)=>{
 const now=Date.now()/1000;let fail=false,writes=0,summaryReads=0;const drilled=[];
 const item=(key,label,servers,extra={})=>({key,label,servers,description:label+' description',filter:{enabled:true,compliance:key},results:'/api/fleet/patch-compliance/servers?group='+key,...extra});
 const summary={as_of:now,definition_version:1,denominator:{servers:7},freshness:{window_seconds:7200,fresh_after:now-7200},deadlines_hours:{critical:24},
  groups:[item('compliant','Compliant',3),item('overdue','Overdue',2),item('unknown','=1+1 Unknown, with a <img src=x onerror="window.__complianceInjected=true">',2)],
  overdue_age_buckets:[{key:'0-7',label:'0–7 days overdue',packages:4,servers:1,min_days_overdue:0,max_days_overdue:7,results:'/api/fleet/patch-compliance/servers?group=overdue&age=0-7'},
   {key:'8-30',label:'8–30 days overdue',packages:0,servers:0,min_days_overdue:7,max_days_overdue:30,results:'/api/fleet/patch-compliance/servers?group=overdue&age=8-30'},
   {key:'31+',label:'Over 30 days overdue',packages:2,servers:1,min_days_overdue:30,max_days_overdue:null,results:'/api/fleet/patch-compliance/servers?group=overdue&age=31%2B'}],
  bucket_scope:'Overdue packages on servers in the overdue group'};
 const route=r=>{summaryReads++;return fail?r.fulfill({status:500,json:{detail:'boom'}}):r.fulfill({json:summary});};
 const servers=r=>{drilled.push(new URL(r.request().url()));r.fulfill({json:{as_of:now,offset:0,limit:50,matched_hosts:1,stale_hosts:0,fresh_after:now-7200,
  hosts:[{id:'h1',name:'old-web',state:'online',enabled:true,last_seen:now,fresh:true,matching_package_count:1,matching_packages:[{name:'sudo',installed:'1',candidate:'2',priority:'critical',overdue:true}]}]}});};
 const observe=request=>{if(new URL(request.url()).pathname.startsWith('/api/')&&!['GET','HEAD'].includes(request.method()))writes++;};page.on('request',observe);
 await page.route('**/api/fleet/patch-compliance',route);await page.route('**/api/fleet/patch-compliance/servers?*',servers);
 try{
  const open=async()=>{await page.goto(new URL('/#servers',page.url()).href);await page.locator('#fleet-patch-compliance').waitFor();};
  await open();const card=page.locator('#fleet-patch-compliance');
  await card.locator('.compliance-table').first().waitFor();
  const text=await card.innerText();
  assert.match(text,/Compliant[^\n]*\n?[^\n]*\s3\s*43%/);assert.match(text,/never as compliant/);assert.match(text,/Out of 7 enabled servers/);assert.match(text,/within 2 hours/);
  assert.equal(await page.locator('#content img[src=x]').count(),0);
  const downloadButton=card.getByRole('button',{name:'Download CSV'});
  await downloadButton.waitFor({timeout:4000});
  const snapshotReads=summaryReads,urlBeforeDownload=page.url();
  const [download]=await Promise.all([page.waitForEvent('download'),downloadButton.click()]);
  assert.match(download.suggestedFilename(),/^mrpatchy-patch-compliance-\d{4}-\d{2}-\d{2}\.csv$/);
  const csv=await fs.readFile(await download.path(),'utf8');
  assert.ok(csv.startsWith('\uFEFFSection,Key,Label,Servers,Packages,Lower bound days (exclusive),Upper bound days (inclusive),Value\r\n'));
  assert.ok(csv.includes('Report,evaluated_at_utc,,,,,,'+new Date(now*1000).toISOString()));
  assert.ok(csv.includes('Report,definition_version,,,,,,1'));
  assert.ok(csv.includes('Report,enabled_servers,,,,,,7'));
  assert.ok(csv.includes('Report,freshness_window_seconds,,,,,,7200'));
  assert.ok(csv.includes('Report,fresh_after_utc,,,,,,'+new Date((now-7200)*1000).toISOString()));
  assert.ok(csv.includes('Priority deadline (hours),critical,,,,,,24'));
  assert.ok(csv.includes('Compliance,compliant,Compliant,3,,,,'));
  assert.ok(csv.includes('Compliance,overdue,Overdue,2,,,,'));
  assert.ok(csv.includes('Compliance,unknown,"\'=1+1 Unknown, with a <img src=x onerror=""window.__complianceInjected=true"">",2,,,,'));
  assert.ok(csv.includes('Overdue age,0-7,0–7 days overdue,1,4,0,7,'));
  assert.ok(csv.includes('Overdue age,8-30,8–30 days overdue,0,0,7,30,'));
  assert.ok(csv.includes('Overdue age,31+,Over 30 days overdue,1,2,30,,'));
  assert.equal(summaryReads,snapshotReads,'download uses the displayed report without refetching');
  assert.equal(page.url(),urlBeforeDownload,'download stays on the Servers page');
  // Per-server rows (#2130) come from the server-side export, with its truncation flag shown.
  let exportCsrf=null,truncatedExport=false;
  const rowsCsv='as_of_utc,definition_version,server_id,server_name,compliance_group\r\n2026-12-04T00:00:00Z,1,h1,old-web,overdue\r\n';
  const exportRoute=r=>{exportCsrf=r.request().headers()['x-csrf-token']||'';r.fulfill({status:200,body:rowsCsv,headers:{'content-type':'text/csv; charset=utf-8',
   'x-mrpatchy-compliance-export-truncated':String(truncatedExport),'x-mrpatchy-compliance-export-max-servers':'10000'}});};
  await page.route('**/api/fleet/patch-compliance/servers.csv',exportRoute);
  try{
   const rowsButton=card.getByRole('button',{name:'Download server rows'});
   const [rowsDownload]=await Promise.all([page.waitForEvent('download'),rowsButton.click()]);
   assert.match(rowsDownload.suggestedFilename(),/^mrpatchy-patch-compliance-servers-\d{4}-\d{2}-\d{2}\.csv$/);
   assert.equal(await fs.readFile(await rowsDownload.path(),'utf8'),rowsCsv);
   assert.ok(exportCsrf,'export sends the session CSRF header');
   await card.getByText('Per-server compliance CSV downloaded',{exact:false}).waitFor();
   truncatedExport=true;
   const [partial]=await Promise.all([page.waitForEvent('download'),rowsButton.click()]);
   assert.match(partial.suggestedFilename(),/^mrpatchy-patch-compliance-servers-\d{4}-\d{2}-\d{2}-partial\.csv$/);
   await card.getByText('Downloaded the first 10000 servers by name. The file is marked partial.',{exact:false}).waitFor();
   assert.equal(await rowsButton.isEnabled(),true);
  }finally{await page.unroute('**/api/fleet/patch-compliance/servers.csv',exportRoute);}
  // A 401 whose error body arrives after the session changed must not sign the newer session out;
  // a 401 for the current session still shows the sign-in prompt.
  const expired=r=>r.fulfill({status:401,json:{detail:'Not signed in'}});
  await page.route('**/api/fleet/patch-compliance/servers.csv',expired);
  await page.evaluate(()=>{
   window.__exportLogins=[];window.__realShowLogin=window.showLogin;window.showLogin=reason=>window.__exportLogins.push(reason);
   window.__realJson=Response.prototype.json;
   Response.prototype.json=function(){const body=window.__realJson.call(this);if(!new URL(this.url).pathname.endsWith('/servers.csv'))return body;
    window.__jsonPending=true;return new Promise(resolve=>{window.__releaseJson=()=>resolve(body);});};
  });
  try{
   const rowsButton=card.getByRole('button',{name:'Download server rows'});
   for(const changeSession of [true,false]){
    await page.evaluate(()=>{window.__jsonPending=false;window.__exportLogins=[];});
    await rowsButton.click();
    await page.waitForFunction(()=>window.__jsonPending===true);
    await page.evaluate(change=>{if(change)sessionRevision++;window.__releaseJson();},changeSession);
    if(changeSession){
     await page.waitForTimeout(200);
     assert.deepEqual(await page.evaluate(()=>window.__exportLogins),[],'a stale 401 never signs out the newer session');
     assert.doesNotMatch(await card.innerText(),/Download failed/);
    }else{
     await page.waitForFunction(()=>window.__exportLogins.length===1);
     await card.getByText('Download failed: Not signed in',{exact:false}).waitFor();
    }
   }
  }finally{
   await page.evaluate(()=>{window.showLogin=window.__realShowLogin;Response.prototype.json=window.__realJson;});
   await page.unroute('**/api/fleet/patch-compliance/servers.csv',expired);
  }
  // A zero count offers no drill-down; the others do.
  assert.equal(await card.locator('[data-compliance-results]').count(),5);
  await card.getByRole('button',{name:'View 1 over 30 days overdue servers'}).click();
  await page.locator('#fleet-query-results table').waitFor();
  assert.equal(drilled.at(-1).searchParams.get('age'),'31+');assert.equal(drilled.at(-1).searchParams.get('group'),'overdue');assert.equal(drilled.at(-1).searchParams.get('limit'),'50');
  assert.match(await page.locator('#fleet-query-results').innerText(),/old-web[\s\S]*sudo[\s\S]*overdue/);
  await capture('fleet-patch-compliance-drilldown');
  await page.locator('#modal').evaluate(d=>d.close());
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'overflow at '+width);
   await downloadButton.scrollIntoViewIfNeeded();
   await capture('fleet-patch-compliance-'+width,false);
  }
  const viewer=async route=>{const response=await route.fetch();await route.fulfill({response,json:{...await response.json(),role:'viewer'}});};
  await page.route('**/api/identity',viewer);
  try{
   await page.goto(new URL('/?compliance-role=viewer#servers',page.url()).href);
   await page.waitForFunction(()=>document.body.dataset.role==='viewer');
   const [viewerDownload]=await Promise.all([page.waitForEvent('download'),downloadButton.click()]);
   assert.equal(await fs.readFile(await viewerDownload.path(),'utf8'),csv,'viewers export the same authorized summary');
  }finally{await page.unroute('**/api/identity',viewer);}
  fail=true;await open();await card.getByText('Unable to load patch compliance',{exact:false}).waitFor();
  assert.equal(await downloadButton.count(),0,'no export is offered without a report');
  assert.equal(await page.evaluate(()=>window.__complianceInjected),undefined);assert.equal(writes,0);
 }finally{page.off('request',observe);await page.unroute('**/api/fleet/patch-compliance',route);await page.unroute('**/api/fleet/patch-compliance/servers?*',servers);await page.setViewportSize({width:1440,height:1000});}
};
