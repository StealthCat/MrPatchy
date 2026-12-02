const assert=require('assert/strict');
// Servers page patch-compliance card (#1950): counts, honest unknowns, drill-down and layout.
module.exports=async(page,capture)=>{
 const now=Date.now()/1000;let fail=false,writes=0;const drilled=[];
 const item=(key,label,servers,extra={})=>({key,label,servers,description:label+' description',filter:{enabled:true,compliance:key},results:'/api/fleet/patch-compliance/servers?group='+key,...extra});
 const summary={as_of:now,definition_version:1,denominator:{servers:7},freshness:{window_seconds:7200,fresh_after:now-7200},deadlines_hours:{critical:24},
  groups:[item('compliant','Compliant',3),item('overdue','Overdue',2),item('unknown','Unknown <img src=x onerror="window.__complianceInjected=true">',2)],
  overdue_age_buckets:[{key:'0-7',label:'0–7 days overdue',packages:4,servers:1,results:'/api/fleet/patch-compliance/servers?group=overdue&age=0-7'},
   {key:'8-30',label:'8–30 days overdue',packages:0,servers:0,results:'/api/fleet/patch-compliance/servers?group=overdue&age=8-30'},
   {key:'31+',label:'Over 30 days overdue',packages:2,servers:1,results:'/api/fleet/patch-compliance/servers?group=overdue&age=31%2B'}],
  bucket_scope:'Overdue packages on servers in the overdue group'};
 const route=r=>fail?r.fulfill({status:500,json:{detail:'boom'}}):r.fulfill({json:summary});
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
  // A zero count offers no drill-down; the others do.
  assert.equal(await card.locator('[data-compliance-results]').count(),5);
  await card.getByRole('button',{name:'View 1 over 30 days overdue servers'}).click();
  await page.locator('#fleet-query-results table').waitFor();
  assert.equal(drilled.at(-1).searchParams.get('age'),'31+');assert.equal(drilled.at(-1).searchParams.get('group'),'overdue');assert.equal(drilled.at(-1).searchParams.get('limit'),'50');
  assert.match(await page.locator('#fleet-query-results').innerText(),/old-web[\s\S]*sudo[\s\S]*overdue/);
  await capture('fleet-patch-compliance-drilldown');
  await page.locator('#modal').evaluate(d=>d.close());
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'overflow at '+width);}
  await page.setViewportSize({width:1440,height:1000});await card.scrollIntoViewIfNeeded();await capture('fleet-patch-compliance',false);
  fail=true;await open();await card.getByText('Unable to load patch compliance',{exact:false}).waitFor();
  assert.equal(await page.evaluate(()=>window.__complianceInjected),undefined);assert.equal(writes,0);
 }finally{page.off('request',observe);await page.unroute('**/api/fleet/patch-compliance',route);await page.unroute('**/api/fleet/patch-compliance/servers?*',servers);await page.setViewportSize({width:1440,height:1000});}
};
