const assert=require('assert/strict');
module.exports=async(page,capture)=>{
 const handlers=[];const handler=async route=>{
  const url=new URL(route.request().url());if(url.pathname!='/api/security/coverage')return route.fallback();
  assert.equal(route.request().method(),'GET');handlers.push(url.searchParams.get('q'));
  const scan={state:'incomplete',created:Date.now()/1000,signatures:'unknown',overdue:false,scanned:0,findings:0,roots:['/srv'],gaps:['Scanner missing'],last_attempt:null};
  const item=(id,name)=>({id,name,enabled:true,last_seen:Date.now()/1000,open_incidents:2,suppressed:1,needs_attention:1,expected_hours:24,engines:{ClamAV:scan,YARA:{...scan,state:'never_scanned'}}});
  return route.fulfill({json:{summary:{servers:4,disabled:0,open_incidents:8,suppressed:4,needs_attention:4},items:[item('coverage-host','Coverage fixture'),item('coverage-supported','Coverage supported'),item('coverage-none','Coverage no status'),item('coverage-unlisted','Coverage unlisted')],more:false}});
 };
 // Search results reuse the os_upgrade status already loaded from /api/hosts (#2371): only 'available' shows the badge.
 const upgrade={status:'available',distribution:'debian<img src=x onerror="window.__coverageInjected=true">',from_version:'12',to_version:'13',message:''};
 const upgradeLabel='Distribution upgrade available: debian<img src=x onerror="window.__coverageInjected=true"> 12 to 13';
 const host=(id,name,extra={})=>({id,name,address:'192.0.2.10',architecture:'amd64',state:'online',enabled:true,last_seen:Date.now()/1000,integrity:[],error:'',...extra});
 const hostRows=[host('coverage-host','Coverage fixture',{os_upgrade:upgrade}),host('coverage-supported','Coverage supported',{os_upgrade:{...upgrade,status:'supported'}}),host('coverage-none','Coverage no status')];
 const hosts=route=>route.fulfill({json:hostRows});
 await page.route('**/api/hosts',hosts);
 await page.route('**/api/**',handler);
 try{
  await page.goto(new URL('/?coverage-upgrade=1#security',page.url()).href);
  // The badge's accessible label joins the heading name, as on the server page heading.
  const card=name=>page.locator('#coverage-results article').filter({has:page.locator('h2',{hasText:name})});
  await card('Coverage fixture').waitFor();
  assert.match(await card('Coverage fixture').innerText(),/2 open incidents .*1 need attention .*1 temporarily suppressed/);
  assert.match(await page.locator('#coverage-results').innerText(),/8 open or acknowledged scanner incidents .*4 need attention/);
  assert.match(await card('Coverage fixture').getByRole('heading',{level:2}).innerText(),/^Coverage fixture/);
  assert.equal(await page.locator('#coverage-results .upgrade-badge').count(),1);
  const badge=card('Coverage fixture').locator('h2 .upgrade-badge');
  assert.equal(await badge.getAttribute('role'),'img');assert.equal(await badge.getAttribute('aria-label'),upgradeLabel);assert.equal(await badge.getAttribute('title'),upgradeLabel);
  for(const name of ['Coverage supported','Coverage no status','Coverage unlisted'])assert.equal(await card(name).locator('.upgrade-badge').count(),0,name);
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.evaluate(()=>window.__coverageInjected),undefined);
  await card('Coverage fixture').getByRole('heading',{name:'ClamAV · Incomplete coverage',exact:true}).waitFor();
  await card('Coverage fixture').getByRole('heading',{name:'YARA · No durable receipt',exact:true}).waitFor();
  assert.equal(await card('Coverage fixture').getByRole('link',{name:'Review server security'}).getAttribute('href'),'#servers/coverage-host/security');
  await page.locator('#coverage-search input').fill('fixture');await Promise.all([page.waitForResponse(r=>r.url().includes('/security/coverage?')&&r.url().includes('q=fixture')),page.getByRole('button',{name:'Find servers',exact:true}).click()]);
  assert.equal(handlers.at(-1),'fixture');
  await card('Coverage fixture').locator('h2 .upgrade-badge').waitFor();assert.equal(await page.locator('#coverage-results .upgrade-badge').count(),1);
  if(capture)await capture('security-coverage-desktop');
  await page.setViewportSize({width:390,height:844});
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1),'Coverage page must fit the mobile viewport');
  if(capture)await capture('security-coverage-mobile');
  await page.setViewportSize({width:1440,height:1000});
 }finally{await page.unroute('**/api/**',handler);await page.unroute('**/api/hosts',hosts);}
 // Reload so later checks see the real server list again.
 await page.goto(new URL('/?coverage-upgrade=0#overview',page.url()).href);await page.locator('#content').waitFor();
};
