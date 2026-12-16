const assert=require('assert/strict');
// Release plans show what happens to every installed package and running service (#3200).
module.exports=async(page,host)=>{
 const now=Date.now()/1000,planId='8'.repeat(36),digest='8'.repeat(64);
 const hostile='<img src=x onerror=window.coverageInjected=1>';
 const coverage={packages:{installed:1234,upgrade:1200,unchanged:20,remove:6,unavailable:8,held:1,new:41},
  attention:[{package:'php8.2-fpm',installed:'8.2.7',outcome:'remove',services:['php8.2-fpm.service'],successor:'php8.4-fpm',source:'versioned-name',note:''},
   {package:'legacyd'+hostile,installed:'1.0',outcome:'unavailable',services:[],successor:'',source:'',note:'No replacement proposed'+hostile}],
  services:[{unit:'nginx.service',package:'nginx',outcome:'upgrade',successor:'',after:'nginx.service'},
   {unit:'php8.2-fpm.service',package:'php8.2-fpm',outcome:'remove',successor:'php8.4-fpm',after:'php8.4-fpm.service'},
   {unit:'custom.service'+hostile,package:'',outcome:'unpackaged',successor:'',after:'custom.service'+hostile},
   {unit:'gone.service',package:'gone',outcome:'remove',successor:'',after:''}]};
 const additions=[{package:'php8.4-fpm',version:'8.4.1-1',replaces:['php8.2-fpm'],source:'versioned-name',reason:'Closest newer version of php8.2-fpm that Debian 13 provides'+hostile}];
 const edits=[{path:'/etc/php/8.4/fpm/php.ini',migrated_from:'/etc/php/8.2/fpm/php.ini',created:true,diff:'-old\n+new\n'}];
 let plan={target:{distribution:'Debian',from_version:'12',version:'13'},expires:now+3600,blockers:[],warnings:[],authorization:'GO authorizes this reviewed plan.',transaction:[],coverage,additions,edits};
 const planRoute=route=>route.fulfill({json:{id:planId,state:'ready',digest,job_id:'',plan}});
 const preflight=route=>route.fulfill({json:{state:'clear',threshold_percent:10,collected:now,warnings:[],gaps:[]}});
 await page.route('**/api/hosts/'+host+'/patch-preflight',preflight);
 await page.route('**/api/hosts/'+host+'/releases/'+planId,planRoute);
 const open=async()=>{await page.evaluate(({host,planId})=>{reviewRelease(host,planId);},{host,planId});await page.locator('#approve-release').waitFor();};
 const close=async()=>{if(await page.evaluate(()=>document.querySelector('#modal').open))await page.locator('#close-modal').click();};
 try{
  await open();
  const summary=await page.locator('#release-coverage-summary').innerText();
  assert.match(summary,/All 1,234 installed packages are accounted for: 1,200 upgraded, 20 unchanged, 6 removed and 8 not provided by the new release, with 1 kept at the installed version\. The plan installs 41 new packages\./);
  // Additions are a visible table, not hidden in the transaction list.
  const addition=await page.locator('#release-additions tbody tr').innerText();
  assert.match(addition,/php8\.4-fpm\s+8\.4\.1-1\s+php8\.2-fpm\s+Closest newer version/);
  // A package without a replacement opens the attention list and is marked.
  assert.equal(await page.locator('#release-attention').getAttribute('open'),'');
  const rows=page.locator('#release-attention tbody tr');
  assert.equal(await rows.count(),2);
  assert.match(await rows.nth(0).innerText(),/php8\.2-fpm\s+8\.2\.7\s+Removed\s+php8\.2-fpm\.service\s+php8\.4-fpm/);
  assert.match(await rows.nth(1).innerText(),/Not provided by the new release[\s\S]*None[\s\S]*No replacement proposed/);
  await page.locator('#release-services summary').click();
  const services=page.locator('#release-services tbody tr');
  assert.match(await services.nth(0).innerText(),/nginx\.service\s+nginx\s+Upgraded\s+Expected running/);
  assert.match(await services.nth(1).innerText(),/Removed · replaced by php8\.4-fpm\s+Expected as php8\.4-fpm\.service/);
  assert.match(await services.nth(2).innerText(),/Not from a package\s+Expected running/);
  assert.match(await services.nth(3).innerText(),/gone\.service\s+gone\s+Removed\s+Ends with its package/);
  // The carried-over configuration names where it came from.
  assert.match(await page.locator('#modal-body details.source summary').first().innerText(),/\/etc\/php\/8\.4\/fpm\/php\.ini · carried over from \/etc\/php\/8\.2\/fpm\/php\.ini/);
  // Server-supplied text is escaped everywhere.
  assert.equal(await page.locator('#modal-body img').count(),0);
  assert.equal(await page.evaluate(()=>window.coverageInjected),undefined);
  // No horizontal page overflow on a narrow screen.
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth+1));
  // Fully covered: the attention list stays closed and says so.
  plan={...plan,coverage:{...coverage,attention:[]},additions:[]};await close();await open();
  assert.equal(await page.locator('#release-attention').getAttribute('open'),null);
  assert.equal(await page.locator('#release-additions').count(),0);
  await page.locator('#release-attention summary').click();
  assert.match(await page.locator('#release-attention').innerText(),/Every package that was installed on purpose or runs a service is upgraded or unchanged\./);
  // Plans made before this change have no coverage and render as before.
  plan={target:plan.target,expires:plan.expires,blockers:[],warnings:[],authorization:plan.authorization};await close();await open();
  assert.equal(await page.locator('#release-coverage-summary').count(),0);
  assert.equal(await page.locator('#approve-release').isEnabled(),true);
 }finally{await close();await page.unroute('**/api/hosts/'+host+'/patch-preflight',preflight);await page.unroute('**/api/hosts/'+host+'/releases/'+planId,planRoute);}
};
