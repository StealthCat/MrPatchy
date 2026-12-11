const assert=require('assert/strict');
// Security coverage page: find servers with a Python package from stored evidence (#2702, API #2673).
// Read-only; unknown or stale evidence is never shown as the package being absent today.
module.exports=async(page,capture)=>{
 const now=Math.floor(Date.now()/1000),originalViewport=page.viewportSize();
 let mode='populated',reads=0,release,started;const queries=[];
 const gaps=['Only stored inventories are searched; Python environments that were not reported are unknown.','Versions are reported metadata matched as exact strings; <b>no</b> version ranges or advisories are evaluated.'];
 const populated={query:{name:'requests',version:null},counts:{found:1,absent:2,unknown:2},gaps,
  matches:[{server:'py-alpha',environment:'system:/usr/lib/python3/dist-packages',scope:'system',workload:null,path:'/usr/lib/python3/dist-packages <img src=x onerror=window.__pyLookupInjected=true>',version:'2.31.0'},
   {server:'py-alpha',environment:'venv:/srv/app/.venv',scope:'virtualenv',workload:'web',path:'/srv/app/.venv',version:'2.32.3'}],
  servers:[
   {server:'py-delta',state:'absent',matches:0,unknown:[],evidence:{state:'current',collected_at:now-3600}},
   {server:'py-echo',state:'absent',matches:0,unknown:[],evidence:{state:'stale',collected_at:now-86400*3}},
   {server:'py-charlie',state:'unknown',matches:0,unknown:[{environment:null,reason:'no_inventory',explanation:'No Python dependency inventory is stored for this server.'}],evidence:{state:'not_collected',collected_at:null}},
   {server:'py-bravo',state:'unknown',matches:0,unknown:[{environment:'venv:/opt/<i>x</i>',reason:'inaccessible',explanation:'The environment was not accessible.'}],evidence:{state:'current',collected_at:now-60}},
   {server:'py-alpha',state:'found',matches:2,unknown:[],evidence:{state:'current',collected_at:now-120}}]};
 const handler=async route=>{
  const request=route.request();
  if(request.method()!=='GET')throw new Error('Python package lookup must not write');
  reads++;queries.push(new URL(request.url()).search);
  if(mode==='invalid')return route.fulfill({status:400,json:{detail:'Enter a valid Python package name.'}});
  if(mode==='hold'){started();await new Promise(resolve=>release=resolve);}
  if(mode==='empty')return route.fulfill({json:{query:{name:'requests',version:'2.31.0'},counts:{found:0,absent:0,unknown:0},gaps,matches:[],servers:[]}});
  if(mode==='malformed')return route.fulfill({json:{servers:'broken'}});
  return route.fulfill({json:populated});
 };
 await page.route('**/api/python-packages?**',handler);
 const card=page.locator('#python-package-lookup'),results=card.locator('.python-package-results');
 const search=async(name,version='')=>{await card.getByLabel('Package name').fill(name);await card.getByLabel('Exact version (optional)').fill(version);await card.getByRole('button',{name:'Search Python packages'}).click();};
 try{
  await page.goto(new URL('/#overview',page.url()).href);await page.getByRole('heading',{name:'Fleet overview'}).waitFor();
  await page.goto(new URL('/#security',page.url()).href);await page.getByRole('heading',{name:'Find servers with a Python package'}).waitFor();
  assert.equal(reads,0,'nothing is searched until the form is submitted');
  await card.getByRole('button',{name:'Search Python packages'}).click();
  assert.equal(reads,0,'an empty name is not submitted');
  await search(' requests ');
  await results.locator('.python-package-servers').waitFor();
  assert.equal(queries.at(-1),'?name=requests','name is trimmed and no empty version is sent');
  assert.deepEqual(await results.locator('.status-facts span').allTextContents(),['1Found','2Unknown','2Not present']);
  const rows=results.locator('.python-package-server');
  assert.equal(await rows.count(),5);
  const text=await rows.allTextContents();
  assert.match(text[0],/^py-alphaFound/);assert.match(text[1],/^py-bravoUnknown/);assert.match(text[2],/^py-charlieUnknown/);
  assert.match(text[3],/^py-deltaNot present/);assert.match(text[4],/^py-echoNot present/);
  assert.equal(await rows.nth(0).getByRole('link',{name:'py-alpha'}).getAttribute('href'),'#servers/py-alpha/overview');
  const matches=await rows.nth(0).locator('.python-package-matches li').allTextContents();
  assert.equal(matches.length,2);
  assert.match(matches[0],/^Version 2\.31\.0 · system · \/usr\/lib\/python3\/dist-packages <img src=x onerror=window\.__pyLookupInjected=true>$/);
  assert.equal(matches[1],'Version 2.32.3 · virtualenv · workload web · /srv/app/.venv');
  assert.match(text[1],/Why some environments are unknown/);
  await rows.nth(1).locator('summary').click();
  assert.equal(await rows.nth(1).locator('details li').textContent(),'venv:/opt/<i>x</i> · The environment was not accessible.');
  assert.match(text[2],/Never collected/);
  assert.match(text[3],/Collected /);assert.doesNotMatch(text[3],/does not show the package is absent today/);
  assert.match(text[4],/Stale · the latest collection failed; last verified report from /);
  assert.match(text[4],/Not present in the last verified report only\. The latest collection failed, so this does not show the package is absent today\./);
  await card.locator('.python-package-gaps summary').click();
  assert.ok((await card.locator('.python-package-gaps').textContent()).includes('<b>no</b> version ranges'),'gaps are shown escaped');
  assert.equal(await card.locator('img,b,i,script').count(),0);
  assert.equal(await page.evaluate(()=>window.__pyLookupInjected),undefined);
  assert.equal(await page.locator('#coverage-search').isVisible(),true,'the coverage list stays usable');
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'no horizontal scroll at '+width);
   await card.scrollIntoViewIfNeeded();await capture('python-package-lookup-'+width);
  }
  await page.setViewportSize(originalViewport);
  mode='invalid';await search('bad name!');
  await results.getByRole('alert').filter({hasText:'Enter a valid Python package name.'}).waitFor();
  assert.doesNotMatch(await results.textContent(),/bad name!/,'the rejected value is not echoed');
  mode='empty';await search('requests','2.31.0');
  await results.getByText('No readable enabled servers to search.').waitFor();
  assert.equal(queries.at(-1),'?name=requests&version=2.31.0');
  assert.match(await results.locator('.python-package-query').textContent(),/requests 2\.31\.0/);
  mode='malformed';await search('requests');
  await results.getByText('The search result is unavailable in this response.').waitFor();
  // A slower earlier search cannot overwrite a newer one, and a late reply is ignored after leaving the page.
  mode='hold';let held=new Promise(resolve=>started=resolve);
  await search('requests');await held;
  mode='empty';await search('requests','2.31.0');await results.getByText('No readable enabled servers to search.').waitFor();
  mode='populated';release();await page.waitForTimeout(300);
  assert.equal(await results.locator('.python-package-servers').count(),0,'stale reply must not replace the newer result');
  mode='hold';held=new Promise(resolve=>started=resolve);
  await search('requests');await held;
  await page.goto(new URL('/#overview',page.url()).href);await page.getByRole('heading',{name:'Fleet overview'}).waitFor();
  mode='populated';release();await page.waitForTimeout(300);
  assert.equal(await page.locator('.python-package-servers').count(),0,'stale reply must not render elsewhere');
  assert.equal(reads,7,'each submitted search reads the endpoint once');
 }finally{
  if(release)release();
  await page.unroute('**/api/python-packages?**',handler);await page.setViewportSize(originalViewport);
  await page.goto(new URL('/#overview',page.url()).href);
  await page.getByRole('heading',{name:'Fleet overview'}).waitFor();
 }
};
