const assert=require('assert/strict');
// Server Patching page: stored administrator PyPI advisory scan card (#2698, scan from #2660).
// Admin-only; loading never sends anything; the Run action needs confirmation; failures stay in the card.
module.exports=async(page,capture)=>{
 const host='pypi-host',other='pypi-other',now=Math.floor(Date.now()/1000);
 const originalViewport=page.viewportSize();
 let role='admin',mode='fail',reads=[],posts=[],postMode='ok',release,started;
 const coverage='PyPI advisories from OSV.dev. <b>The server is not contacted.</b>';
 const row=(status,advisory,name,version,extra={})=>({component:name+'-key',environment:'system',workload:null,name,version,advisory,aliases:[],provenance:'pip',status,reason:'version '+version+' is in an affected range',...extra});
 const result=(over={})=>({checked:now-3600,source:'https://osv.dev',ecosystem:'PyPI',evidence_collected_at:now-7200,complete:true,evidence_reasons:[],sent:4,fetched:3,
  unknown_components:[],vendor_managed_components:[],components:[],unqueried:[],unretrieved:[],query_counts:null,
  results:[row('not_affected','PYSEC-2020-1','jinja2','3.1.4'),row('affected','GHSA-aaaa-bbbb-cccc <img src=x onerror=window.__pypiInjected=true>','requests','2.19.0',{aliases:['CVE-2026-1111']}),
   row('vendor_managed','PYSEC-2024-9','urllib3','1.26.5',{provenance:'distribution',reason:'distribution-managed; judge with the OS package advisory result'}),row('unknown','PYSEC-2025-7','pyyaml','5.x',{reason:"installed version '5.x' is not PEP 440 and cannot be compared"})],
  counts:{affected:1,not_affected:1,unknown:1,vendor_managed:1},gaps:['Only the supplied PyPI advisories are considered; a component without a result is not proven safe.'],coverage,...over});
 const responses={
  checked:()=>({state:'checked',result:result(),stale:false,coverage}),
  clean:()=>({state:'checked',result:result({results:[row('not_affected','PYSEC-2020-1','jinja2','3.1.4')],counts:{affected:0,not_affected:1,unknown:0,vendor_managed:0}}),stale:false,coverage}),
  stale:()=>({state:'stale',result:result({gaps:['Newer Python dependency evidence has been stored since this scan; rerun the scan to check the current packages.']}),stale:true,coverage}),
  incomplete:()=>({state:'checked',result:result({complete:false,results:[],counts:{affected:0,not_affected:0,unknown:0,vendor_managed:0},unknown_components:['a','b']}),stale:false,coverage}),
  malformed:()=>({state:'checked',result:result({counts:{affected:'many',unknown:-1},checked:'yesterday',results:'broken',gaps:Array.from({length:25},(_,i)=>'Gap '+i)}),stale:false,coverage}),
  many:()=>({state:'checked',result:result({results:Array.from({length:130},(_,i)=>row('affected','PYSEC-2026-'+i,'pkg'+i,'1.0')),counts:{affected:130,not_affected:0,unknown:0,vendor_managed:0}}),stale:false,coverage}),
  none:()=>({state:'not_checked',result:null,stale:false,coverage}),
  garbage:()=>['not','a','report']
 };
 const hosts=[host,other].map((id,i)=>({id,name:i?'PyPI other':'PyPI target',address:'192.0.2.7'+i,port:22,state:'online',integrity:[],enabled:true,last_seen:now,last_repo:now,package_manager:'apt'}));
 const handler=async route=>{
  const request=route.request(),p=new URL(request.url()).pathname;
  if(p==='/api/identity'){const response=await route.fetch();return route.fulfill({response,json:{...await response.json(),role}});}
  if(p==='/api/hosts')return route.fulfill({json:hosts});
  const id=[host,other].find(h=>p.startsWith('/api/hosts/'+h+'/')||p.startsWith('/api/operations/'+h+'/'));
  if(!id)return route.fallback();
  if(p.endsWith('/python-advisories')){
   if(request.method()==='POST'){
    posts.push(id);
    if(postMode==='conflict')return route.fulfill({status:409,json:{detail:'No verified Python dependency evidence is stored for this server yet'}});
    mode='checked';return route.fulfill({json:responses.checked()});
   }
   if(request.method()!=='GET')throw new Error('unexpected '+request.method()+' '+p);
   reads.push(id);
   if(mode==='fail')return route.fulfill({status:500,json:{detail:'Internal <script>fixture</script> details'}});
   if(mode==='hold'){started();await new Promise(resolve=>release=resolve);return route.fulfill({json:responses.checked()});}
   return route.fulfill({json:responses[mode]()});
  }
  if(request.method()!=='GET')throw new Error('the PyPI card must not write elsewhere: '+request.method()+' '+p);
  if(p.endsWith('/advisories'))return route.fulfill({json:{results:[],coverage:'Not checked',exposure_history:{items:[],truncated:false,open:0,coverage:''}}});
  if(p.endsWith('/patching'))return route.fulfill({json:{events:[],windows:[],recovery:{reboot:false,rollback:false},schedules:[]}});
  if(p.endsWith('/packages'))return route.fulfill({json:[]});
  if(p.endsWith('/summary'))return route.fulfill({json:{host:hosts.find(h=>h.id===id),system:{},collector:{},counts:{packages:0,updates:0,held:0,overdue:0,unapproved:0,pending_ai:0,investigations:0},jobs:{},spool:null}});
  return route.fulfill({json:[]});
 };
 const jobs=route=>route.fulfill({json:[]});
 await page.route('**/api/**',handler);await page.route('**/api/jobs?*',jobs);
 const card=page.locator('#server-python-advisories');
 // The heading renders with the loading status; wait for the stored result to replace it before asserting.
 const refresh=async next=>{mode=next;await page.reload();await card.getByRole('heading',{name:'Python package advisories (PyPI)'}).waitFor();await card.getByText('Loading PyPI advisory scan…',{exact:true}).waitFor({state:'detached'});};
 const open=async id=>{await page.goto(new URL('/#servers/'+id+'/patching',page.url()).href);await page.getByRole('heading',{name:'Scheduled start windows'}).waitFor();};
 try{
  // A load failure stays inside the card; nothing is sent on load.
  await open(host);
  await card.getByRole('alert').filter({hasText:'The PyPI advisory scan result is unavailable'}).waitFor();
  assert.equal(await card.getByText('Internal',{exact:false}).count(),0,'server error details are not shown');
  assert.equal(await page.getByRole('heading',{name:'Pending updates & expected installation'}).isVisible(),true);
  assert.equal(posts.length,0,'loading must not run a scan');
  mode='checked';await card.getByRole('button',{name:'Retry PyPI advisory scan'}).click();
  await card.getByText('Vendor-managed',{exact:true}).waitFor();
  assert.deepEqual(await card.locator('.status-facts span').allTextContents(),['1Affected','1Unknown','1Vendor-managed','1Not affected']);
  const rows=card.locator('.python-advisories-list > li');
  assert.equal(await rows.count(),3,'not_affected results are counted, never listed as safe');
  const first=await rows.nth(0).textContent();
  assert.match(first,/^Affected GHSA-aaaa-bbbb-cccc <img src=x onerror=window.__pypiInjected=true> · CVE-2026-1111/);
  assert.match(first,/Package requests 2\.19\.0 · Environment system/);
  assert.match(await rows.nth(1).textContent(),/^Unknown PYSEC-2025-7.*not PEP 440/);
  assert.match(await rows.nth(2).textContent(),/^Vendor-managed PYSEC-2024-9.*OS package advisory result/);
  assert.equal(await card.getByText('Complete',{exact:true}).count(),1);
  assert.equal(await card.locator('img,b,script').count(),0);
  assert.equal(await page.evaluate(()=>window.__pypiInjected),undefined);
  const text=await card.textContent();
  assert.ok(text.includes('<b>The server is not contacted.</b>'),'coverage is shown escaped');
  assert.match(text,/not exploitation evidence, not a clean-host verdict/);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,'no horizontal scroll at '+width);
   await card.scrollIntoViewIfNeeded();
   if(capture)await capture('server-python-advisories-'+width);
  }
  await page.setViewportSize(originalViewport);
  // A clean complete scan still says absence of a match is not proof of safety.
  await refresh('clean');
  await card.getByText(/No PyPI advisory matched the packages in the stored report\. A package without a matched advisory is not proven safe\./).waitFor();
  // Stale and incomplete scans are never shown as complete.
  await refresh('stale');
  await card.getByText('Stale',{exact:true}).waitFor();
  await card.locator('.python-advisories-notice').getByText(/Newer Python dependency evidence has been stored since this scan\./).waitFor();
  assert.equal(await card.getByText('Complete',{exact:true}).count(),0);
  await refresh('incomplete');
  await card.getByText('Incomplete',{exact:true}).waitFor();
  await card.getByText('This scan is incomplete. Packages without a result are unknown, not unaffected.').waitFor();
  await card.getByText('2 packages were not answered by OSV.dev and are unknown.').waitFor();
  assert.match(await card.textContent(),/No affected, unknown or vendor-managed result is listed\. Packages without a result are not proven safe\./);
  // Malformed fields render as Unknown, never zero; gaps are bounded.
  await refresh('malformed');
  assert.deepEqual(await card.locator('.status-facts span').allTextContents(),['UnknownAffected','UnknownUnknown','UnknownVendor-managed','UnknownNot affected']);
  assert.match(await card.textContent(),/Scanned Unknown/);
  await card.locator('.python-advisories-gaps summary').click();
  assert.equal(await card.locator('.python-advisories-gaps li').count(),20);
  await card.getByText('5 more not listed.').waitFor();
  // Long result lists are bounded.
  await refresh('many');
  assert.equal(await card.locator('.python-advisories-list > li').count(),100);
  await card.getByText('30 more not listed.').waitFor();
  await refresh('garbage');
  await card.getByText('The PyPI advisory scan result is unavailable in this response.').waitFor();
  // Not checked: the Run action needs confirmation, then stores and shows the result.
  await refresh('none');
  await card.getByText('No PyPI advisory scan has been stored for this server. That is not a clean-host verdict.').waitFor();
  assert.equal(posts.length,0);
  await card.getByRole('button',{name:'Run PyPI advisory scan'}).click();
  const dialog=page.locator('#modal');
  await dialog.getByText(/Send the PyPI package names and versions .* to OSV\.dev/).waitFor();
  assert.match(await dialog.textContent(),/The server is not contacted and nothing is installed or changed\./);
  assert.equal(posts.length,0,'opening the confirmation sends nothing');
  if(capture)await capture('server-python-advisories-confirm',false);
  await dialog.getByRole('button',{name:'Send package names and versions to OSV.dev'}).click();
  await card.getByText('1Affected',{exact:true}).waitFor();
  assert.deepEqual(posts,[host]);
  assert.equal(await dialog.evaluate(d=>d.open),false);
  // A conflict shows the API's fixed message and keeps the dialog usable.
  postMode='conflict';await refresh('none');
  await card.getByRole('button',{name:'Run PyPI advisory scan'}).click();
  await dialog.getByRole('button',{name:'Send package names and versions to OSV.dev'}).click();
  await page.getByText('No verified Python dependency evidence is stored for this server yet').first().waitFor();
  assert.equal(await dialog.getByRole('button',{name:'Send package names and versions to OSV.dev'}).isEnabled(),true);
  await page.keyboard.press('Escape');postMode='ok';
  // A late reply for the previous server is ignored after navigating away.
  mode='hold';const held=new Promise(resolve=>started=resolve);
  await page.reload();await held;
  mode='none';await open(other);
  await card.getByText('No PyPI advisory scan has been stored for this server.',{exact:false}).waitFor();
  release();
  await page.waitForTimeout(300);
  assert.equal(await card.locator('.python-advisories-list').count(),0,'stale reply from the previous server must not render');
  // Viewers never request the admin-only endpoint and get no card.
  role='viewer';const before=reads.length;
  await page.goto(new URL('/#overview',page.url()).href);await page.reload();
  await open(host);
  assert.equal(await card.count(),0);
  assert.equal(reads.length,before,'viewers must not request PyPI advisories');
 }finally{
  if(release)release();
  await page.unroute('**/api/jobs?*',jobs);await page.unroute('**/api/**',handler);await page.setViewportSize(originalViewport);
  await page.goto(new URL('/#overview',page.url()).href);await page.reload();
  await page.getByRole('heading',{name:'Fleet overview'}).waitFor();
 }
};
