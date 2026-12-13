const assert=require('assert/strict');
// Overview > Monitoring shows the stored fleet container and Python dependency coverage (#2697).
// Unknown servers are never counted as empty, each half fails independently, and text stays escaped.
module.exports=async(page,capture)=>{
 const now=Date.now()/1000;let mode='review',writes=0,requests={workloads:0,python:0};
 const host=(id,name)=>({id,name,address:'192.0.2.9',state:'online',enabled:true,last_seen:now,integrity:[],error:'',architecture:'amd64'});
 const hostRows=[host('c1','Alpha'),host('c2','Bravo <img src=x onerror="window.__appCoverageInjected=true">'),host('c3','Charlie')];
 const counts=(o={})=>({complete:0,partial:0,stale:0,unavailable:0,not_collected:0,...o});
 const many=Array.from({length:12},(_,i)=>({server_id:'m'+i,status:'not_collected',messages:['Container collection has not run on this server.']}));
 const workloads=()=>mode==='quiet'
  ?{counts:counts({complete:2}),servers_without_workloads:['c1','c3'],unknown:[],workloads:{running:0,stopped:0},images:[],gaps:[],complete:true}
  :mode==='unknown-malformed'
  ?{counts:counts({complete:2}),servers_without_workloads:['c1','c3'],unknown:{},workloads:{running:0,stopped:0},images:[],gaps:[]}
  :mode==='malformed'
  ?{counts:counts({complete:'7'}),servers_without_workloads:'c1',unknown:null,workloads:{running:-1},images:'x',gaps:[{}]}
  :{counts:counts({complete:1,partial:1,stale:1,not_collected:12}),servers_without_workloads:['c1'],workloads:{running:4,stopped:2},images:[{digest:'sha256:'+'a'.repeat(64),servers:1,scanned:false}],
    unknown:[{server_id:'c2',status:'partial',messages:['A container runtime was unreadable <b>bold</b>, did not report or listed containers incompletely.']},{server_id:'gone-1',status:'stale',messages:['The stored container report is older than the freshness limit.']},...many],
    gaps:['Image contents are not scanned: images listed here are not assessed for advisories.','<img src=x onerror="window.__appCoverageInjected=true">']};
 const python=()=>mode==='quiet'
  ?{counts:counts({complete:2}),servers_without_dependencies:['c3'],complete_servers:['c1','c3'],unknown:[],environments:{accessible:2,inaccessible:0,unreadable:0},components:15,gaps:['Coverage is limited to host environments.']}
  :{counts:counts({complete:1,unavailable:1}),servers_without_dependencies:[],complete_servers:['c1'],environments:{accessible:3,inaccessible:1,unreadable:1,truncated:0,with_skipped_records:0},components:42,
    unknown:[{server:'c3',status:'unavailable',reasons:['no_verified_report'],messages:['No verified Python dependency report is stored.']}],gaps:['1 server(s) are unavailable; their Python dependencies are unknown, not absent.']};
 const workloadRoute=route=>{requests.workloads++;return ['fail','both-fail'].includes(mode)?route.fulfill({status:500,json:{detail:'boom <img src=x onerror="window.__appCoverageInjected=true">'}}):route.fulfill({json:workloads()});};
 const pythonRoute=route=>{requests.python++;return mode==='both-fail'?route.fulfill({status:403,json:{detail:'denied'}}):route.fulfill({json:python()});};
 const hosts=route=>route.fulfill({json:hostRows});
 const posture=route=>route.fulfill({json:mode==='both-fail'?{}:{total:3,affected:1,families:Object.fromEntries(['ssh','mac','accounts','sudo','firewall','audit'].map(k=>[k,{fail:1,unknown:0,pass:2,not_applicable:0}])),servers:[{host_id:'c2',name:hostRows[1].name,failed:['ssh'],unknown:[]}]}});
 await page.route('**/api/posture/coverage',posture);
 const observe=request=>{if(new URL(request.url()).pathname.startsWith('/api/')&&!['GET','HEAD'].includes(request.method()))writes++;};page.on('request',observe);
 await page.route('**/api/workload-coverage',workloadRoute);await page.route('**/api/python-dependency-coverage',pythonRoute);await page.route('**/api/hosts',hosts);
 try{
  const open=async(hash='#overview/monitoring')=>{await page.goto(new URL('/?app-coverage='+mode+hash,page.url()).href);await page.locator('[data-fleet-section]').waitFor();};
  // Other Overview sections do not request the coverage rollups.
  await open('#overview');assert.equal(requests.workloads+requests.python,0);assert.equal(await page.locator('[data-fleet-app-coverage]').count(),0);
  await open();
  const summary=page.locator('[data-fleet-posture]');
  await summary.getByText('Enabled servers with failed or unknown checks · 1 of 3').waitFor();
  await summary.locator('summary').click();
  assert.equal(await summary.getByRole('link').getAttribute('href'),'#servers/c2/overview/system');
  assert.equal(await summary.locator('img').count(),0);
  const card=page.locator('[data-fleet-app-coverage]'),containers=card.locator('[data-app-coverage=containers]'),py=card.locator('[data-app-coverage=python]');
  assert.equal(await containers.getAttribute('data-state'),'review');assert.equal(await py.getAttribute('data-state'),'review');
  let text=await containers.innerText();
  for(const re of [/Complete\s*1/,/Partial\s*1/,/Stale\s*1/,/Not collected\s*12/,/Confirmed no containers\s*1/,/Running containers\s*4/,/Stopped containers\s*2/,/Image IDs \(not scanned\)\s*1/,/8 more server\(s\)/])assert.match(text,re);
  assert.equal(await containers.locator('.app-coverage-list > li').count(),6);
  assert.equal(await containers.locator('a[href="#servers/c2/overview"]').innerText(),'Bravo <img src=x onerror="window.__appCoverageInjected=true">');
  // An ID missing from the loaded server list is shown as its ID, still linked.
  assert.equal(await containers.locator('a[href="#servers/gone-1/overview"]').innerText(),'gone-1');
  assert.match(text,/unreadable <b>bold<\/b>/);
  text=await py.innerText();
  for(const re of [/Complete\s*1/,/Unavailable\s*1/,/Confirmed no Python packages\s*0/,/Readable environments\s*3/,/Unreadable environments\s*2/,/Package records\s*42/,/No verified Python dependency report/])assert.match(text,re);
  assert.equal(await py.locator('a[href="#servers/c3/overview"]').innerText(),'Charlie');
  await containers.locator('summary').click();await containers.getByText('Image contents are not scanned',{exact:false}).first().waitFor();
  assert.equal(await page.locator('#content img[src=x], #content b').count(),0);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   await card.evaluate(n=>n.scrollIntoView({block:'start'}));await capture('fleet-app-coverage-'+width,false);
  }
  await page.setViewportSize({width:1440,height:1000});
  mode='quiet';await open();
  assert.equal(await containers.getAttribute('data-state'),'ok');assert.equal(await py.getAttribute('data-state'),'ok');
  assert.match(await containers.innerText(),/Confirmed no containers\s*2/);assert.match(await py.innerText(),/Confirmed no Python packages\s*1/);
  await containers.getByText('Every listed server has complete, fresh coverage.').waitFor();
  // Malformed fields read as unknown, never zero, and no server is claimed empty.
  mode='malformed';await open();
  assert.equal(await containers.getAttribute('data-state'),'review');
  text=await containers.innerText();
  for(const re of [/Complete\s*Unknown/,/Confirmed no containers\s*Unknown/,/Running containers\s*Unknown/,/Stopped containers\s*Unknown/,/Image IDs \(not scanned\)\s*Unknown/,/summary was incomplete/])assert.match(text,re);
  // One failing half does not hide the other or the rest of Monitoring.
  // A malformed unknown list alone also withholds the confirmed-none count.
  mode='unknown-malformed';await open();
  assert.equal(await containers.getAttribute('data-state'),'review');
  assert.match(await containers.innerText(),/Confirmed no containers\s*Unknown/);assert.match(await containers.innerText(),/Complete\s*2/);
  mode='fail';await open();
  assert.equal(await containers.getAttribute('data-state'),'unavailable');await containers.getByText('Absence of data is not evidence',{exact:false}).waitFor();
  assert.equal(await py.getAttribute('data-state'),'review');
  await page.getByRole('heading',{name:'Coverage has boundaries'}).waitFor();
  mode='both-fail';await open();await summary.getByText(/Posture coverage unavailable/).waitFor();
  assert.equal(await containers.getAttribute('data-state'),'unavailable');assert.equal(await py.getAttribute('data-state'),'unavailable');
  await page.getByRole('heading',{name:'Collection & timing'}).waitFor();
  assert.equal(await page.evaluate(()=>window.__appCoverageInjected),undefined);assert.equal(writes,0);
 }finally{await page.unroute('**/api/posture/coverage',posture);page.off('request',observe);await page.unroute('**/api/workload-coverage',workloadRoute);await page.unroute('**/api/python-dependency-coverage',pythonRoute);await page.unroute('**/api/hosts',hosts);await page.setViewportSize({width:1440,height:1000});}
};
