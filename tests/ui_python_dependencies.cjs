const assert=require('node:assert/strict');
module.exports=async(page,capture)=>{
 const origin=new URL('/',page.url()).href,id='python-deps-ui';
 const host={id,name:'Python dependency fixture',address:'192.0.2.46',port:22,state:'online',enabled:true,integrity:[]};
 const envs=[{key:'host:/usr/lib/python3/dist-packages',scope:'host',workload:null,path:'/usr/lib/python3/dist-packages',status:'accessible',components:203,truncated:true,rejected:0},
  {key:'host:/usr/local/lib/python3.12/dist-packages',scope:'host',workload:null,path:'/usr/local/lib/python3.12/dist-packages',status:'inaccessible',components:0,truncated:false,rejected:0}];
 const components=Array.from({length:203},(_,n)=>({key:'k'+n,ecosystem:'pypi',environment:envs[0].key,scope:'host',workload:null,
  name:n===0?'<script>pkg</script>':n===1?'a-very-long-python-distribution-name-that-should-wrap-'.repeat(3):'pkg-'+String(n).padStart(3,'0'),
  reported_name:'x',version:n===0?'1.0<b>':'2.'+n,format:n%2?'dist-info':'egg-info',installer:n===2?'debian':null,purl:'pkg:pypi/x@1'}));
 const evidence={ecosystem:'pypi',collected_at:1800000000,environments:envs,components,conflicts:[],rejected:0,truncated:false,
  gaps:['Only fixed system roots are inventoried.','/usr/local/lib/python3.12/dist-packages (host:/usr/local/lib/python3.12/dist-packages) was not accessible; its dependencies are unknown.']};
 let mode='current',viewer=false;
 const body=()=>mode==='none'?{state:'unavailable',evidence:null,coverage:'Host Python environments only.',failure:'This server’s helper predates Python dependency collection. Update target helpers to collect them.',last_attempt:{at:1800000100,outcome:'failed',reason:'helper_unavailable'}}
  :{state:mode,evidence,coverage:'Host Python environments only.',failure:mode==='stale'?'Python dependency collection timed out.':null,last_attempt:{at:1800000100,outcome:mode==='stale'?'failed':'stored'}};
 const handler=async route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/api/identity'){const r=await route.fetch();return route.fulfill({json:{...await r.json(),role:viewer?'viewer':'admin'}});}
  if(path==='/api/hosts')return route.fulfill({json:[host]});
  if(path==='/api/hosts/'+id+'/summary')return route.fulfill({json:{host,system:{},collector:{},counts:{packages:0,held:0,updates:0,overdue:0,unapproved:0,pending_ai:0},jobs:{}}});
  if(path==='/api/hosts/'+id+'/posture')return route.fulfill({json:{version:1,state:'unknown',results:[],coverage:'Global defaults only.'}});
  if(path==='/api/hosts/'+id+'/workloads')return route.fulfill({json:{state:'not_collected',evidence:null,coverage:'Root stores only.',failure:null,last_attempt:null}});
  if(path==='/api/hosts/'+id+'/python-dependencies')return mode==='error'?route.fulfill({status:503,json:{detail:'Synthetic read unavailable'}}):route.fulfill({json:body()});
  return route.fallback();
 };
 await page.route('**/api/**',handler);
 try{
  await page.goto(origin+'#servers/'+id+'/overview/system');
  const card=page.locator('[data-python-dependencies]');await card.getByRole('heading',{name:'Python dependencies',exact:true}).waitFor();
  await card.getByRole('table',{name:'Environments'}).waitFor();
  const pkgs=card.getByRole('table',{name:'Packages'});await pkgs.waitFor();
  assert.equal(await pkgs.locator('tbody tr').count(),200);
  await card.getByText('Showing 200 of 203 packages. 3 more are in the stored report and are not shown here.',{exact:true}).waitFor();
  await card.getByText('(incomplete)',{exact:true}).waitFor();
  await card.getByText('Not accessible',{exact:true}).waitFor();
  await card.getByText('debian',{exact:true}).waitFor();
  await card.getByText('Not recorded',{exact:true}).first().waitFor();
  await card.getByText('<script>pkg</script>',{exact:true}).waitFor();
  await card.getByText('1.0<b>',{exact:true}).waitFor();
  assert.equal(await card.locator('script,b').count(),0);
  await card.getByText(/was not accessible; its dependencies are unknown\./).waitFor();
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'python dependencies overflow at '+width);if(capture)await capture('python-dependencies-'+width);}
  mode='stale';viewer=true;await page.reload();
  await card.getByText(/Python dependency collection timed out\. The last verified report is still shown\./).waitFor();
  await card.getByRole('table',{name:'Packages'}).waitFor();
  mode='none';await page.reload();await card.getByText(/helper predates Python dependency collection/).waitFor();
  assert.equal(await card.getByRole('table').count(),0);
  mode='error';await page.reload();await page.getByRole('button',{name:'Retry Python dependencies',exact:true}).waitFor();
  mode='current';await page.getByRole('button',{name:'Retry Python dependencies',exact:true}).click();await card.getByRole('table',{name:'Packages'}).waitFor();
  assert.equal(await card.getByRole('button').count(),0);
 }finally{await page.unroute('**/api/**',handler);await page.setViewportSize({width:1440,height:1000});}
};
