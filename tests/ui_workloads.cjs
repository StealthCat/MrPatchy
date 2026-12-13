const assert=require('node:assert/strict');
module.exports=async(page,capture)=>{
 const origin=new URL('/',page.url()).href,id='workloads-ui';
 const host={id,name:'Container workload fixture',address:'192.0.2.45',port:22,state:'online',enabled:true,integrity:[]};
 const digest='sha256:'+'1'.repeat(64);
 const evidence={version:1,collected_at:1800000000,runtimes:[{runtime:'docker',status:'accessible',incomplete:'changed_during_collection'},{runtime:'podman',status:'inaccessible',reason:'permission_denied'}],
  workloads:[{key:'docker:'+'a'.repeat(64),runtime:'docker',container_id:'a'.repeat(64),name:'a-very-long-container-name-that-should-wrap-'.repeat(2)+'x',state:'running',image_digest:digest,image_tag:'registry.example.test/team/<script>app</script>:stable',pids:[4]},
   {key:'docker:'+'b'.repeat(64),runtime:'docker',container_id:'b'.repeat(64),name:'old',state:'stopped',image_digest:digest,image_tag:null,pids:[]}],
  images:[],rejected:0,truncated:true,source_truncated:true,gaps:['podman: permission was denied; its workloads are unknown.','The server listed more than 512 containers for a runtime; the inventory is incomplete.'],changes:null};
 let mode='current',viewer=false;
 const body=()=>mode==='none'?{state:'unavailable',evidence:null,coverage:'Root stores only.',failure:'This server’s helper predates container collection. Update target helpers to collect workloads.',last_attempt:{at:1800000100,outcome:'failed',reason:'helper_unavailable'}}
  :{state:mode,evidence,coverage:'Root stores only.',failure:mode==='stale'?'Container collection timed out.':null,last_attempt:{at:1800000100,outcome:mode==='stale'?'failed':'stored'}};
 const handler=async route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/api/identity'){const r=await route.fetch();return route.fulfill({json:{...await r.json(),role:viewer?'viewer':'admin'}});}
  if(path==='/api/hosts')return route.fulfill({json:[host]});
  if(path==='/api/hosts/'+id+'/summary')return route.fulfill({json:{host,system:{},collector:{},counts:{packages:0,held:0,updates:0,overdue:0,unapproved:0,pending_ai:0},jobs:{}}});
  if(path==='/api/hosts/'+id+'/posture')return route.fulfill({json:{version:1,state:'unknown',results:[],coverage:'Global defaults only.'}});
  if(path==='/api/hosts/'+id+'/workloads')return mode==='error'?route.fulfill({status:503,json:{detail:'Synthetic read unavailable'}}):route.fulfill({json:body()});
  return route.fallback();
 };
 await page.route('**/api/**',handler);
 try{
  await page.goto(origin+'#servers/'+id+'/overview/system');
  const card=page.locator('[data-workloads]');await card.getByRole('heading',{name:'Container workloads',exact:true}).waitFor();
  await card.getByRole('table',{name:'Containers'}).waitFor();
  assert.equal(await card.getByRole('link',{name:'Download package and container SBOM'}).getAttribute('href'),'/api/hosts/'+id+'/sbom?workloads=true');
  await card.getByText('No tag',{exact:true}).waitFor();
  await card.getByText('Not readable',{exact:true}).waitFor();
  await card.getByText('podman: permission was denied; its workloads are unknown.',{exact:true}).waitFor();
  assert.equal(await card.locator('script').count(),0);
  await card.locator('[data-workload-changes="none"]').getByText('No previous collection is stored for comparison, so changes are not shown.',{exact:true}).waitFor();
  const keyA='docker:'+'a'.repeat(64),keyB='docker:'+'b'.repeat(64),gone='docker:'+'c'.repeat(64),prior='docker:'+'d'.repeat(64),moved='sha256:'+'2'.repeat(64);
  evidence.changes={added:[keyA],removed:[gone,prior],replaced:[[prior,keyA]],changed:[keyB],retagged:{'registry.example.test/team/<script>app</script>:stable':[moved]}};
  await page.reload();
  const changes=card.locator('[data-workload-changes="list"] li');await changes.first().waitFor();
  assert.equal(await changes.count(),4,'a replacement is not also listed as added and removed');
  const replaced=changes.filter({hasText:'Replaced'});
  await replaced.getByText('dddddddddddd',{exact:true}).waitFor();
  assert.match(await replaced.innerText(),/a-very-long-container-name.*is a new container with the same name\. Previous container: docker container dddddddddddd\./s);
  assert.match(await changes.filter({hasText:'State or image changed'}).innerText(),/old \(docker, stopped, image sha256:111111111111…\)\. The earlier state and image are not retained\./);
  assert.match(await changes.filter({hasText:'No longer reported'}).innerText(),/docker container cccccccccccc\. Its earlier name and image are not retained\./);
  const tagged=changes.filter({hasText:'Tag moved'});
  await tagged.getByText('registry.example.test/team/<script>app</script>:stable',{exact:true}).waitFor();
  assert.equal(await tagged.locator('code[title="'+moved+'"]').count(),1);
  assert.match(await tagged.innerText(),/not the registry's current resolution/);
  await card.locator('[data-workload-changes="partial"]').getByText(/covers only the containers that readable runtimes reported/).waitFor();
  assert.equal(await card.locator('script').count(),0);
  assert.equal(await card.getByRole('button').count(),0);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'workloads overflow at '+width);if(capture)await capture('workloads-'+width);}
  const complete={...evidence};
  Object.assign(evidence,{runtimes:[{runtime:'docker',status:'accessible'}],truncated:false,source_truncated:false,changes:{added:[],removed:[],replaced:[],changed:[],retagged:{}}});
  await page.reload();
  await card.locator('[data-workload-changes="empty"]').getByText(/No container changes were found between this collection and the previous one\./).waitFor();
  assert.equal(await card.locator('[data-workload-changes="partial"]').count(),0);
  Object.assign(evidence,complete);
  mode='stale';viewer=true;await page.reload();
  await card.getByText(/Container collection timed out\. The last verified report is still shown\./).waitFor();
  assert.equal(await card.locator('[data-workload-changes="list"] li').count(),4,'viewers see the same read-only changes');
  await card.getByRole('table',{name:'Containers'}).waitFor();
  mode='none';await page.reload();await card.getByText(/helper predates container collection/).waitFor();
  assert.equal(await card.getByRole('table').count(),0);
  assert.equal(await card.getByRole('link',{name:'Download application SBOM'}).getAttribute('href'),'/api/hosts/'+id+'/sbom?applications=true');
  mode='error';await page.reload();await page.getByRole('button',{name:'Retry container workloads',exact:true}).waitFor();
  mode='current';await page.getByRole('button',{name:'Retry container workloads',exact:true}).click();await card.getByRole('table',{name:'Containers'}).waitFor();
  assert.equal(await card.getByRole('button').count(),0);
 }finally{await page.unroute('**/api/**',handler);await page.setViewportSize({width:1440,height:1000});}
};
