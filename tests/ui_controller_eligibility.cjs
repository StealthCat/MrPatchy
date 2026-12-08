const assert=require('assert/strict');
// Display-only controller serving eligibility inside the deployment-health card (issue #1972).
module.exports=async(page,capture)=>{
 const counts=(o={})=>({offline:0,degraded:0,unknown:0,maintenance:0,healthy:0,...o});
 const item=(id,state,reason,age)=>({id,state,reason,incompatibility:state==='incompatible'?'version':null,heartbeat:age===null?null:Date.now()/1000-age,age_seconds:age});
 const summary=route=>route.fulfill({json:{generated_at:Date.now()/1000,states:['offline','degraded','unknown','maintenance','healthy'],
  overall:{state:'offline',reason:'Controllers: at least one component is offline, missing or stopped.'},
  components:{controllers:{counts:counts({healthy:1,offline:1}),total:2,state:'offline',source:'configuration',gaps:[],error:null},
   workers:{counts:counts(),total:0,state:null,source:'registrations',gaps:[],error:null},
   endpoint_agents:{counts:counts(),total:0,state:null,source:'servers',gaps:[],error:null}},gaps:[],
  controller_eligibility:{display_only:true,eligible:1,more:false,truncated:false,expectation_error:null,fresh_seconds:120,protocol:1,
   notice:'Display only. No controller is promoted, demoted, fenced or routed from this result, and serving roles, leadership and load-balancer membership are not assessed. Several instances on one host are not host redundancy.',
   counts:{eligible:1,stale:1,stopped:0,incompatible:1,identity_collision:1,invalid:1,missing:1},
   items:[item('ctrl-a','eligible','Fresh heartbeat with the same version, membership protocol and schema as the instance answering this page.',4),
    item('ctrl-b','stale','Heartbeat expired or is dated in the future, so serving eligibility cannot be established.',900),
    item('ctrl-c','incompatible','Reported version differs from the instance answering this page.',6),
    item('ctrl-d','identity_collision','More than one stored registration claims this controller identity, so none of them is eligible.',3),
    item('<img src=x onerror="window.__eligInjected=true">','invalid','Registration evidence is missing or malformed, so this controller is not eligible.',null),
    item('ctrl-e','missing','Expected controller has no registration, so it is not eligible.',null)]}}});
 await page.route('**/api/operations/deployment-health',summary);
 try{
  await page.goto(new URL('/#activity/workers',page.url()).href);
  const section=page.locator('#controller-eligibility');
  await section.locator('.controller-eligibility-table').waitFor();
  await section.getByText('1 eligible.',{exact:true}).waitFor();
  await section.getByText('No controller is promoted, demoted, fenced or routed',{exact:false}).waitFor();
  await section.getByText('not host redundancy',{exact:false}).waitFor();
  const rows=section.locator('tbody tr');assert.equal(await rows.count(),6);
  for(const [index,cls,text] of [[0,'healthy','eligible'],[1,'stale','stale'],[2,'degraded','incompatible'],[3,'failed','identity collision'],[4,'unknown','invalid'],[5,'offline','missing']]){
   const badge=rows.nth(index).locator('.badge');assert.equal(await badge.textContent(),text);assert.ok((await badge.getAttribute('class')).includes(cls),text);}
  await rows.nth(5).getByText('Not reported',{exact:true}).waitFor();
  assert.equal(await section.locator('img').count(),0);assert.equal(await page.evaluate(()=>window.__eligInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'no horizontal scroll at '+width);await capture('controller-eligibility-'+width);}
 }finally{await page.unroute('**/api/operations/deployment-health',summary);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
