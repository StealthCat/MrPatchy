const assert=require('assert/strict');
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const payload='<img src=x onerror=window.__cloud=true>';
 const root='/var/lib/cloud/scripts';
 const script={name:'.00-'+payload,hidden_name:true,package_origin:{provenance:'custom'}};
 const cloud_init={scripts:[script],complete:false,host:{package:'installed',disabled:'absent',finished:'present',instance:'unknown',once:'present'},
  directories:[{directory:root+'/per-boot',state:'listed',frequency_detail:'At every boot.',complete:false,
   scripts:[script],skipped:[{name:'skip',link_target:payload,reason_detail:'No execute bit.'}]}],
  gaps:[{path:root,detail:payload}],not_observed:['Settings '+payload]};
 const handler=route=>route.fulfill({json:{inspection_id:'ci-one',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'test',
  items:[],total:0,more:false,cloud_init,scope:[root],catalog:[],missing_roots:[],gaps:[],skipped:0,
  cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0}}});
 const url='**/api/hosts/*/security/startup-inventory?*';
 await page.route(url,handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);
  const card=page.locator('.startup-cloud-init');
  await card.waitFor();
  assert.match(await card.innerText(),/incomplete listing/);
  assert.match(await card.innerText(),/per-once present/);
  assert.ok((await card.locator('ol').innerText()).includes(payload));
  assert.match(await card.locator('ol').innerText(),/Custom/);
  for(const name of ['Skipped and unresolved entries','Collection gaps','Coverage limits']){
   await card.getByText(name,{exact:false}).click();
  }
  assert.match(await card.innerText(),/No execute bit/);
  assert.equal(await card.locator('img').count(),0);
  assert.equal(await page.evaluate(()=>window.__cloud),undefined);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   await capture('startup-cloud-init-'+width);
  }
 }finally{
  await page.unroute(url,handler);
  await page.setViewportSize({width:1440,height:1000});
  await page.goto(new URL('/#activity',page.url()).href);
 }
};
