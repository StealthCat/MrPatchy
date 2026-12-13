const assert=require('assert/strict');
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const path='/etc/mercurial/hgrc';
 const hg={binary:'/usr/bin/hg',assumed:true,backend:'dpkg',items:[
  {name:'pre.<img src=x onerror=alert(1)>',group:'hooks',line:4,kind:'python',priority:3,path,provenance:'custom'},
  {name:'a'.repeat(240),group:'extensions',line:5,kind:'path',path,provenance:'custom'}],gaps:['display_limit']};
 const handler=route=>route.fulfill({json:{inspection_id:'hg',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'hg',
  items:[{path,mechanism:'mercurial_system',mechanism_label:'System Mercurial configuration',kind:'regular',uid:0,gid:0,mode:420,sha256:'a'.repeat(64),change:'not_compared',jobs_state:'not_crontab',hg_origin:'custom',mercurial:hg}],
  total:1,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/mercurial'],catalog:[],missing_roots:[],skipped:0,gaps:[],note:'Bounded metadata.'}});
 const url='**/api/hosts/*/security/startup-inventory?*';
 await page.route(url,handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);
  const card=page.locator('.startup-mercurial');
  const text=await card.innerText();
  for(const expected of ['Assumed invocation','priority 3','/etc/mercurial/hgrc:4','Extensions','Incomplete coverage','<img'])assert.ok(text.includes(expected),text);
  assert.equal(await card.locator('img').count(),0);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:950});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   await capture('startup-hg-'+width);
  }
 }finally{await page.unroute(url,handler);await page.goto(new URL('/#activity',page.url()).href);}
};
