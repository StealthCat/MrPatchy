const assert=require('assert/strict');
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const path='/etc/tuned/site/tuned.conf';
 const tuned={status:'resolved',mode:'auto',recommendation:{status:'recommended',possible:['profile'],programs:[['virt-what']]},loaded:[path],items:[
  {unit:'cpu',kind:'script_pre',priority:3,path:'/opt/<img src=x>'+'a'.repeat(250),
   arguments:{apply:['apply','DEVICE'],verify:['verify','DEVICE']},runs:true,conditions:['assigned device']}],gaps:[]};
 const handler=route=>route.fulfill({json:{inspection_id:'tuned',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'tuned',
  items:[{path,mechanism:'tuned',mechanism_label:'TuneD profiles',kind:'regular',uid:0,gid:0,mode:420,sha256:'a'.repeat(64),change:'not_compared',jobs_state:'not_crontab',tuned_origin:'custom',tuned}],
  total:1,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/tuned'],catalog:[],missing_roots:[],skipped:0,gaps:[],note:'Bounded metadata.'}});
 const url='**/api/hosts/*/security/startup-inventory?*';
 await page.route(url,handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);
  const card=page.locator('.startup-tuned');
  const text=await card.innerText();
  for(const expected of ['Profile resolved','priority 3','apply DEVICE','Conditional','assigned device','virt-what','<img'])assert.ok(text.includes(expected),text);
  assert.equal(await card.locator('img').count(),0);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:950});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   await capture('startup-tuned-'+width);
  }
 }finally{await page.unroute(url,handler);await page.goto(new URL('/#activity',page.url()).href);}
};
