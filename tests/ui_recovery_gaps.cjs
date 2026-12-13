const assert=require('assert/strict');
module.exports=async page=>{
 const path='**/api/recovery/readiness';
 const gap='<img src=x> missing volume';
 const handler=route=>route.fulfill({json:{
  ready:false,note:'Operator evidence',blockers:['backup: incomplete'],key_custody:'unknown',
  declared_scope:[],unverified_scope:[],stages:{
   backup:{state:'incomplete',required:true,age_seconds:124,receipt:{
    id:'a'.repeat(32),environment:'isolated',adapter:'restic',result:'success',
    completed:1700000000,gaps:[gap]}}
  }
 }});
 await page.route(path,handler);
 try{
  await page.goto(new URL('/#settings/recovery',page.url()).href);
  const row=page.getByRole('row').filter({hasText:gap});
  await row.waitFor();
  assert.match(await row.innerText(),/success 2 min ago/);
  assert.match(await row.innerText(),/isolated · restic/);
  assert.equal(await row.locator('img').count(),0);
  await page.getByText('backup: incomplete',{exact:true}).waitFor();
 }finally{
  await page.unroute(path,handler);
 }
};
