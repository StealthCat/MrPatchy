const assert=require('assert/strict');
module.exports=async page=>{
 const path='**/api/recovery/readiness';
 const gap='<img src=x> missing volume';
 let ready=false;
 const handler=route=>route.fulfill({json:ready?{
  ready:true,generated:1700000000,expires_at:1700000000.5,key_expires_at:1700000001,
  note:'Operator evidence',blockers:[],key_custody:'external',
  declared_scope:['database'],unverified_scope:[],stages:{}
 }:{
  ready:false,note:'Operator evidence',blockers:['backup: incomplete'],key_custody:'unknown',
  declared_scope:[],unverified_scope:[],stages:{
   backup:{state:'incomplete',required:true,age_seconds:124,receipt:{
    id:'a'.repeat(32),environment:'isolated',adapter:'restic',result:'success',
    completed:1700000000,gaps:[gap],verified:['database']}}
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
  assert.match(await row.innerText(),/Verified database/);
  ready=true;
  await page.reload();
  await page.getByText(/Readiness expires .*Key verification expires/).waitFor();
  await page.getByText('Evidence expired. Reload to recheck.').waitFor();
 }finally{
  await page.unroute(path,handler);
 }
};
