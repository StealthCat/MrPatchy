const assert=require('assert/strict');
module.exports=async(page)=>{
 const url=path=>new URL('/api/'+path,page.url()).href;
 const read=async path=>(await page.request.get(url(path))).json();
 const headers={'X-CSRF-Token':(await read('session')).csrf};
 const save=async freezes=>{
  const expected_revision=(await read('operations/freezes')).revision;
  assert.equal((await page.request.put(url('operations/freezes'),{headers,data:{expected_revision,freezes}})).status(),200);
 };
 const iso=ms=>new Date(ms).toISOString().replace('Z','+00:00');
 const previous=(await read('operations/freezes')).freezes.map(r=>({start:iso(r.start*1000),end:iso(r.end*1000),reason:r.reason,server_ids:r.server_ids||[]}));
 const username='freeze-checker',password='freeze-checker-password';
 assert.equal((await page.request.put(url('users'),{headers,data:{username,password,role:'admin',enabled:true,create:true}})).status(),200);
 const context=await page.context().browser().newContext({viewport:{width:390,height:844},timezoneId:'America/New_York'});
 try{
  await save([{start:iso(Date.now()-60000),end:iso(Date.now()+3600000),reason:'Review fixture'}]);
  await page.goto(new URL('/#schedules',page.url()).href);await page.reload();
  const form=page.locator('#freeze-request');
  await form.locator('[name=server]').selectOption({index:1});
  await form.locator('[name=operation]').selectOption('patch');
  await form.locator('[name=reason]').fill('Emergency <img src=x>');
  await form.getByText('Request review').click();
  const card=page.locator('#freeze-reviews');
  await card.locator('article').filter({hasText:'pending'}).waitFor();
  assert.equal(await card.locator('[data-decision=approve],img').count(),0);
  assert.equal((await context.request.post(url('login'),{data:{username,password}})).status(),200);
  const reviewer=await context.newPage();
  await reviewer.goto(new URL('/#schedules',page.url()).href);
  const interval=reviewer.locator('#freeze-form');
  await interval.locator('[name=start]').fill('2027-03-14T02:30');
  await interval.locator('[name=end]').fill('2027-03-14T05:30');
  await interval.locator('[name=reason]').fill('DST gap');
  await interval.locator('#freeze-add').click();
  await interval.locator('#freeze-status').filter({hasText:'does not exist'}).waitFor();
  for(const action of ['approve','revoke']){
   await reviewer.locator('[data-decision='+action+']').click();
   await reviewer.locator('#freeze-decision input').fill('Fixture '+action);
   await reviewer.locator('#freeze-decision button').click();
   await reviewer.locator('#freeze-reviews article strong').filter({hasText:action+'d'}).waitFor();
  }
  assert.ok(await reviewer.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
 }finally{await context.close();await save(previous);}
};
