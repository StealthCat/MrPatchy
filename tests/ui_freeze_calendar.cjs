const assert=require('assert/strict');
module.exports=async(page)=>{
 const url=path=>new URL('/api/'+path,page.url()).href;
 const read=async path=>(await page.request.get(url(path))).json();
 const headers={'X-CSRF-Token':(await read('session')).csrf};
 const host=(await read('hosts')).find(h=>h.enabled);
 const update=async(asset,expected_revision)=>{
  const response=await page.request.put(url('hosts/'+host.id+'/asset'),{headers,data:{asset,expected_revision}});
  assert.equal(response.status(),200);
  return (await response.json()).asset_revision;
 };
 const revision=await update({...host.asset,tags:['close-group']},host.asset_revision);
 const size=page.viewportSize();
 try{
  await page.goto(new URL('/#schedules',page.url()).href);
  await page.reload();
  const card=page.locator('#annual-holidays'),form=card.locator('form');
  const choose=async root=>root.getByLabel('Select a group snapshot').selectOption({label:'Tag · close-group (1)'});
  await choose(page.locator('#freeze-form'));
  assert.equal(await page.locator('#freeze-form select[name=servers]').inputValue(),host.id);
  await choose(form);
  await form.locator('[name=month]').selectOption('2');
  await form.locator('[name=day]').fill('29');
  await form.locator('[name=zone]').fill('America/New_York');
  await form.locator('[name=holidayReason]').fill('Close <img src=x>');
  await form.locator('button').click();
  await card.locator('[role=status]').filter({hasText:'every year'}).waitFor();
  await form.locator('[name=day]').fill('28');
  await form.locator('button').click();
  await card.locator('#save-holidays').click();
  const row=card.locator('article').filter({hasText:'Close <img src=x>'});
  await row.filter({hasText:/Next|Active/}).waitFor();
  assert.equal(await row.locator('img').count(),0);
  await page.setViewportSize({width:320,height:840});
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  const data=await read('operations/freezes/holidays');
  assert.deepEqual(data.holidays.find(h=>h.reason.startsWith('Close <')).server_ids,[host.id]);
  await row.locator('button').click();
  const changed=page.waitForResponse(r=>r.url()===url('operations/freezes/holidays')&&r.request().method()==='PUT');
  await card.locator('#save-holidays').click();
  assert.equal((await changed).status(),200);
  await card.locator('#holiday-list').filter({hasText:'No holidays listed.'}).waitFor();
  assert.equal((await read('operations/freezes/holidays')).holidays.length,0);
 }finally{await update(host.asset,revision);await page.setViewportSize(size);}
};
