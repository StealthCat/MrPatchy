const assert=require('assert/strict');
module.exports=async page=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const size=page.viewportSize(),pattern='**/api/hosts/*/certificate-watch/check';
 const url=path=>new URL(path,page.url()).href;
 const original=await(await page.request.get(url('/api/settings/certificate-watch'))).json();
 const path='/etc/ssl/<img src=x>.pem';
 let calls=0;
 const fixture=async route=>{
  calls++;
  const {expected_revision}=route.request().postDataJSON();
  assert.equal(expected_revision.length,64);
  await route.fulfill({json:{checked_at:1800000000,history:[],items:[{
   path,state:'expiring',reason:'within_warn_days',change:'rotated',collected_at:1800000000,
   days_remaining:9,not_after:'2027-01-24T00:00:00+00:00'}]}});
 };
 await page.route(pattern,fixture);
 try{
  await page.goto(url('/#servers/'+encodeURIComponent(host)+'/maintenance'));
  const card=page.locator('#server-cert-watch');
  const paths=card.locator('textarea');
  await card.locator('form').waitFor({state:'attached'});
  if(!await paths.isVisible())await card.locator('summary').last().click();
  await paths.fill(path);
  const check=card.getByRole('button',{name:'Check this server'});
  assert.ok(await check.isDisabled());
  await card.getByRole('button',{name:'Save fleet watch list'}).click();
  await card.getByText('Fleet watch list saved.').waitFor();
  assert.equal(calls,0);
  await check.click();
  await card.getByText(/Certificate rotated/).waitFor();
  assert.equal(calls,1);
  assert.equal(await card.locator('img').count(),0);
  assert.ok((await card.innerText()).includes(path));
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:960});
   assert.ok(await card.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  }
 }finally{
  await page.unroute(pattern,fixture);
  await page.setViewportSize(size);
  const session=await(await page.request.get(url('/api/session'))).json();
  const current=await(await page.request.get(url('/api/settings/certificate-watch'))).json();
  const {paths,warn_days,critical_days}=original;
  const reset=await page.request.put(url('/api/settings/certificate-watch'),{headers:{'X-CSRF-Token':session.csrf},
   data:{paths,warn_days,critical_days,expected_revision:current.revision}});
  assert.ok(reset.ok());
 }
};
