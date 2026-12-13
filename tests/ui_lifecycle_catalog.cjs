const assert=require('assert/strict');
module.exports=async(page,capture=async()=>{})=>{
 const queue='**/api/os-lifecycle/migration-queue?*',catalog='**/api/os-lifecycle/catalog';
 let attempts=0;
 const serve=async route=>{
  const response=await route.fetch(),report=await response.json();
  const row={host_id:'example',name:'Offline node',label:'Ubuntu 20.04 LTS',deadline:'2025-05-31',
   state_seen:'offline',last_seen:1700000000,days_remaining:-10,phase_label:'Standard support ended',
   coverage_gaps:[],candidate:null,prerequisites:['contact','entitlement','no_path']};
  await route.fulfill({json:{...report,total:1,groups:[{label:row.label,deadline:row.deadline,candidate:null,servers:[row]}]}});
 };
 const retry=route=>++attempts===1?route.fulfill({status:503,json:{detail:'Try later'}}):route.continue();
 await page.route(queue,serve);await page.route(catalog,retry);
 try{
  await page.goto(new URL('/#overview/lifecycle',page.url()).href);
  const group=page.locator('.os-migration-group');
  await group.getByText(/Restore server contact/).waitFor();
  assert.match(await group.textContent(),/Verify Ubuntu Pro coverage/);
  assert.equal(attempts,0);
  const details=page.locator('#lifecycle-catalog');
  await details.locator('summary').focus();await page.keyboard.press('Enter');
  await details.getByRole('button',{name:'Retry catalog'}).click();
  await details.getByText('AlmaLinux 8.10',{exact:true}).waitFor();
  assert.match(await details.textContent(),/Debian 11/);
  assert.match(await details.textContent(),/Revision 1/);
  assert.equal(attempts,2);
  for(const width of [390,768,1440]){
   await page.setViewportSize({width,height:950});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   await capture('accept-lifecycle-'+width);
  }
 }finally{
  await page.unroute(queue,serve);await page.unroute(catalog,retry);
  await page.goto(new URL('/#overview',page.url()).href);
 }
};
