const assert=require('assert/strict');
// A search typed just before leaving Available patches must not write "#updates?q=…" over the
// address of the page the user moved to. The old view stays in the document while the next
// one loads, so its delayed search used to rewrite the new address without a hashchange.
module.exports=async page=>{
 const slow=async route=>{await new Promise(done=>setTimeout(done,500));await route.continue();};
 const updates=route=>route.fulfill({json:{items:[],total:0}});
 await page.route('**/api/fleet/updates?*',updates);
 try{
  await page.evaluate(()=>{location.hash='#updates';return render();});
  await page.locator('#fleet-updates-search').waitFor();
  await page.route('**/api/identity',slow);await page.route('**/api/hosts',slow);
  await page.locator('#fleet-updates-search').pressSequentially('openssl',{delay:10});
  await page.evaluate(()=>{location.hash='#servers';});
  await page.locator('#server-list-search').waitFor();
  await page.waitForTimeout(400);
  assert.equal(await page.evaluate(()=>location.hash),'#servers','the abandoned search rewrote the address');
  await page.unroute('**/api/identity',slow);await page.unroute('**/api/hosts',slow);
  await page.evaluate(()=>render());
  await page.locator('#server-list-search').waitFor();
  assert.equal(await page.locator('#page-title').innerText(),'Server inventory');
  // The search still filters and records itself in the address while the page is current.
  await page.evaluate(()=>{location.hash='#updates';return render();});
  await page.locator('#fleet-updates-search').pressSequentially('curl',{delay:10});
  await page.waitForFunction(()=>location.hash==='#updates?q=curl');
 }finally{
  await page.unroute('**/api/identity',slow);await page.unroute('**/api/hosts',slow);
  await page.unroute('**/api/fleet/updates?*',updates);
  await page.evaluate(()=>{location.hash='#overview';return render();});
 }
};
