const assert=require('assert/strict');

// Only exercise the switch on the disposable controller. No vendor requests from CI.
module.exports=async page=>{
 const toggle=page.locator('.price-auto'),button=page.locator('#price-fetch');
 await page.waitForFunction(()=>document.querySelector('.price-auto')?.checked);
 assert.ok(await button.isEnabled());
 await toggle.uncheck();
 await page.locator('.price-refresh [role=status]').filter({hasText:'Next check: Off'}).waitFor();
 assert.ok(await button.isDisabled());
 await toggle.check();
 await page.waitForFunction(()=>!document.querySelector('#price-fetch').disabled);
 const address='**/api/settings/ai-price-refresh';
 const mock=route=>route.request().method()==='POST'
   ?route.fulfill({json:{enabled:true,error:'Could not verify every published rate.',next_attempt:Date.now()/1000+3600}})
   :route.fallback();
 await page.route(address,mock);
 try{
  await button.click();
  await page.locator('.price-refresh [role=status]').filter({hasText:'Could not verify'}).waitFor();
  assert.ok(await button.isEnabled());
  assert.equal(await page.evaluate(()=>settingsHasUnsavedChanges()),false);
 }finally{await page.unroute(address,mock);}
};
