const assert=require('node:assert/strict');
module.exports=async(page,capture)=>{
 await page.goto(new URL('/#settings/ai/limits',page.url()).href);
 const form=page.locator('#ai-settings-form'),mode=form.locator('[name=ai_control_mode]');
 await mode.waitFor();
 assert.equal(await mode.locator('option').count(),4);
 assert.equal(await form.locator('[name=ai_hourly_limit],[name=ai_update_hourly_limit],option[value=legacy]').count(),0);
 assert.doesNotMatch(await form.innerText(),/legacy/i);
 const saved=await mode.inputValue();
 for(const value of ['unthrottled','daily_cap','rate','rate_and_daily']){
  await mode.selectOption(value);
  assert.equal(await form.locator('[name=ai_rate_per_hour]').isVisible(),value.includes('rate'));
  assert.equal(await form.locator('[name=ai_daily_cap_usd]').isVisible(),value.includes('daily'));
 }
 for(const width of [320,768,1440]){
  await page.setViewportSize({width,height:1000});
  assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
  await capture?.('accept-limits-'+width);
 }
 await mode.selectOption(saved);
 await page.reload();
 await mode.waitFor();
 assert.equal(await mode.inputValue(),saved);
};
