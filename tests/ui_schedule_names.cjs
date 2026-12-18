const assert=require('assert/strict');
// A schedule name without a break opportunity must wrap inside its card instead of widening the page (#3424).
module.exports=async page=>{
 const go=async hash=>{await page.evaluate(h=>{location.hash=h;return render();},hash);};
 const names=['weekly_production_database_servers_eu_central_1','N'.repeat(120)];
 const item=name=>page.locator('.schedule-item').filter({has:page.locator('h3',{hasText:name})});
 await go('#schedules');
 try{
  for(const name of names){
   await page.getByRole('button',{name:'+ Create schedule'}).click();
   const form=page.locator('#schedule-form');await form.locator('[name=name]').fill(name);
   await form.locator('[name=approved]').check();await form.getByRole('button',{name:/Review schedule/}).click();
   await page.locator('#modal').getByRole('button',{name:/^Save /}).click();
   await item(name).waitFor();
  }
  const viewport=page.viewportSize();
  for(const width of [390,1440]){
   await page.setViewportSize({width,height:width===390?844:1000});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'the schedules page scrolls sideways at '+width);
   for(const name of names){
    const box=await item(name).evaluate(node=>{const card=node.closest('.card').getBoundingClientRect(),title=node.querySelector('h3').getBoundingClientRect();return {inside:title.left>=card.left&&title.right<=card.right+1};});
    assert.equal(box.inside,true,'the name leaves its card at '+width);
   }
  }
  await page.setViewportSize(viewport);
 }finally{
  await go('#schedules');
  for(const name of names){
   if(!await item(name).count())continue;
   const before=await page.locator('.schedule-item').count();
   await item(name).locator('[data-delete-schedule]').click();
   await page.locator('#confirm-delete-schedule').click();
   await page.waitForFunction(count=>document.querySelectorAll('.schedule-item').length<count,before);
  }
  await go('#overview');
 }
};
