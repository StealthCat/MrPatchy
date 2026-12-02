const assert=require('assert/strict');
module.exports=async(page,capture=async()=>{})=>{
 const prior=await page.evaluate(()=>({selected,view:scheduleView,date:scheduleDate.getTime()}));
 const today=new Date(),due=Math.floor(today.getTime()/1000)-60;
 const event={id:'fixture:'+due,schedule_id:'fixture',title:'Daily updates',start:due,end:due+7200,trigger:'regular',servers:21,states:{blocked:20,failed:1},timezone:'UTC',reasons:[{state:'blocked',count:20,detail:'Recovery policy differs from the approved schedule; review and save the schedule'},{state:'failed',count:1,detail:'Repository signature expired'}]};
 const rows=Array.from({length:21},(_,i)=>({id:'run-'+i,host_id:i?'beta':'alpha',state:i===20?'failed':'blocked',detail:i===0?'<img src=x onerror="window.scheduleInjected=true"> Recovery policy differs':i===20?'Reason was not recorded for this run.':'Recovery policy differs',job_id:i===0?'patch-alpha':'',refresh_id:''}));
 await page.route('**/api/schedules/calendar?*',route=>route.fulfill({json:{events:[event]}}));
 await page.route('**/api/schedules/results?*',route=>{
  const url=new URL(route.request().url()),offset=Number(url.searchParams.get('offset')||0);
  return route.fulfill({json:{items:rows.slice(offset,offset+20),offset,limit:20,has_more:offset+20<rows.length}});
 });
 await page.goto(new URL('/#schedules',page.url()).href);
 await page.locator('#calendar-view').selectOption('day');
 await page.locator('#calendar-date').fill(await page.evaluate(()=>localDay(new Date())));
 const card=page.locator('.calendar-event').first();
 await card.getByText('Repository signature expired',{exact:false}).waitFor();
 assert.match(await card.innerText(),/Recovery policy differs/);
 await card.scrollIntoViewIfNeeded();
 await capture('patch-reasons-calendar-desktop');
 await card.getByRole('button',{name:'View server results'}).click();
 const dialog=page.locator('#schedule-results');
 await dialog.locator('article').first().waitFor();
 assert.equal(await dialog.locator('article').count(),20);
 assert.equal(await dialog.locator('img').count(),0);
 assert.equal(await page.evaluate(()=>window.scheduleInjected),undefined);
 assert.match(await dialog.innerText(),/<img src=x/);
 assert.equal(await dialog.getByRole('link',{name:'Open patch operation'}).getAttribute('href'),'#servers/alpha/patching/jobs/patch-alpha');
 await dialog.getByRole('button',{name:'Next',exact:true}).click();
 await dialog.getByText('Reason was not recorded for this run.').waitFor();
 assert.equal(await dialog.locator('article').count(),1);
 assert.equal(await dialog.getByRole('button',{name:'Next',exact:true}).isDisabled(),true);
 assert.equal(await dialog.getByRole('button',{name:'Previous',exact:true}).evaluate(n=>n===document.activeElement),true);
 await dialog.getByRole('button',{name:'Previous',exact:true}).click();
 await dialog.locator('article').nth(19).waitFor();
 for(const width of [320,768,1440]){
  await page.setViewportSize({width,height:1000});
  assert.equal(await page.locator('#modal').evaluate(n=>n.scrollWidth>n.clientWidth),false);
  await capture('patch-reasons-dialog-'+width,false);
 }
 await page.keyboard.press('Escape');
 await page.locator('#modal').waitFor({state:'hidden'});
 // A slow result response must not replace a newer dialog.
 let release,started;
 const held=new Promise(resolve=>started=resolve);
 await page.route('**/api/schedules/results?*',async route=>{
  started();await new Promise(resolve=>release=resolve);
  await route.fulfill({json:{items:rows.slice(0,1),offset:0,limit:20,has_more:false}});
 });
 await card.getByRole('button',{name:'View server results'}).click();await held;
 await page.evaluate(()=>modal('Another task','<p>Keep this dialog</p>'));
 release();await page.waitForTimeout(100);
 assert.equal(await page.locator('#modal-body').innerText(),'Keep this dialog');
 await page.keyboard.press('Escape');
 await page.unroute('**/api/schedules/results?*');
 await page.unroute('**/api/schedules/calendar?*');
 await page.route('**/api/hosts/alpha/summary',route=>route.fulfill({json:{host:{id:'alpha',name:'Alpha',address:'192.0.2.1',port:22,state:'online'},system:{}}}));
 await page.route('**/api/hosts/alpha/patching?*',route=>route.fulfill({json:{events:[{...event,servers:1,states:{blocked:1},reasons:[event.reasons[0]]}],schedules:[],windows:[],recovery:{}}}));
 await page.route('**/api/schedules/results?*',route=>{
  assert.equal(new URL(route.request().url()).searchParams.get('host_id'),'alpha');
  return route.fulfill({json:{items:[rows[0]],offset:0,limit:20,has_more:false}});
 });
 await page.route('**/api/jobs?host_id=alpha&*',route=>route.fulfill({json:[]}));
 await page.goto(new URL('/#servers/alpha/patching',page.url()).href);
 const server=page.locator('#server-calendar');
 await server.getByText('Recovery policy differs',{exact:false}).waitFor();
 await server.getByRole('button',{name:'View server results'}).click();
 await dialog.locator('article').waitFor();
 assert.equal(await dialog.locator('article').count(),1);
 assert.doesNotMatch(await dialog.innerText(),/beta/);
 await page.keyboard.press('Escape');
 await page.unroute('**/api/jobs?host_id=alpha&*');
 await page.unroute('**/api/hosts/alpha/summary');await page.unroute('**/api/hosts/alpha/patching?*');await page.unroute('**/api/schedules/results?*');
 await page.evaluate(value=>{selected=value.selected;scheduleView=value.view;scheduleDate=new Date(value.date);},prior);
 await page.goto(new URL('/#schedules',page.url()).href);
 await page.setViewportSize({width:1440,height:1000});
};
