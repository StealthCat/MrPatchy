const assert=require('assert/strict');
// The Retry blocked investigations help names only the saved AI control mode's
// usage controls, on the fleet page and on a server's tab (#2789).
module.exports=async(page,capture)=>{
 const now=Date.now()/1000;let mode='legacy';
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const expected={
  legacy:'AI pause, data sharing, provider limits and legacy hourly limits still apply.',
  rate:'AI pause, data sharing, provider limits and the shared rate throttle still apply.',
  daily_cap:'AI pause, data sharing, provider limits and the daily spend cap still apply.',
  rate_and_daily:'AI pause, data sharing, provider limits and the shared rate throttle and daily spend cap still apply.',
  unthrottled:'Mr Patchy rate and spend limits are off (Unthrottled); AI pause, data sharing and provider limits still apply.',
 };
 const generic='AI pause, data sharing, provider limits and the configured AI usage limits still apply.';
 const status=route=>route.fulfill({json:{pending:2,active:0,queued:0,ready:0,blocked:2,paused:0,hourly_limit:20,recent_attempts:0,worker_seen:now,enabled:true,reason:'blocked',message:'Investigations need configuration review.',retry_at:null,last_error:'',...(mode===undefined?{}:{admission:{mode,rate_per_hour:60,next_at:null}})}});
 const count=route=>route.fulfill({json:{blocked:2,...(mode===undefined?{}:{admission_mode:mode})}});
 const rows=route=>route.fulfill({json:[{id:'mode-blocked-one',host_id:host,evidence:{executable:'/srv/mode-wording-review',uid:1000},verdict:'error',approved:false,last_seen:now,analysis:'API authentication failed.',retry:{state:'blocked',attempts:1,next_at:0,reason:'Review configuration; no automatic retry is scheduled.'}}]});
 const base='**/api/hosts/'+host+'/investigations/blocked';
 await page.route('**/api/investigation-status',status);await page.route('**/api/investigations?*',rows);await page.route(base,count);
 const panel=page.locator('#retry-blocked-investigations');
 const help=async()=>(await panel.locator('.help').textContent()).trim();
 const check=async(want,onlyThis)=>{
  await page.reload();await panel.filter({hasText:want}).waitFor();
  const text=await help();assert.ok(text.endsWith('No provider request is sent now; '+want),text);
  // Never name a control the saved mode does not have.
  for(const other of ['hourly','rate throttle','daily spend cap','daily-cap'])if(!onlyThis.includes(other))assert.ok(!text.includes(other),mode+': '+text);
 };
 const names={legacy:['hourly'],rate:['rate throttle'],daily_cap:['daily spend cap'],rate_and_daily:['rate throttle','daily spend cap'],unthrottled:[]};
 try{
  for(const view of ['/#investigations','/#servers/'+encodeURIComponent(host)+'/investigations']){
   await page.goto(new URL(view,page.url()).href);
   for(mode of Object.keys(expected))await check(expected[mode],names[mode]);
   // A missing or unrecognized mode stays generic instead of guessing.
   for(mode of [undefined,'constructor'])await check(generic,[]);
  }
  mode='unthrottled';await page.reload();await panel.filter({hasText:expected.unthrottled}).waitFor();
  for(const width of [320,1440]){
   await page.setViewportSize({width,height:1000});
   assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
   await capture('retry-blocked-mode-wording-'+width);
  }
 }finally{
  await page.setViewportSize({width:1440,height:1000});
  await page.unroute('**/api/investigation-status',status);await page.unroute('**/api/investigations?*',rows);await page.unroute(base,count);
  await page.goto(new URL('/#overview',page.url()).href);await page.reload();
 }
};
