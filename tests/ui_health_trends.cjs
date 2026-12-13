const assert=require('assert/strict');
module.exports=async page=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const size=page.viewportSize(),pattern='**/api/hosts/*/resource-history';
 const url=new URL('/#servers/'+encodeURIComponent(host)+'/maintenance',page.url()).href;
 await page.goto(new URL('/#overview',page.url()).href);
 await page.goto(url);
 const card=page.locator('#server-health-trends');
 await card.locator('table').waitFor();
 const gate=page.locator('#server-health-gate');
 await gate.getByText('Advisory only',{exact:true}).waitFor();
 for(const enabled of [true,false]){
  await gate.getByRole('checkbox').setChecked(enabled);
  await gate.getByLabel('Reason for change').fill('Local acceptance');
  await gate.getByRole('button').click();
  await gate.getByText(enabled?'Patches blocked':'Advisory only',{exact:true}).waitFor();
  assert.equal(await gate.getByRole('checkbox').isChecked(),enabled);
 }
 const fixture=route=>route.fulfill({json:{current:false,last_collected:1800000000,samples:10,buckets:2,max_buckets:24,
  low_percent:10,pressure_percent:50,signals:[
   {name:'disk_available_percent',value:null,status:'unknown',level:'attention',summary:{min:4,max:16,coverage:{with_value:8}}},
   {name:'memory_pressure_avg60',value:null,status:'unknown',level:'none',summary:null},
   {name:'clock_synchronized',value:null,status:'unknown',level:'none',summary:null}]}});
 await page.route(pattern,fixture);
 try{
  await page.reload();
  await card.getByText('Attention',{exact:true}).waitFor();
  const text=await card.innerText();
  for(const term of ['No current observation','Unknown','8 / 10','4.0% – 16.0%','Latest only'])assert.ok(text.includes(term));
  await card.locator('summary').click();
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:960});
   assert.ok(await gate.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
   assert.ok(await card.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  }
 }finally{
  await page.unroute(pattern,fixture);
  await page.setViewportSize(size);
 }
};
