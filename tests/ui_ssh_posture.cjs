const assert=require('node:assert/strict');
module.exports=async(page,capture)=>{
 const origin=new URL('/',page.url()).href,id='posture-ui';
 const host={id,name:'SSH posture fixture',address:'192.0.2.44',port:22,state:'online',enabled:true,integrity:[]};
 let mode='fail',viewer=false;
 const report=()=>({version:1,state:mode,evidence_collected_at:1800000000,coverage:'Global defaults only; Match blocks are not evaluated.',results:['passwordauthentication','permitrootlogin','permitemptypasswords','pubkeyauthentication','x11forwarding','maxauthtries'].map(setting=>({setting,state:mode,measured:mode==='unknown'?null:'yes',expected:'no',reason:mode==='unknown'?'Evidence is stale':'Does not match expected value',remediation:mode==='fail'?'<script>not executable</script>':null}))});
 const handler=async route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/api/identity'){const r=await route.fetch();return route.fulfill({json:{...await r.json(),role:viewer?'viewer':'admin'}});}
  if(path==='/api/hosts')return route.fulfill({json:[host]});
  if(path==='/api/hosts/'+id+'/summary')return route.fulfill({json:{host,system:{},collector:{},counts:{packages:0,held:0,updates:0,overdue:0,unapproved:0,pending_ai:0},jobs:{}}});
  if(path==='/api/hosts/'+id+'/posture')return mode==='error'?route.fulfill({status:503,json:{detail:'Synthetic read unavailable'}}):route.fulfill({json:report()});
  return route.fallback();
 };
 await page.route('**/api/**',handler);
 try{
  await page.goto(origin+'#servers/'+id+'/overview/system');
  const card=page.locator('[data-ssh-posture]');await card.getByRole('heading',{name:'SSH configuration',exact:true}).waitFor();
  await card.getByText('Needs attention',{exact:true}).first().waitFor();assert.equal(await card.locator('script').count(),0);
  await card.getByText('<script>not executable</script>',{exact:true}).first().waitFor();
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);if(capture)await capture('ssh-posture-'+width);}
  mode='unknown';viewer=true;await page.reload();await card.getByText('Evidence is stale',{exact:true}).first().waitFor();await card.getByText('Unknown',{exact:true}).first().waitFor();
  mode='error';await page.reload();await page.getByRole('button',{name:'Retry SSH configuration',exact:true}).waitFor();
  mode='pass';await page.getByRole('button',{name:'Retry SSH configuration',exact:true}).click();await card.getByText('Pass',{exact:true}).first().waitFor();
  assert.equal(await card.getByRole('button').count(),0);
 }finally{await page.unroute('**/api/**',handler);await page.setViewportSize({width:1440,height:1000});}
};
