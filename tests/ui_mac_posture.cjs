const assert=require('node:assert/strict');
module.exports=async(page,capture)=>{
 const origin=new URL('/',page.url()).href,id='mac-posture-ui';
 const host={id,name:'MAC posture fixture',address:'192.0.2.45',port:22,state:'online',enabled:true,integrity:[]};
 let mode='fail',viewer=false;
 const settings=['confinement','selinux_mode','selinux_config_mode','apparmor_enabled','apparmor_profiles'];
 const report=()=>({ruleset:'mac',version:1,state:mode,evidence_collected_at:1800000000,coverage:'Runtime SELinux mode and AppArmor profile counts. Read-only guidance, not benchmark certification.',results:settings.map(setting=>({setting,state:mode,measured:mode==='unknown'?null:'permissive',expected:'enforcing',reason:mode==='unknown'?'Update target helpers to collect SELinux/AppArmor status':'Not enforcing',remediation:mode==='fail'?'<img src=x onerror=alert(1)>':null}))});
 const handler=async route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/api/identity'){const r=await route.fetch();return route.fulfill({json:{...await r.json(),role:viewer?'viewer':'admin'}});}
  if(path==='/api/hosts')return route.fulfill({json:[host]});
  if(path==='/api/hosts/'+id+'/summary')return route.fulfill({json:{host,system:{},collector:{},counts:{packages:0,held:0,updates:0,overdue:0,unapproved:0,pending_ai:0},jobs:{}}});
  if(path==='/api/hosts/'+id+'/posture')return route.fulfill({json:{version:1,state:'unknown',results:[]}});
  if(path==='/api/hosts/'+id+'/posture/checks')return route.fulfill({json:{checks:[{...report(),ruleset:'sudo',counts:{fail:1,unknown:0},results:[{...report().results[0],setting:'nopasswd_all'}]}]}});
  if(path==='/api/hosts/'+id+'/posture/mac')return mode==='error'?route.fulfill({status:503,json:{detail:'Synthetic read unavailable'}}):route.fulfill({json:report()});
  return route.fallback();
 };
 await page.route('**/api/**',handler);
 try{
  await page.goto(origin+'#servers/'+id+'/overview/system');
  const card=page.locator('[data-mac-posture]');await card.getByRole('heading',{name:'SELinux and AppArmor',exact:true}).waitFor();
  await card.getByRole('heading',{name:'SELinux runtime mode',exact:true}).waitFor();
  await card.getByText('Needs attention',{exact:true}).first().waitFor();assert.equal(await card.locator('img').count(),0);
  await card.getByText('<img src=x onerror=alert(1)>',{exact:true}).first().waitFor();
  await page.locator('[data-ssh-posture]').waitFor();
  const checks=page.locator('[data-posture-checks]');
  await checks.getByText('Sudo policy',{exact:true}).waitFor();
  await checks.getByText('<img src=x onerror=alert(1)>',{exact:true}).waitFor();
  assert.equal(await checks.locator('img,button').count(),0);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);if(capture)await capture('mac-posture-'+width);}
  mode='unknown';viewer=true;await page.reload();await card.getByText('Update target helpers to collect SELinux/AppArmor status',{exact:true}).first().waitFor();await card.getByText('Unknown',{exact:true}).first().waitFor();
  mode='error';await page.reload();await page.getByRole('button',{name:'Retry SELinux and AppArmor',exact:true}).waitFor();
  mode='pass';await page.getByRole('button',{name:'Retry SELinux and AppArmor',exact:true}).click();await card.getByText('Pass',{exact:true}).first().waitFor();
  assert.equal(await card.getByRole('button').count(),0);
 }finally{await page.unroute('**/api/**',handler);await page.setViewportSize({width:1440,height:1000});}
};
