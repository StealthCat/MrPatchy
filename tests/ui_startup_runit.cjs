const assert=require('assert/strict');
// The runit evaluation renders each service's programs with escaped names, outcomes and timing, and lists blocking gaps.
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const prog=(path,role,outcome,extra)=>({role,path,argv:['./run'],cwd:path.replace(/\/[^/]+$/,''),event:'e',outcome,reason:'r',automatic:null,...extra});
 const view={directory:'/etc/service',resolved_directory:'/etc/runit/runsvdir/default',runs:3,complete:false,origin:'not_assessed',authorizes_response:false,contract_version:1,
  services:[{name:'ssh',path:'/etc/service/ssh',outcome:'supervised',reason:'s',wanted_down:false,has_log:true,
    programs:[prog('/etc/service/ssh/run','run','runs',{package_origin:{path:'/etc/sv/ssh/run',owner:{package:'ssh<test>',version:'1.2'},basis:'package_db_digest_differs'}}),prog('/etc/service/ssh/finish','finish','not_executable'),prog('/etc/service/ssh/log/run','log_run','runs'),
     prog('/etc/service/ssh/control/t','control','runs',{letter:'t',automatic:false}),
     prog('/etc/service/ssh/control/u','control','noexec_mount',{letter:'u',automatic:false})]},
   {name:'<img src=x onerror=window.__runitInjected=true>',path:'/etc/service/x',outcome:'supervised',reason:'s',wanted_down:true,has_log:false,programs:[]},
   {name:'gone',path:'/etc/service/gone',outcome:'stat_failed',reason:'The entry cannot be followed (for example a dangling symlink), so runsvdir skips it.',programs:[]}],
  gaps:[{code:'supervisor_not_observed',blocking:true,detail:'Whether runsvdir runs is not observed.'},{code:'mount_flags_unobserved',blocking:false,detail:'noexec'},
   {code:'symlink_target_unobserved',blocking:true,path:'/etc/service/ext'}],
  boot:{manager:{active:'active',enabled:'enabled',load:'loaded',origin:'vendor'},runtime:{pid1:'systemd',service_uid:142,initial_environment:'path_only'},unit:'runit.service',directory:'/etc/systemd/system',state:'linked',directory_observed:true,complete:true,authorizes_response:false,
   links:[{path:'/etc/systemd/system/multi-user.target.wants/runit.service',directory:'multi-user.target.wants',kind:'symlink',target:'<img src=x onerror=window.__runitInjected=true>'}],links_omitted:1,
   local_unit:'fragment',dropins:['/etc/systemd/system/runit.service.d/override.conf'],dropins_omitted:0,not_evaluated:'runit run as PID 1 (init=) is not evaluated.'}};
 const row=(path,extra)=>({path,mechanism:'runit',mechanism_label:'runit service directory',kind:'symlink',uid:0,gid:0,mode:511,target:'runit/runsvdir/current',change:'not_compared',jobs_state:'not_crontab',...extra});
 const body={inspection_id:'rn-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'rn-digest',total:1,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/service'],
  catalog:[{id:'runit',label:'runit service directory',observed_files:1}],missing_roots:[],skipped:0,gaps:['runit gap'],note:'Bounded stored metadata.',items:[row('/etc/service',{runit:view})]};
 const handler=route=>route.fulfill({json:body});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'runit service programs (3 entries · 3 runnable)',exact:true}).waitFor();
  await page.getByText('This list is incomplete (2 blocking gaps) and is not a safety verdict.',{exact:false}).waitFor();
  const text=await page.locator('.startup-runit-services').innerText();
  assert.ok(text.includes('/etc/sv/ssh/run · ssh<test> 1.2 · Differs from local package record'));
  assert.match(text,/No: noexec mount/);
  await page.getByText('A noexec result describes the mount seen by the agent.',{exact:false}).waitFor();
  assert.match(text,/\/etc\/service\/ssh\/run\s+Runs · Unknown: runsvdir not observed/);assert.match(text,/\/etc\/service\/ssh\/finish\s+No: not executable/);
  assert.match(text,/\/etc\/service\/ssh\/control\/t\s+Runs · Only on an sv command or shutdown/);
  assert.match(text,/<img src=x onerror=window\.__runitInjected=true>\s+Wanted down/);assert.match(text,/dangling symlink/);
  // Boot enablement is recorded configuration only; link targets stay text.
  const bootText=await page.locator('.startup-runit-boot').innerText();
  assert.ok(bootText.includes('Initial supervisor environment · PATH only'));
  assert.ok(bootText.includes('Unit file enabled') && bootText.includes('Source vendor'));
  assert.ok(bootText.includes('PID 1 · systemd') && bootText.includes('runsvdir for /etc/service · UID 142'));
  assert.match(bootText,/Boot: runit\.service in \/etc\/systemd\/system · Enablement link recorded/);
  assert.match(bootText,/multi-user\.target\.wants\/runit\.service → <img src=x onerror=window\.__runitInjected=true>/);
  assert.match(bootText,/1 more links not listed/);assert.match(bootText,/A local unit file replaces the packaged one; its ExecStart is not read\./);
  assert.match(bootText,/runit\.service\.d\/override\.conf/);assert.match(bootText,/PID 1 \(init=\) is not evaluated/);
  await page.locator('.startup-runit-gaps summary').click();
  const gaps=await page.locator('.startup-runit-gaps').innerText();
  assert.match(gaps,/Blocking: runsvdir not observed/);assert.match(gaps,/Blocking: Link target not observed \/etc\/service\/ext/);assert.match(gaps,/Mount flags not observed/);
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.evaluate(()=>window.__runitInjected),undefined);
  // A view over the display limits states what it counted but did not list.
  const capped={...view,service_count:201,services_omitted:198,programs_omitted:200,runs:203,runs_listed:3,gaps_omitted:2,limits:{services:200,programs_per_service:64,gaps:100},
   services:[{...view.services[0],programs_omitted:2},...view.services.slice(1)]};
  body.items=[row('/etc/service',{runit:capped})];
  await page.reload();await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'runit service programs (201 entries · 203 runnable)',exact:true}).waitFor();
  await page.getByText('Showing 3 of 201 service entries (display limit 200 services, 64 programs each); 200 programs and 198 service entries are counted but not listed, 200 of them runnable.',{exact:true}).waitFor();
  assert.match(await page.locator('.startup-runit-services').innerText(),/2 more programs not listed \(display limit 64\)/);
  await page.locator('.startup-runit-gaps summary').click();
  assert.match(await page.locator('.startup-runit-gaps').innerText(),/2 more gaps not listed \(display limit 100\)/);
  body.items=[];body.total=0;body.runit={...view,resolved_directory:'/etc/service',runs:0,
   services:[{name:'empty-service',path:'/etc/service/empty-service',outcome:'supervised',wanted_down:true,
    has_log:true,control_state:'listed',programs:[]}]};
  body.runit.gaps=[{code:'runit_directories_truncated',blocking:true,detail:'Some directories may still exist.'}];
  await page.reload();await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'runit service programs (1 entry · 0 runnable)',exact:true}).waitFor();
  assert.equal(await page.getByText('No matching stored files',{exact:true}).count(),0);
  await page.locator('.startup-runit-gaps summary').click();
  assert.match(await page.locator('.startup-runit-gaps').innerText(),/Directory metadata limit/);
  const observed=await page.locator('.startup-runit-services').innerText();
  assert.match(observed,/Wanted down/);assert.match(observed,/Log directory observed/);assert.match(observed,/Control directory observed/);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   await capture('startup-runit-directories-'+width);
  }
  body.items=[row('/etc/service',{runit:capped})];body.total=1;delete body.runit;
  await page.reload();await page.locator('.startup-runit-services').waitFor();
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-runit-'+width);}
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
