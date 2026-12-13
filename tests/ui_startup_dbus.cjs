const assert=require('assert/strict');
// The D-Bus system activation evaluation (#1874) renders each name's route, argv and account with escaped values,
// lists skipped files and blocking gaps, and appears without file rows when the directories are empty.
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const LOCAL='/usr/local/share/dbus-1/system-services',USR='/usr/share/dbus-1/system-services',LIB='/lib/dbus-1/system-services';
 const entry=(path,extra)=>({path,user:'root',systemd_service:null,assumed_apparmor_label:null,canonical_file_name:true,...extra});
 const view={service_dirs:[LOCAL,USR,LIB],observed_dirs:[LOCAL,USR,LIB],helper:'/usr/lib/dbus-1.0/dbus-daemon-launch-helper',systemd_activation_assumed:true,
  service_count:5,services_omitted:0,runs:3,runs_listed:3,skipped_count:2,skipped_omitted:0,limits:{services:200,skipped_files:100,gaps:100},
  complete:false,origin:'not_assessed',authorizes_response:false,contract_version:1,fingerprint:'f',gaps_omitted:0,not_modeled:[],
  services:[
   {name:'org.example.Planted',route:'launch_helper',runs:true,run_as:'root',argv:['/bin/sh','-c','touch /tmp/x'],helper_argv:['/usr/lib/dbus-1.0/dbus-daemon-launch-helper','org.example.Planted'],
    helper_file:LOCAL+'/org.example.Planted.service',differs_from_daemon_entry:false,executable_absolute:true,daemon_entry:entry(LOCAL+'/org.example.Planted.service')},
   {name:'org.freedesktop.hostname1',route:'systemd_unit',runs:true,unit:'dbus-org.freedesktop.hostname1.service',run_as:'per_unit',daemon_entry:entry(USR+'/org.freedesktop.hostname1.service',{systemd_service:'dbus-org.freedesktop.hostname1.service'})},
   {name:'org.freedesktop.systemd1',route:'waits_for_systemd',runs:false,reason:'systemd_connects_itself',daemon_entry:entry(USR+'/org.freedesktop.systemd1.service')},
   {name:'org.example.NoUser',route:'launch_helper',runs:false,reason:'no_user_in_daemon_entry',daemon_entry:entry(USR+'/x.service',{user:null,canonical_file_name:false})},
   {name:'<img src=x onerror=window.__dbusInjected=true>',route:'launch_helper',runs:true,run_as:'<b>nobody</b>',argv:['<script>window.__dbusInjected=1</script>'],
    helper_file:USR+'/evil.service',differs_from_daemon_entry:true,executable_absolute:false,daemon_entry:entry(USR+'/evil.service')}],
  skipped_files:[{path:USR+'/org.example.Broken.service',reason:'load_error',detail:'invalid_escape'},{path:USR+'/org.example.Planted.service',reason:'name_already_loaded',name:'org.example.Planted',winner:LOCAL+'/org.example.Planted.service'}],
  gaps:[{code:'service_dirs_not_observed',blocking:true,detail:'The <servicedir> entries are not observed.'},{code:'daemon_not_observed',blocking:true,detail:'dbus-daemon not observed.'},
   {code:'exec_redacted',blocking:false,path:USR+'/evil.service',detail:'The Exec line was redacted.'}]};
 const row=(path,extra)=>({path,mechanism:'dbus_system',mechanism_label:'D-Bus system services',kind:'regular',uid:0,gid:0,mode:420,sha256:'a'.repeat(64),change:'not_compared',jobs_state:'not_crontab',...extra});
 const body={inspection_id:'db-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'db-digest',total:1,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:[LOCAL,USR,LIB],
  catalog:[{id:'dbus_system',label:'D-Bus system services',observed_files:1}],missing_roots:[],skipped:0,gaps:['D-Bus gap'],note:'Bounded stored metadata.',items:[row(LOCAL+'/org.example.Planted.service',{dbus_system:view,package_origin:{basis:'rpm_local_mismatch',provenance:'modified'}})]};
 const handler=route=>route.fulfill({json:body});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'D-Bus system activation (5 names · 3 start a program)',exact:true}).waitFor();
  await page.getByText('This list is incomplete (2 blocking gaps) and is not a safety verdict.',{exact:false}).waitFor();
  const text=await page.locator('.startup-dbus-services').innerText();
  assert.match(text,/org\.example\.Planted\s+\/usr\/local\/share\/dbus-1\/system-services\/org\.example\.Planted\.service\s+Runs \/bin\/sh -c touch \/tmp\/x as root/);
  assert.match(await page.locator('#content').innerText(),/differs from local RPM digest/);
  assert.match(text,/Hands off to systemd unit dbus-org\.freedesktop\.hostname1\.service/);
  assert.match(text,/Waits for systemd/);
  assert.match(text,/file name differs from Name=[\s\S]*Does not run: No User= in the loaded file/);
  assert.match(text,/<img src=x onerror=window\.__dbusInjected=true>[\s\S]*<script>window\.__dbusInjected=1<\/script> as <b>nobody<\/b>[\s\S]*not the file the daemon loaded\) · relative executable/);
  await page.locator('.startup-dbus-skipped summary').click();
  const skipped=await page.locator('.startup-dbus-skipped').innerText();
  assert.match(skipped,/org\.example\.Broken\.service Not loaded · invalid_escape/);assert.match(skipped,/Name already loaded from \/usr\/local\/share/);
  await page.locator('.startup-dbus-gaps summary').click();
  const gaps=await page.locator('.startup-dbus-gaps').innerText();
  assert.match(gaps,/Blocking: <servicedir> list not observed/);assert.match(gaps,/Blocking: dbus-daemon not observed/);assert.match(gaps,/Exec redacted/);
  assert.doesNotMatch(gaps,/Blocking: Exec redacted/);
  assert.equal(await page.locator('#content img[src=x], #content b, #content script').count(),0);assert.equal(await page.evaluate(()=>window.__dbusInjected),undefined);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   await capture('startup-dbus-'+width);
  }
  // A view over the display limits states what it counted but did not list.
  body.items=[row(LOCAL+'/org.example.Planted.service',{dbus_system:{...view,service_count:205,services_omitted:200,runs:203,runs_listed:3,skipped_count:150,skipped_omitted:148,gaps_omitted:1}})];
  await page.reload();await page.locator('.startup-dbus-services').waitFor();
  await page.getByText('Showing 5 of 205 activatable names and 2 of 150 skipped files (display limits 200 and 100); 200 unlisted names start a program.',{exact:true}).waitFor();
  await page.locator('.startup-dbus-gaps summary').click();
  assert.match(await page.locator('.startup-dbus-gaps').innerText(),/1 more gap not listed \(display limit 100\)/);
  // Empty directories: no file rows, the page-level evaluation still renders instead of the empty state.
  body.items=[];body.total=0;body.dbus_system={...view,service_count:0,runs:0,runs_listed:0,services:[],skipped_files:[],skipped_count:0,gaps:view.gaps.slice(0,2)};
  await page.reload();await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'D-Bus system activation (0 names · 0 start a program)',exact:true}).waitFor();
  await page.getByText('No activatable names were evaluated.',{exact:true}).waitFor();
  assert.equal(await page.getByText('No matching stored files',{exact:true}).count(),0);
  await page.setViewportSize({width:320,height:1000});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
