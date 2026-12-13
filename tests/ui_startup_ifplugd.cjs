const assert=require('assert/strict');
// The ifplugd defaults evaluation (#1377 increment 7) renders escaped variables, boot and hotplug starts, skips, gaps and
// the interface listing; older agents and refused files are explained. "old" was produced by
// app/startup_inventory.ifplugd_defaults_view; "obs" adds the #1377 increment 6 host observation fields from the same contracts.
const VIEWS={"old":{"variables":{"ARGS":"-q -f -u0 -d10 -w -I","HOTPLUG_INTERFACES":"all","INTERFACES":"auto"},"boot":{"interfaces_mode":"auto","starts":[],"skipped":[],"complete":false,"gaps":[{"code":"interfaces_unobserved"}],"not_modelled":["positional_interfaces","lsb_init_functions","inherited_environment","running_daemon_check","boot_time_interface_presence"],"contract_version":1},"hotplug":{"hotplug":[],"skipped":[],"complete":false,"gaps":[{"code":"daemon_executable_unobserved","path":"/usr/sbin/ifplugd"},{"code":"interfaces_unobserved"}],"not_modelled":["inherited_udev_environment","other_udev_rules","loopback_wait","running_daemon_check","other_udev_actions","collection_time_interface_names"],"contract_version":1},"config_sourced_as_root":true,"interfaces_observed":false,"origin":"not_assessed","authorizes_response":false},"obs":{"variables":{"ARGS":"-q -f <img/src=x/onerror=window.__ifpInjected=true>","HOTPLUG_INTERFACES":"all","INTERFACES":"eth0 eth9"},"boot":{"interfaces_mode":"list","starts":[{"interface":"eth0","args":"-q -f <img/src=x/onerror=window.__ifpInjected=true>","args_source":"ARGS","daemon":"/usr/sbin/ifplugd"}],"skipped":[{"interface":"eth9","reason":"not_present"}],"complete":true,"gaps":[],"not_modelled":["positional_interfaces","lsb_init_functions","inherited_environment","running_daemon_check","boot_time_interface_presence"],"contract_version":1},"hotplug":{"hotplug":[{"interface":"lo","matched":"all","daemon":"/usr/sbin/ifplugd","add":{"args":"-q -f <img/src=x/onerror=window.__ifpInjected=true>","args_source":"ARGS"},"remove":{"argv":["-k","-i","lo"]}},{"interface":"wlan0","matched":"all","daemon":"/usr/sbin/ifplugd","add":{"args":"-q -f <img/src=x/onerror=window.__ifpInjected=true>","args_source":"ARGS"},"remove":{"argv":["-k","-i","wlan0"]}}],"skipped":[{"interface":"eth0","reason":"statically_managed"}],"complete":true,"gaps":[],"not_modelled":["inherited_udev_environment","other_udev_rules","loopback_wait","running_daemon_check","other_udev_actions","collection_time_interface_names"],"contract_version":1},"config_sourced_as_root":true,"interfaces_observed":true,"origin":"not_assessed","authorizes_response":false,"interfaces_state":"observed","interfaces":[{"name":"eth0","device":true,"type_state":"regular"},{"name":"lo","device":false,"type_state":"regular"},{"name":"wlan0","device":true,"type_state":"regular"}],"interfaces_total":3,"daemon_executable":true}};
VIEWS.obs.boot.starts[0].action={state:'custom_program',run:'/custom',interface:'eth1',extra_arg:'<img/src=x/onerror=window.__ifpInjected=true>',failed_action_stops_daemon:true,daemonizes:true};
VIEWS.obs.hotplug.hotplug[0].action={state:'stock_action',run:'/etc/ifplugd/ifplugd.action',interface:'wlan0',extra_arg:null,failed_action_stops_daemon:false,daemonizes:true};
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const row=(path,extra)=>({path,mechanism:'ifplugd_defaults',mechanism_label:'ifplugd defaults',kind:'regular',uid:0,gid:0,mode:420,sha256:'e'.repeat(64),change:'not_compared',jobs_state:'not_crontab',...extra});
 const handler=route=>route.fulfill({json:{inspection_id:'ifplugd-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'ifplugd-digest',
  items:[row('/etc/default/ifplugd',{ifplugd_defaults_state:'reduced',ifplugd_defaults:VIEWS.obs}),row('/etc/default/ifplugd.stock',{ifplugd_defaults_state:'reduced',ifplugd_defaults:VIEWS.old}),
   row('/etc/default/ifplugd.old',{ifplugd_defaults_state:'not_reported'}),row('/etc/default/ifplugd.binary',{ifplugd_defaults_state:'binary'})],
  ifplugd_evidence:{package:'installed',process:'not_seen',udev:'observed',udev_sha256:'e'.repeat(64),state:'evaluated',
   files:[{path:'/etc/ifplugd/action.d/<img src=x>',provenance:'modified',basis:'package_db_digest_differs',gaps:[]},
          {path:'/etc/default/ifplugd',provenance:'unverifiable',basis:'maintainer_script_template',gaps:[]}]},
  total:4,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/ifplugd','/etc/default/ifplugd'],
  catalog:[{id:'ifplugd_defaults',label:'ifplugd defaults',observed_files:1}],missing_roots:[],skipped:0,gaps:['ifplugd gap'],note:'Bounded stored metadata.'}});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'ifplugd daemons (1 at boot · 2 on hotplug)',exact:true}).waitFor();
  await page.getByRole('heading',{name:'ifplugd daemons (0 at boot · 0 on hotplug)',exact:true}).waitFor();
  const evidence=page.locator('.startup-ifplugd-evidence');
  await evidence.locator('summary').click();
  const report=await evidence.innerText();
  assert.match(report,/Not seen in visible processes/);
  assert.match(report,/Matches the installer template/);
  assert.match(report,/differs from the packaged file/);
  const facts=page.locator('.startup-ifplugd-facts');
  assert.equal(await facts.count(),2);
  const obs=await facts.nth(0).innerText();
  assert.match(obs,/Boot interface selection\s+The interfaces INTERFACES lists/);
  assert.match(obs,/Network interfaces\s+Observed when the inspection ran/);
  assert.match(obs,/Interfaces listed\s+3/);
  assert.match(obs,/\/usr\/sbin\/ifplugd executable\s+Yes/);
  const boot=await page.locator('.startup-ifplugd-boot').innerText();
  assert.match(boot,/eth0\s+-q -f <img\/src=x\/onerror=window\.__ifpInjected=true>\s+ARGS/);
  const hot=await page.locator('.startup-ifplugd-hotplug').innerText();
  assert.match(hot,/wlan0\s+\(HOTPLUG_INTERFACES all\)/);
  const selections=page.locator('.startup-ifplugd-selection');
  assert.equal(await selections.count(),2);
  for(const item of await selections.all())await item.locator('summary').click();
  assert.match(await selections.first().innerText(),/custom eth1 .*<img/);
  assert.match(await selections.first().innerText(),/Failure stops the daemon/);
  assert.match(await selections.last().innerText(),/Failure is ignored/);
  const skipped=await page.locator('.startup-ifplugd-skipped').allInnerTexts();
  assert.ok(skipped.some(t=>/eth9: Not present in \/sys\/class\/net/.test(t)));
  assert.ok(skipped.some(t=>/eth0: Started at boot instead \(listed in INTERFACES\)/.test(t)));
  await page.locator('.startup-ifplugd-interfaces summary').click();
  assert.match(await page.locator('.startup-ifplugd-interfaces').innerText(),/lo: no device, type file regular/);
  const stock=await facts.nth(1).innerText();
  assert.match(stock,/Boot interface selection\s+Every interface with a device and type 1/);
  assert.match(stock,/Network interfaces\s+Not reported by this agent version/);
  assert.doesNotMatch(stock,/executable/);
  await page.getByText('Which interfaces get a daemon at boot is not determined',{exact:false}).waitFor();
  await page.getByText('This evaluation is incomplete.',{exact:false}).waitFor();
  const gaps=page.locator('.startup-ifplugd-gaps');
  assert.equal(await gaps.count(),2);
  await gaps.nth(1).locator('summary').click();
  const hotGaps=await gaps.nth(1).innerText();
  assert.match(hotGaps,/Daemon executable test not observed \/usr\/sbin\/ifplugd/);assert.match(hotGaps,/Network interfaces not observed/);
  assert.match(await page.locator('.startup-ifplugd-variables').first().innerText(),/INTERFACES=eth0 eth9/);
  await page.getByText('ifplugd defaults: not reported by this agent version.',{exact:false}).waitFor();
  await page.getByText('ifplugd defaults: the file holds NUL bytes, so it is not evaluated.',{exact:false}).waitFor();
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.evaluate(()=>window.__ifpInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-ifplugd-'+width);}
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
