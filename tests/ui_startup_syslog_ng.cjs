const assert=require('assert/strict');
// The syslog-ng service command line (#1570 increment 4) renders escaped facts, file states, gaps and limitations; older agents are explained.
// The views were produced by app/startup_inventory.syslog_ng_service_view (tests/test_syslog_ng_options_view.py helpers).
const VIEWS={"ok":{"status":"starts","complete":true,"files":[{"path":"/etc/default/syslog-ng","state":"reduced"},{"path":"/etc/sysconfig/syslog-ng","state":"absent"}],"opts":"--user <img/src=x/onerror=window.__sngInjected=true> --group adm --no-caps","opts_source":"/etc/default/syslog-ng","argv":["/usr/sbin/syslog-ng","-F","--user","<img/src=x/onerror=window.__sngInjected=true>","--group","adm","--no-caps"],"account":{"user":"<img/src=x/onerror=window.__sngInjected=true>","group":"adm","source":"option"},"cfgfile":"/etc/syslog-ng/syslog-ng.conf","exit_reason":null,"reject_reason":null,"caps":"disabled","chroot":null,"module_path":null,"dropped":1,"gaps":[],"limitations":["Options set by a unit drop-in, systemctl edit, an override of ExecStart or another init system are not observed.","Account and group names are not resolved to IDs, and whether the account exists is not checked.","Whether syslog-ng is installed, enabled or running is not evaluated."],"origin":"not_assessed","authorizes_response":false,"contract_version":1,"source_versions":{"syslog-ng":"4.3.1","systemd":"255"}},"pkg":{"status":"starts","complete":true,"files":[{"path":"/etc/default/syslog-ng","state":"reduced"},{"path":"/etc/sysconfig/syslog-ng","state":"absent"}],"opts":null,"opts_source":null,"argv":["/usr/sbin/syslog-ng","-F"],"account":{"user":"root","group":null,"source":"package_default"},"cfgfile":"/etc/syslog-ng/syslog-ng.conf","exit_reason":null,"reject_reason":null,"caps":null,"chroot":null,"module_path":null,"dropped":0,"gaps":[],"limitations":["Options set by a unit drop-in, systemctl edit, an override of ExecStart or another init system are not observed.","Account and group names are not resolved to IDs, and whether the account exists is not checked.","Whether syslog-ng is installed, enabled or running is not evaluated."],"origin":"not_assessed","authorizes_response":false,"contract_version":1,"source_versions":{"syslog-ng":"4.3.1","systemd":"255"}},"old":{"status":"unresolved","complete":false,"files":[{"path":"/etc/default/syslog-ng","state":"not_reported"},{"path":"/etc/sysconfig/syslog-ng","state":"absent"}],"opts":null,"opts_source":null,"argv":["/usr/sbin/syslog-ng","-F"],"account":{"user":null,"group":null,"source":null},"cfgfile":null,"exit_reason":null,"reject_reason":null,"caps":null,"chroot":null,"module_path":null,"dropped":0,"gaps":[{"kind":"not_reported","detail":"This agent version does not reduce the syslog-ng option files. Update the agent and collect a new integrity inspection.","path":"/etc/default/syslog-ng","blocking":true}],"limitations":["Options set by a unit drop-in, systemctl edit, an override of ExecStart or another init system are not observed.","Account and group names are not resolved to IDs, and whether the account exists is not checked.","Whether syslog-ng is installed, enabled or running is not evaluated."],"origin":"not_assessed","authorizes_response":false,"contract_version":1,"source_versions":{"syslog-ng":"4.3.1","systemd":"255"}},"rej":{"status":"rejected","complete":true,"files":[{"path":"/etc/default/syslog-ng","state":"absent"},{"path":"/etc/sysconfig/syslog-ng","state":"reduced"}],"opts":"--bogus","opts_source":"/etc/sysconfig/syslog-ng","argv":["/usr/sbin/syslog-ng","-F","--bogus"],"account":{"user":null,"group":null,"source":null},"cfgfile":null,"exit_reason":null,"reject_reason":"unknown option --bogus","caps":null,"chroot":null,"module_path":null,"dropped":0,"gaps":[],"limitations":["Options set by a unit drop-in, systemctl edit, an override of ExecStart or another init system are not observed.","Account and group names are not resolved to IDs, and whether the account exists is not checked.","Whether syslog-ng is installed, enabled or running is not evaluated."],"origin":"not_assessed","authorizes_response":false,"contract_version":1,"source_versions":{"syslog-ng":"4.3.1","systemd":"255"}}};
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const row=(path,mechanism,label,extra)=>({path,mechanism,mechanism_label:label,kind:'regular',uid:0,gid:0,mode:420,sha256:'d'.repeat(64),change:'not_compared',jobs_state:'not_crontab',...extra});
 const defaults=(path,extra)=>row(path,'syslog_ng_defaults','syslog-ng command-line defaults',extra);
 const handler=route=>route.fulfill({json:{inspection_id:'syslog-ng-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'syslog-ng-digest',
  items:[defaults('/etc/default/syslog-ng',{syslog_ng_options_state:'reduced',syslog_ng_service:VIEWS.ok}),defaults('/etc/default/syslog-ng.packaged',{syslog_ng_options_state:'reduced',syslog_ng_service:VIEWS.pkg}),
   defaults('/etc/default/syslog-ng.old',{syslog_ng_options_state:'not_reported',syslog_ng_service:VIEWS.old}),row('/etc/sysconfig/syslog-ng','syslog_ng_sysconfig','syslog-ng command-line options',{syslog_ng_options_state:'reduced',syslog_ng_service:VIEWS.rej}),
   defaults('/etc/default/syslog-ng.binary',{syslog_ng_options_state:'binary'})],
  total:5,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/syslog-ng','/etc/default/syslog-ng','/etc/sysconfig/syslog-ng'],
  catalog:[{id:'syslog_ng_defaults',label:'syslog-ng command-line defaults',observed_files:1}],missing_roots:[],skipped:0,gaps:['syslog-ng gap'],note:'Bounded stored metadata.'}});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'syslog-ng service command line',exact:true}).first().waitFor();
  const facts=page.locator('.startup-syslog-ng-service');
  assert.equal(await facts.count(),4);
  const ok=await facts.nth(0).innerText();
  assert.match(ok,/Status\s+Starts/);
  assert.match(ok,/Account the configured commands run as\s+<img\/src=x\/onerror=window\.__sngInjected=true>:adm \(--user\)/);
  assert.match(ok,/Configuration file\s+\/etc\/syslog-ng\/syslog-ng\.conf/);
  assert.match(ok,/Set by\s+\/etc\/default\/syslog-ng/);
  assert.match(ok,/Capabilities\s+Disabled \(--no-caps\)/);
  await page.getByText('1 other assignment was withheld',{exact:false}).waitFor();
  const pkg=await facts.nth(1).innerText();
  assert.match(pkg,/Status\s+Starts/);assert.match(pkg,/root \(package default\)/);assert.match(pkg,/SYSLOGNG_OPTS\s+Not set/);
  const old=await facts.nth(2).innerText();
  assert.match(old,/Status\s+Not determined: see the coverage gaps/);assert.match(old,/Account the configured commands run as\s+Not determined/);assert.match(old,/Configuration file\s+Not determined/);assert.doesNotMatch(old,/package default/);
  await page.getByText('syslog-ng options: not reported by this agent version.',{exact:false}).waitFor();
  await page.locator('.startup-syslog-ng-gaps summary').first().click();
  await page.getByText('This agent version does not reduce the syslog-ng option files.',{exact:false}).first().waitFor();
  const rej=await facts.nth(3).innerText();
  assert.match(rej,/Status\s+Refuses to start \(unknown option --bogus\)/);
  await page.getByText('syslog-ng options: the file holds NUL bytes, so it is not evaluated.',{exact:false}).waitFor();
  const files=await page.locator('.startup-syslog-ng-files').first().innerText();
  assert.match(files,/\/etc\/default\/syslog-ng: SYSLOGNG_OPTS read/);assert.match(files,/\/etc\/sysconfig\/syslog-ng: Absent \(the unit skips it\)/);
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.evaluate(()=>window.__sngInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-syslog-ng-'+width);}
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
