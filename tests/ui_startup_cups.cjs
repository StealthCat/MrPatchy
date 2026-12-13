const assert=require('assert/strict');
// CUPS backends render as escaped rows with queue, backend, credential-free argv[0], run-as account and check; gaps and older agents are explained.
// The two views were produced by app/startup_inventory.cups_view from agent-reduced files (tests/test_cups_agent_view.py helpers).
const VIEWS={"ok":{"state":"evaluated","backends":[{"printer":"office","default":true,"line":1,"device_uri_line":2,"argv0":"probe://host/q","uri_has_credentials":true,"state":"idle","runs_backend":true,"executable":"/usr/lib/cups/backend/probe","file_check":"ok","runs_as_root":true,"run_user":"root","run_uid":0,"run_group":"lp","run_gid":7},{"printer":"<img src=x onerror=window.__cupsInjected=true>","default":false,"line":5,"device_uri_line":6,"argv0":"lpd://h/q","uri_has_credentials":false,"state":"idle","runs_backend":true,"executable":"/usr/lib/cups/backend/lpd","file_check":"ok","runs_as_root":false,"run_user":"lp","run_uid":7,"run_group":"lp","run_gid":7},{"printer":"gone","default":false,"line":8,"device_uri_line":9,"argv0":"nosuch:/x","uri_has_credentials":false,"state":"stopped","runs_backend":false,"executable":"/usr/lib/cups/backend/nosuch","file_check":"missing","runs_as_root":false,"run_user":null,"run_uid":null,"run_group":null,"run_gid":null,"stopped_reason":"backend_missing"}],"root_backends":["office"],"server_bin":"/usr/lib/cups","user":{"name":"lp","uid":7,"source":"cups-files.conf"},"group":{"name":"lp","gid":7,"source":"cups-files.conf"},"complete":true,"gaps":[],"notes":[{"code":"cupsd_uid_assumed_root","blocking":false}],"origin":"not_assessed","authorizes_response":false,"contract_version":1},"bad":{"state":"evaluated","backends":[{"printer":"q","default":false,"line":1,"device_uri_line":2,"argv0":"ipp://h/q","uri_has_credentials":true,"state":"stopped","runs_backend":false,"executable":"/usr/lib/cups/backend/ipp","file_check":"missing","runs_as_root":false,"run_user":null,"run_uid":null,"run_group":null,"run_gid":null,"stopped_reason":"backend_missing"},{"printer":"smbq","default":false,"line":4,"device_uri_line":5,"argv0":null,"argv0_withheld":true,"uri_has_credentials":false,"state":"idle","runs_backend":true,"executable":"/usr/lib/cups/backend/smb","file_check":"ok","runs_as_root":false,"run_user":"lp","run_uid":7,"run_group":"lp","run_gid":7}],"root_backends":[],"server_bin":"/usr/lib/cups","user":{"name":"lp","uid":7,"source":"default"},"group":{"name":"lp","gid":7,"source":"default"},"complete":false,"gaps":[{"code":"file_absent","path":"/etc/cups/cups-files.conf","blocking":true},{"code":"agent_value_inexact","path":"/etc/cups/printers.conf","line":2,"blocking":true},{"code":"device_uri_withheld","path":"/etc/cups/printers.conf","line":5,"blocking":false}],"notes":[{"code":"cupsd_uid_assumed_root","blocking":false}],"origin":"not_assessed","authorizes_response":false,"contract_version":1}};
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const row=(path,extra)=>({path,mechanism:'cups',mechanism_label:'CUPS configuration',kind:'regular',uid:0,gid:7,mode:416,sha256:'e'.repeat(64),change:'not_compared',jobs_state:'not_crontab',...extra});
 const handler=route=>route.fulfill({json:{inspection_id:'cups-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'cups-digest',
  items:[row('/etc/cups/printers.conf',{cups_state:'parsed',cups:{...VIEWS.ok,scheduler:{state:'observed',uid:0},classes:{classes:2,memberships:3}}}),row('/etc/cups/printers.conf.other',{cups_state:'parsed',cups:VIEWS.bad}),row('/etc/cups/cups-files.conf',{cups_state:'not_reported'}),row('/etc/cups/printers.conf.O',{cups_state:'unparsed'})],
  total:4,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/cups'],
  catalog:[{id:'cups',label:'CUPS configuration',observed_files:4}],missing_roots:[],skipped:0,gaps:['CUPS gap'],note:'Bounded stored metadata.'}});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'CUPS backends (3 queues · 1 run as root)',exact:true}).waitFor();
  await page.getByText('Observed cupsd UID 0.',{exact:false}).waitFor();
  await page.getByText('2 printer classes · 3 membership declarations.',{exact:false}).waitFor();
  const table=await page.locator('.startup-cups-backends').first().innerText();
  assert.match(table,/office\s+\(default\)\s+\/usr\/lib\/cups\/backend\/probe\s+probe:\/\/host\/q\s+Credentials removed\s+root\s+group lp\s+Passes cupsd file check\s+2/);
  assert.match(table,/<img src=x onerror=window\.__cupsInjected=true>\s+\/usr\/lib\/cups\/backend\/lpd\s+lpd:\/\/h\/q\s+lp\s+group lp\s+Passes cupsd file check/);
  assert.match(table,/gone\s+Stopped\s+\/usr\/lib\/cups\/backend\/nosuch\s+nosuch:\/x\s+Does not run\s+Backend missing: queue stopped at load/);
  assert.doesNotMatch(await page.locator('#content').innerText(),/secret|alice/);
  await page.getByText('This list is incomplete',{exact:false}).first().waitFor();
  await page.locator('.startup-cups-gaps summary').first().click();
  await page.getByText('DeviceURI withheld: argv[0] not reproduced exactly',{exact:false}).first().waitFor();
  // A withheld DeviceURI that kept its scheme still shows its backend and run-as account, with argv[0] withheld (#1532 increment 4).
  await page.getByRole('heading',{name:'CUPS backends (2 queues · 0 run as root)',exact:true}).waitFor();
  assert.match(await page.locator('.startup-cups-backends').nth(1).innerText(),/smbq\s+\/usr\/lib\/cups\/backend\/smb\s+Withheld: may carry a credential\s+lp\s+group lp\s+Passes cupsd file check\s+5/);
  assert.doesNotMatch(await page.locator('.startup-cups-backends').nth(1).innerText(),/null|undefined/);
  await page.getByText('argv[0] withheld (may carry a credential); backend shown from its scheme',{exact:false}).first().waitFor();
  await page.getByText('CUPS backends: not reported by this agent version.',{exact:false}).waitFor();
  await page.getByText('CUPS rows: the file was not UTF-8 or contained NUL bytes',{exact:false}).waitFor();
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.evaluate(()=>window.__cupsInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-cups-'+width);}
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
