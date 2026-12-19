const assert=require('assert/strict');
// The ifplugd action evaluation (#1377 increment 10) renders the default -r program's state, the run-parts programs for up
// and down in run order, skipped entries, gaps and escaped names. VIEWS is app/startup_inventory.ifplugd_actions_view output;
// tests/test_ifplugd_actions_view.py::test_browser_fixtures_match_the_view keeps it equal to the view.
const VIEWS={"custom":{"authorizes_response":false,"complete":false,"contract_version":1,"events":{"down":{"account":"root","argv":["/etc/ifplugd/ifplugd.action","<interface>","down"]},"up":{"account":"root","argv":["/etc/ifplugd/ifplugd.action","<interface>","up"]}},"gaps":[{"blocking":true,"code":"run_target_not_modelled","path":"/etc/ifplugd/ifplugd.action","sha256":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"},{"blocking":false,"code":"daemon_args_not_joined","detail":"ARGS can name another -r program, add an -x argument or set -I; this evaluation covers the default run program only"}],"interface_placeholder":"<interface>","origin":"not_assessed","run":"/etc/ifplugd/ifplugd.action","run_state":"custom_program","unobserved":["init_script_selection","running_instance_check","daemon_locale","run_parts_path_lookup"]},"fails":{"authorizes_response":false,"complete":true,"contract_version":1,"events":{},"gaps":[{"blocking":false,"code":"daemon_args_not_joined","detail":"ARGS can name another -r program, add an -x argument or set -I; this evaluation covers the default run program only"}],"interface_placeholder":"<interface>","origin":"not_assessed","run":"/etc/ifplugd/ifplugd.action","run_state":"exec_fails","unobserved":["init_script_selection","running_instance_check","daemon_locale","run_parts_path_lookup"]},"link":{"authorizes_response":false,"complete":false,"contract_version":1,"events":{"down":{"account":"root","always_fails":false,"argv":["/etc/ifplugd/ifplugd.action","<interface>","down"],"run_parts":{"always_fails":false,"order":"byte","programs":[{"certain":false,"path":"/etc/ifplugd/action.d/ifupdown"}],"skipped":[],"state":"listed"}},"up":{"account":"root","always_fails":false,"argv":["/etc/ifplugd/ifplugd.action","<interface>","up"],"run_parts":{"always_fails":false,"order":"byte","programs":[{"certain":false,"path":"/etc/ifplugd/action.d/ifupdown"}],"skipped":[],"state":"listed"}}},"gaps":[{"blocking":true,"code":"symlink_not_followed","path":"/etc/ifplugd/action.d/ifupdown"},{"blocking":true,"code":"action_entry_unobserved","path":"/etc/ifplugd/action.d/ifupdown"},{"blocking":true,"code":"action_entry_unobserved","path":"/etc/ifplugd/action.d/ifupdown"},{"blocking":false,"code":"daemon_args_not_joined","detail":"ARGS can name another -r program, add an -x argument or set -I; this evaluation covers the default run program only"}],"interface_placeholder":"<interface>","origin":"not_assessed","run":"/etc/ifplugd/ifplugd.action","run_state":"stock_action","unobserved":["init_script_selection","running_instance_check","daemon_locale","run_parts_path_lookup"]},"stock":{"authorizes_response":false,"complete":true,"contract_version":1,"events":{"down":{"account":"root","always_fails":false,"argv":["/etc/ifplugd/ifplugd.action","<interface>","down"],"run_parts":{"always_fails":false,"order":"byte","programs":[{"account":"root","argv":["/etc/ifplugd/action.d/ifupdown","<interface>","down"],"certain":true,"path":"/etc/ifplugd/action.d/ifupdown","runs":[{"account":"root","argv":["/sbin/ifdown","<interface>"]}],"shipped":true},{"account":"root","argv":["/etc/ifplugd/action.d/50-notify","<interface>","down"],"certain":true,"path":"/etc/ifplugd/action.d/50-notify","shipped":false},{"account":"root","argv":["/etc/ifplugd/action.d/10-vpn","<interface>","down"],"certain":true,"path":"/etc/ifplugd/action.d/10-vpn","shipped":false}],"skipped":[{"name":"<img src=x onerror=window.__ifpActInjected=true>","reason":"name_not_matched"},{"name":"off","reason":"not_executable"},{"name":"sub","reason":"directory"}],"state":"listed"}},"up":{"account":"root","always_fails":false,"argv":["/etc/ifplugd/ifplugd.action","<interface>","up"],"run_parts":{"always_fails":false,"order":"byte","programs":[{"account":"root","argv":["/etc/ifplugd/action.d/10-vpn","<interface>","up"],"certain":true,"path":"/etc/ifplugd/action.d/10-vpn","shipped":false},{"account":"root","argv":["/etc/ifplugd/action.d/50-notify","<interface>","up"],"certain":true,"path":"/etc/ifplugd/action.d/50-notify","shipped":false},{"account":"root","argv":["/etc/ifplugd/action.d/ifupdown","<interface>","up"],"certain":true,"path":"/etc/ifplugd/action.d/ifupdown","runs":[{"account":"root","argv":["/sbin/ifup","<interface>"]}],"shipped":true}],"skipped":[{"name":"<img src=x onerror=window.__ifpActInjected=true>","reason":"name_not_matched"},{"name":"off","reason":"not_executable"},{"name":"sub","reason":"directory"}],"state":"listed"}}},"gaps":[{"blocking":false,"code":"daemon_args_not_joined","detail":"ARGS can name another -r program, add an -x argument or set -I; this evaluation covers the default run program only"}],"interface_placeholder":"<interface>","origin":"not_assessed","run":"/etc/ifplugd/ifplugd.action","run_state":"stock_action","unobserved":["init_script_selection","running_instance_check","daemon_locale","run_parts_path_lookup"]},"unknown":{"authorizes_response":false,"complete":false,"contract_version":1,"events":{},"gaps":[{"blocking":true,"code":"listing_unobserved","path":"/etc/ifplugd/action.d"},{"blocking":true,"code":"file_not_recorded","path":"/etc/ifplugd/ifplugd.action"},{"blocking":true,"code":"run_target_unobserved","path":"/etc/ifplugd/ifplugd.action"},{"blocking":false,"code":"daemon_args_not_joined","detail":"ARGS can name another -r program, add an -x argument or set -I; this evaluation covers the default run program only"}],"interface_placeholder":"<interface>","origin":"not_assessed","run":"/etc/ifplugd/ifplugd.action","run_state":null,"unobserved":["init_script_selection","running_instance_check","daemon_locale","run_parts_path_lookup"]}};
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const row=(path,view)=>({path,mechanism:'ifplugd',mechanism_label:'ifplugd action',kind:'regular',uid:0,gid:0,mode:493,sha256:'e'.repeat(64),change:'not_compared',jobs_state:'not_crontab',ifplugd_actions:view});
 const items=[row('/etc/ifplugd/ifplugd.action',VIEWS.stock),row('/etc/ifplugd/ifplugd.action.custom',VIEWS.custom),row('/etc/ifplugd/ifplugd.action.fails',VIEWS.fails),
  row('/etc/ifplugd/ifplugd.action.link',VIEWS.link),row('/etc/ifplugd/action.d/ifupdown',VIEWS.unknown),{...row('/etc/ifplugd/action.d/plain',undefined)}];
 const handler=route=>route.fulfill({json:{inspection_id:'ifplugd-actions-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'ifplugd-actions-digest',
  items,total:items.length,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/ifplugd'],
  catalog:[{id:'ifplugd',label:'ifplugd action',observed_files:items.length}],missing_roots:[],skipped:0,gaps:[],note:'Bounded stored metadata.'}});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  const cards=page.locator('#startup-file-items article');
  // Same-document navigation can leave the preceding defaults inventory visible.
  const stock=cards.nth(0);
  await stock.getByRole('heading',{name:'ifplugd action programs (3 from action.d)',exact:true}).waitFor();
  assert.equal(await cards.count(),6);
  // Only rows that carry the evaluation show it.
  assert.equal(await page.locator('.startup-ifplugd-actions-facts').count(),5);
  assert.equal(await cards.nth(5).locator('.startup-ifplugd-actions-facts').count(),0);
  const facts=await stock.locator('.startup-ifplugd-actions-facts').innerText();
  assert.match(facts,/Run program\s+\/etc\/ifplugd\/ifplugd\.action/);
  assert.match(facts,/State\s+The shipped ifplugd\.action script/);
  assert.match(facts,/Evaluation\s+Complete for the default run program/);
  await stock.getByText('Runs /etc/ifplugd/ifplugd.action <interface> up as root.',{exact:true}).waitFor();
  const up=await stock.locator('.startup-ifplugd-actions-up tbody tr').allInnerTexts();
  assert.equal(up.length,3);
  assert.match(up[0],/^1\s+\/etc\/ifplugd\/action\.d\/10-vpn\s+Custom\s+\/etc\/ifplugd\/action\.d\/10-vpn <interface> up as root$/);
  assert.match(up[1],/^2\s+\/etc\/ifplugd\/action\.d\/50-notify\s+Custom/);
  assert.match(up[2],/^3\s+\/etc\/ifplugd\/action\.d\/ifupdown\s+Shipped\s+\/etc\/ifplugd\/action\.d\/ifupdown <interface> up as root\s+then \/sbin\/ifup <interface> as root$/);
  const down=await stock.locator('.startup-ifplugd-actions-down tbody tr').allInnerTexts();
  assert.match(down[0],/ifupdown\s+Shipped[\s\S]*then \/sbin\/ifdown <interface> as root/);assert.match(down[2],/10-vpn/);
  const skipped=await stock.locator('.startup-ifplugd-actions-skipped').first().innerText();
  assert.match(skipped,/<img src=x onerror=window\.__ifpActInjected=true>: skipped, name is outside the run-parts form/);
  assert.match(skipped,/off: skipped, not executable/);assert.match(skipped,/sub: skipped, a directory/);
  await stock.locator('.startup-ifplugd-actions-gaps summary').click();
  assert.match(await stock.locator('.startup-ifplugd-actions-gaps').innerText(),/^Coverage gaps \(1\)\s+Default program only \(ARGS can name another -r program/);
  const custom=cards.nth(1);
  await custom.getByRole('heading',{name:'ifplugd action programs',exact:true}).waitFor();
  assert.match(await custom.locator('.startup-ifplugd-actions-facts').innerText(),/State\s+A changed or custom program[\s\S]*Evaluation\s+Incomplete/);
  await custom.locator('.startup-ifplugd-actions-gaps summary').click();
  assert.match(await custom.locator('.startup-ifplugd-actions-gaps').innerText(),/Blocking: Custom run program not modelled \/etc\/ifplugd\/ifplugd\.action SHA-256 d{64}/);
  assert.equal(await custom.locator('table').count(),0);
  const fails=cards.nth(2);
  assert.match(await fails.locator('.startup-ifplugd-actions-facts').innerText(),/State\s+Cannot run: it is absent, a directory or not executable/);
  assert.equal(await fails.locator('h5').count(),0);
  const link=cards.nth(3);
  assert.match(await link.locator('.startup-ifplugd-actions-up tbody').innerText(),/1\s+\/etc\/ifplugd\/action\.d\/ifupdown\s+Not determined\s+The entry was not observed/);
  await link.locator('.startup-ifplugd-actions-gaps summary').click();
  const linkGaps=await link.locator('.startup-ifplugd-actions-gaps').innerText();
  assert.match(linkGaps,/Blocking: Symlink not followed \/etc\/ifplugd\/action\.d\/ifupdown/);assert.match(linkGaps,/Blocking: action\.d entry not observed/);
  const unknown=cards.nth(4);
  assert.match(await unknown.locator('.startup-ifplugd-actions-facts').innerText(),/State\s+Not determined \(see the coverage gaps\)\.[\s\S]*Incomplete/);
  await unknown.locator('.startup-ifplugd-actions-gaps summary').click();
  const unknownGaps=await unknown.locator('.startup-ifplugd-actions-gaps').innerText();
  assert.match(unknownGaps,/Blocking: Directory listing not complete in this receipt \/etc\/ifplugd\/action\.d/);
  assert.match(unknownGaps,/Blocking: File not recorded in this receipt \/etc\/ifplugd\/ifplugd\.action/);
  assert.match(unknownGaps,/Blocking: Run program not observed/);
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.evaluate(()=>window.__ifpActInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-ifplugd-actions-'+width);}
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
