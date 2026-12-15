const assert=require('assert/strict');
// Evaluated dhcpd execute() programs render as escaped rows with events, scopes, accounts, replacement and gaps; rejected configurations, older agents and unparsed files are explained.
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const prog=(program,extra)=>({program,path_search:false,truncated_at_nul:false,argv_literal:[program,'commit'],arguments:[{literal:true,value:'commit',expression:'"commit"'}],events:['commit'],scope:['subnet 10.5.5.0 netmask 255.255.255.224'],conditions:[],run_as:['dhcpd'],runs_as_root_at_startup:false,replaced_in_same_scope:false,replaced_events:[],may_be_replaced_by:[],line:12,runs_only_if_config_accepted:false,...extra});
 const programs=[prog('/usr/local/sbin/boot-hook',{events:['startup','config_test','scope_evaluation'],scope:[],run_as:['root','dhcpd'],runs_as_root_at_startup:true,line:7,argv_literal:['/usr/local/sbin/boot-hook']}),
  prog('<img src=x onerror=window.__dhInjected=true>',{argv_literal:null,arguments:[{literal:false,value:null,expression:'binary-to-ascii(10, 8, ".", leased-address)'}],conditions:['if exists host-name'],may_be_replaced_by:[{scope:['host printer'],line:30,events:['commit'],conditional:false}],line:14}),
  prog('notify',{path_search:true,events:['release','expiry'],replaced_in_same_scope:true,replaced_events:['release','expiry'],line:20})];
 const view=extra=>({programs,root_programs:1,process_user:{user:'dhcpd',group:'dhcpd',source:'packaged_unit_default'},rejected_by_parser:false,config_errors:[],
  gaps:[{code:'process_user_unobserved',line:null,detail:'dhcpd command line not observed; the packaged unit runs -user dhcpd -group dhcpd.',blocking:false},{code:'include',line:40,detail:'/etc/dhcp/extra.conf',blocking:true}],
  not_modelled:[],redacted:true,config_path:'/etc/dhcp/dhcpd.conf',complete:false,origin:'not_assessed',authorizes_response:false,contract_version:1,...extra});
 const row=(path,extra)=>({path,mechanism:'dhcpd',mechanism_label:'ISC dhcpd configuration',kind:'regular',uid:0,gid:0,mode:420,sha256:'e'.repeat(64),change:'not_compared',jobs_state:'not_crontab',...extra});
 const respond=items=>({inspection_id:'dh-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'dh-digest',items,total:items.length,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/dhcp/dhcpd.conf'],
  catalog:[{id:'dhcpd',label:'ISC dhcpd configuration · execute() programs parsed',observed_files:1}],missing_roots:[],skipped:0,gaps:['dhcpd gap'],note:'Bounded stored metadata.'});
 let body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'parsed',dhcpd:view()})]);
 const handler=route=>route.fulfill({json:body});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 // Leave the page first: the same hash does not re-render.
 const open=async()=>{await page.goto(new URL('/#activity',page.url()).href);await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();};
 try{
  await open();
  await page.getByRole('heading',{name:'dhcpd execute() programs (3 configured · 1 run as root)',exact:true}).waitFor();
  const text=await page.locator('.startup-dhcpd-programs').innerText();
  assert.match(text,/\/usr\/local\/sbin\/boot-hook/);assert.match(text,/Every start · dhcpd -t · Each packet in this scope/);assert.match(text,/Global/);assert.match(text,/root, then dhcpd/);
  assert.match(text,/<img src=x onerror=window\.__dhInjected=true> binary-to-ascii\(10, 8, "\.", leased-address\)/);assert.match(text,/if exists host-name/);assert.match(text,/May be replaced by 1 later or inner on statement/);
  assert.match(text,/notify commit/);assert.match(text,/Replaced by a later on statement in the same scope · Found through PATH/);assert.match(text,/Lease release · Lease expiry/);
  await page.getByText('before dhcpd drops to dhcpd (assumed from the packaged unit)',{exact:false}).waitFor();
  await page.getByText('This list is incomplete (1 blocking gap) and is not a safety verdict.',{exact:false}).waitFor();
  await page.locator('.startup-dhcpd-gaps summary').click();
  const gaps=await page.locator('.startup-dhcpd-gaps').innerText();
  assert.match(gaps,/dhcpd account assumed \(packaged unit\)/);assert.match(gaps,/Blocking: Included file not observed line 40 \/etc\/dhcp\/extra\.conf/);
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.evaluate(()=>window.__dhInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-dhcpd-'+width);}
  await page.setViewportSize({width:1440,height:1000});
  await page.getByRole('link',{name:'Coverage',exact:true}).click();await page.getByText('ISC dhcpd configuration · execute() programs parsed',{exact:true}).waitFor();
  body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'parsed',dhcpd:view({rejected_by_parser:true,programs:[],root_programs:0,gaps:[{code:'nonliteral_program',line:3,blocking:true}],config_errors:[{file:'/etc/dhcp/dhcpd.conf',line:3,reason:'expecting_quoted_string',detail:'execute() program must be a quoted string'}]})}),
   row('/etc/dhcp/dhcpd6.conf',{mechanism:'dhcpd6',mechanism_label:'ISC dhcpd DHCPv6 configuration'})]);
  await open();
  await page.locator('.startup-dhcpd-refused').waitFor();await page.getByText('No execute() statements found in this file.',{exact:true}).waitFor();
  await page.locator('.startup-dhcpd-errors summary').click();assert.match(await page.locator('.startup-dhcpd-errors').innerText(),/expecting_quoted_string line 3/);
  await page.locator('.startup-dhcpd-gaps summary').click();
  assert.ok((await page.locator('.startup-dhcpd-gaps').innerText()).includes('Blocking: The execute() program must be a quoted string line 3'));
  await page.locator('.startup-dhcpd-command').getByText('was not reported by this agent version',{exact:false}).waitFor();
  // A reported defaults file: the command line, the account it sets, another configuration file and a test run.
  const cl=extra=>({unit:'isc-dhcp-server.service',unit_starts:true,reads_config:true,serves_packets:true,stop_reason:null,stop_detail:'',argv:['dhcpd','-user','dhcpd','-group','dhcpd','-f','-4','-pf','/run/dhcp-server/dhcpd.pid','-cf','/etc/dhcp/dhcpd.conf','eth0','-user','<b id=dhInj>root</b>'],config_path:'/etc/dhcp/dhcpd.conf',config_test:false,interfaces:['eth0'],chroot:null,variables:['INTERFACESv4'],ignored_variables:[],complete:true,not_modelled:[],gaps:[],source:'reported',contract_version:1,origin:'not_assessed',authorizes_response:false,...extra});
  const user={user:'<b id=dhInj>root</b>',group:'dhcpd',source:'packaged_unit_and_defaults',runs_only_if_accounts_exist:true};
  body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'parsed',dhcpd:view({process_user:user,gaps:[],command_line:cl(),reads_this_file:true})}),
   row('/etc/default/isc-dhcp-server',{mechanism:'dhcpd_defaults',mechanism_label:'ISC DHCP server defaults',dhcpd_defaults_state:'parsed'})]);
  await open();
  await page.getByText('dhcpd command line built by',{exact:false}).waitFor();
  assert.match(await page.locator('.startup-dhcpd-command').innerText(),/dhcpd command line built by isc-dhcp-server\.service from \/etc\/default\/isc-dhcp-server: dhcpd -user dhcpd .* -cf \/etc\/dhcp\/dhcpd\.conf eth0 -user <b id=dhInj>root<\/b>\. Unit drop-ins/);
  await page.getByText('before dhcpd drops to <b id=dhInj>root</b> (from the packaged unit and the defaults file; dhcpd stops if the account does not exist)',{exact:false}).waitFor();
  await page.getByText('dhcpd command-line defaults: variable names and the INTERFACESv4/INTERFACESv6 values were reported',{exact:false}).waitFor();
  assert.equal(await page.locator('#dhInj').count(),0);
  assert.equal(await page.locator('.startup-dhcpd-other-config, .startup-dhcpd-not-read, .startup-dhcpd-config-test').count(),0);
  body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'parsed',dhcpd:view({process_user:user,command_line:cl({config_path:'/etc/ltsp/dhcpd.conf',config_test:true,serves_packets:false}),reads_this_file:false,gaps:[{code:'config_path_differs',line:null,detail:'/etc/ltsp/dhcpd.conf',blocking:true}]})})]);
  await open();
  await page.locator('.startup-dhcpd-other-config').waitFor();
  assert.match(await page.locator('.startup-dhcpd-other-config').innerText(),/dhcpd reads \/etc\/ltsp\/dhcpd\.conf, not this file\./);
  assert.match(await page.locator('.startup-dhcpd-other-config').innerText(),/That file is not observed\. The programs below are from \/etc\/dhcp\/dhcpd\.conf and do not run/);
  await page.locator('.startup-dhcpd-config-test').waitFor();
  await page.locator('.startup-dhcpd-gaps summary').click();assert.match(await page.locator('.startup-dhcpd-gaps').innerText(),/Blocking: dhcpd reads another configuration file \/etc\/ltsp\/dhcpd\.conf/);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-dhcpd-command-'+width);}
  await page.setViewportSize({width:1440,height:1000});
  // The agent reduced /etc/ltsp/dhcpd.conf (#1593 increment 6): the dhcpd.conf notice points at that row, which shows what runs.
  const ltspCl=cl({config_path:'/etc/ltsp/dhcpd.conf'});
  body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'parsed',dhcpd:view({process_user:user,command_line:ltspCl,reads_this_file:false,evaluated_config:'/etc/ltsp/dhcpd.conf',gaps:[{code:'config_path_differs',line:null,detail:'/etc/ltsp/dhcpd.conf',blocking:true}]})}),
   row('/etc/ltsp/dhcpd.conf',{mechanism:'dhcpd_ltsp',mechanism_label:'ISC dhcpd LTSP configuration',dhcpd_state:'parsed',dhcpd:view({process_user:user,gaps:[],command_line:ltspCl,reads_this_file:true,evaluated_config:null,config_path:'/etc/ltsp/dhcpd.conf',programs:[prog('/usr/local/bin/ltsp-lease')],root_programs:0})})]);
  await open();
  // The previous response also showed this notice, so wait for the new sentence rather than the element.
  await page.locator('.startup-dhcpd-other-config').getByText('Its execute() programs are shown on the',{exact:false}).waitFor();
  assert.equal(await page.locator('.startup-dhcpd-other-config').count(),1);
  assert.match(await page.locator('.startup-dhcpd-other-config').innerText(),/dhcpd reads \/etc\/ltsp\/dhcpd\.conf, not this file\. Its execute\(\) programs are shown on the \/etc\/ltsp\/dhcpd\.conf row\. The programs below are from \/etc\/dhcp\/dhcpd\.conf/);
  await page.getByRole('heading',{name:'dhcpd execute() programs (1 configured · 0 run as root)',exact:true}).waitFor();
  assert.match(await page.locator('.startup-dhcpd-programs').last().innerText(),/\/usr\/local\/bin\/ltsp-lease commit/);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-dhcpd-ltsp-'+width);}
  await page.setViewportSize({width:1440,height:1000});
  body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'parsed',dhcpd:view({process_user:user,command_line:cl({reads_config:false,serves_packets:false,stop_reason:'version_or_help',stop_detail:'--version'}),reads_this_file:false})}),
   row('/etc/default/isc-dhcp-server',{mechanism:'dhcpd_defaults',mechanism_label:'ISC DHCP server defaults',dhcpd_defaults_state:'unparsed'})]);
  await open();
  await page.locator('.startup-dhcpd-not-read').waitFor();
  assert.match(await page.locator('.startup-dhcpd-not-read').innerText(),/a --version or help argument makes dhcpd exit \(--version\)\. No execute\(\) program below runs/);
  assert.equal(await page.locator('.startup-dhcpd-other-config').count(),0);
  await page.getByText('dhcpd command-line defaults: a line is not a plain NAME=value assignment',{exact:false}).waitFor();
  // A reported defaults file that does not evaluate to an argv says so instead of an empty "built by" sentence.
  body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'parsed',dhcpd:view({command_line:cl({argv:null,complete:false,gaps:[{code:'pathname_expansion',line:null,detail:'',blocking:true}]}),reads_this_file:true})})]);
  await open();
  await page.locator('.startup-dhcpd-command').getByText('could not be evaluated',{exact:false}).waitFor();
  assert.match(await page.locator('.startup-dhcpd-command').innerText(),/dhcpd command line: the one isc-dhcp-server\.service builds from \/etc\/default\/isc-dhcp-server could not be evaluated \(see the coverage gaps\), so the packaged unit's account is assumed\. Unit drop-ins/);
  assert.doesNotMatch(await page.locator('.startup-dhcpd-command').innerText(),/built by/);
  // Included files the agent read (#1593 increment 8): programs, errors and gaps from them name their file, and the include states are listed.
  body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'parsed',dhcpd:view({programs:[prog('/usr/local/sbin/included-hook',{file:'/etc/dhcp/dhcpd.d/<i id=dhIncl>leases</i>.conf',line:4})],root_programs:0,
   config_errors:[{file:'/etc/dhcp/dhcpd.d/broken.conf',line:2,reason:'include_file_not_found',detail:'/etc/dhcp/missing.conf'}],
   gaps:[{code:'include_cycle',file:'/etc/dhcp/dhcpd.d/loop.conf',line:1,detail:'/etc/dhcp/dhcpd.conf',blocking:true},{code:'include_relative_path',file:'/etc/dhcp/dhcpd.conf',line:9,detail:'local.conf',blocking:true}],
   includes:[{path:'/etc/dhcp/dhcpd.d/<i id=dhIncl>leases</i>.conf',state:'regular',followed:true},{path:'/etc/dhcp/missing.conf',state:'absent',followed:true},{path:'/etc/dhcp/link.conf',state:'unknown',followed:false}]})})]);
  await open();
  await page.getByRole('heading',{name:'dhcpd execute() programs (1 configured · 0 run as root)',exact:true}).waitFor();
  assert.match(await page.locator('.startup-dhcpd-programs').innerText(),/\/usr\/local\/sbin\/included-hook commit[\s\S]*\/etc\/dhcp\/dhcpd\.d\/<i id=dhIncl>leases<\/i>\.conf\s*4/);
  await page.locator('.startup-dhcpd-includes summary').click();
  const included=await page.locator('.startup-dhcpd-includes').innerText();
  assert.match(included,/Included files reported by the agent \(3\)/);assert.match(included,/\/etc\/dhcp\/missing\.conf does not exist · evaluated/);
  assert.match(included,/\/etc\/dhcp\/link\.conf not read \(symlink, changed while read or over the agent budget\) · not reached by an include dhcpd reads here/);
  await page.locator('.startup-dhcpd-errors summary').click();assert.match(await page.locator('.startup-dhcpd-errors').innerText(),/include_file_not_found \/etc\/dhcp\/dhcpd\.d\/broken\.conf:2 \/etc\/dhcp\/missing\.conf/);
  await page.locator('.startup-dhcpd-gaps summary').click();const inclGaps=await page.locator('.startup-dhcpd-gaps').innerText();
  assert.match(inclGaps,/Blocking: Include cycle or nesting deeper than 8 \/etc\/dhcp\/dhcpd\.d\/loop\.conf:1 \/etc\/dhcp\/dhcpd\.conf/);
  assert.match(inclGaps,/Blocking: Relative include target \(working directory not modelled\) line 9 local\.conf/);
  assert.equal(await page.locator('#dhIncl').count(),0);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-dhcpd-includes-'+width);}
  await page.setViewportSize({width:1440,height:1000});
  body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'not_reported'})]);await open();
  await page.getByText('dhcpd execute() programs: not reported by this agent version.',{exact:false}).waitFor();
  body=respond([row('/etc/dhcp/dhcpd.conf',{dhcpd_state:'unparsed'})]);await open();
  await page.getByText('dhcpd execute() programs: the file was over 256 KiB, was not UTF-8 or contained NUL bytes',{exact:false}).waitFor();
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
