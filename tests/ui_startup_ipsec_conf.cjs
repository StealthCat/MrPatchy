const assert=require('assert/strict');
// #1624 increment 9: evaluated legacy ipsec.conf updown commands render as escaped rows with the local end, ignored
// connections, an unresolved local end with both ends' commands, the configuration rejection and gaps; other parsed
// files, older agents and unparsed files are explained.
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const none={command:null,source:null,file:null,line:null,firewall:false,conflict:false};
 const cmd=(connection,command,extra)=>({connection,auto:'start',side:'left',side_reason:'left_local',command,argv:command?['/bin/sh','-c','2>&1 '+command]:null,program:null,shell_metacharacters:[],source:'leftupdown',uid:0,
  file:'/etc/ipsec.conf',line:13,connection_ignored:false,ignored_reason:null,runs:Boolean(command),ends:{left:{...none,command,source:'leftupdown',file:'/etc/ipsec.conf',line:13},right:none},...extra});
 const commands=[cmd('site','/usr/local/bin/up.sh --password [REDACTED] ; logger $PLUTO_VERB',{shell_metacharacters:['$',';']}),
  cmd('<img src=x onerror=window.__ipsecInjected=true>','ipsec _updown iptables',{auto:'add',source:'leftfirewall',line:20}),
  cmd('both','/bin/true',{connection_ignored:true,ignored_reason:'firewall_and_updown',runs:false,line:25}),
  cmd('remote',null,{auto:'route',side:null,side_reason:'local_addresses_not_observed',source:null,file:null,line:null,
   ends:{left:none,right:{...none,command:'/usr/local/sbin/<b>right</b>.sh',source:'rightupdown',file:'/etc/ipsec.d/site.conf',line:4}}})];
 const gaps=[{code:'ipsec_implementation_not_observed',blocking:true,detail:'Libreswan reads /etc/ipsec.conf too.'},{code:'charon_uid_assumed',blocking:false,detail:'charon is assumed to run as root.'},
  {code:'local_end_unresolved',blocking:true,connection:'remote',reason:'local_addresses_not_observed'},{code:'file_not_observed',blocking:true,file:'/var/lib/strongswan/ipsec.conf.inc'}];
 const view={host:{implementation:'starter',uid:0,limited:true,addresses_observed:true},commands,root_commands:[0,1],omitted_commands:0,files:['/etc/ipsec.conf','/etc/ipsec.d/site.conf'],config_path:'/etc/ipsec.conf',config_rejected:null,config_complete:false,complete:false,
  gaps,notes:[],origin:'not_assessed',authorizes_response:false,contract_version:1};
 const row=(path,extra)=>({path,mechanism:'ipsec_d',mechanism_label:'Legacy IPsec ipsec.d configuration and credentials',kind:'regular',uid:0,gid:0,mode:420,sha256:'e'.repeat(64),change:'not_compared',jobs_state:'not_crontab',...extra});
 const body={inspection_id:'ipsec-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'ipsec-digest',total:4,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/ipsec.conf','/etc/ipsec.d'],
  catalog:[{id:'ipsec_d',label:'Legacy IPsec ipsec.d configuration and credentials · 1 parsed file · not reported by this agent version',observed_files:3}],missing_roots:[],skipped:0,gaps:['ipsec gap'],note:'Bounded stored metadata.',
  items:[row('/etc/ipsec.conf',{mechanism:'ipsec_conf',mechanism_label:'Legacy IPsec ipsec.conf configuration',ipsec_conf_state:'parsed',ipsec_conf_statements:9,ipsec_conf:view}),
   row('/etc/ipsec.d/old.conf',{ipsec_conf_state:'not_reported'}),row('/etc/ipsec.d/site.conf',{ipsec_conf_state:'parsed',ipsec_conf_statements:5}),row('/etc/ipsec.d/zz.conf',{ipsec_conf_state:'unparsed'})]};
 const handler=route=>route.fulfill({json:body});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  assert.ok((await page.locator('.startup-ipsec-host').first().innerText()).includes('charon effective UID 0'));
  await page.getByRole('heading',{name:'ipsec.conf updown commands (4 loaded connections · 2 run as root)',exact:true}).waitFor();
  const text=await page.locator('.startup-ipsec-commands').innerText();
  assert.match(text,/\/usr\/local\/bin\/up\.sh --password \[REDACTED\] ; logger \$PLUTO_VERB\s+\(left end, leftupdown\)/);assert.match(text,/Shell syntax: \$ ;/);
  assert.match(text,/Yes, as root, if strongSwan starter reads this file and the updown plugin loads/);
  assert.match(text,/<img src=x onerror=window\.__ipsecInjected=true>\s+auto=add/);assert.match(text,/ipsec _updown iptables\s+\(left end, leftfirewall\)/);
  assert.match(text,/No: starter ignores this connection \(it sets both a firewall and an updown command on one end\)/);
  assert.match(text,/Local end not resolved; charon runs the local end's command:\s+left: no command\s+right:\s+\/usr\/local\/sbin\/<b>right<\/b>\.sh\s+\(rightupdown · \/etc\/ipsec\.d\/site\.conf:4\)/);
  assert.match(text,/Unknown: the local end is not resolved/);assert.match(text,/\/etc\/ipsec\.conf:13/);
  await page.getByText('Evaluated from 2 files starting at /etc/ipsec.conf.',{exact:false}).waitFor();
  await page.getByText('This list is incomplete (3 blocking gaps) and is not a safety verdict.',{exact:false}).waitFor();
  await page.locator('.startup-ipsec-gaps summary').click();
  const listed=await page.locator('.startup-ipsec-gaps').innerText();
  assert.match(listed,/Blocking: IPsec implementation not observed Libreswan reads \/etc\/ipsec\.conf too\./);assert.match(listed,/charon account assumed/);
  assert.match(listed,/Blocking: Local end not resolved conn remote/);assert.match(listed,/Blocking: Included file not observed \/var\/lib\/strongswan\/ipsec\.conf\.inc/);
  await page.getByText('ipsec.conf statements: 5 parsed.',{exact:false}).waitFor();
  await page.getByText('ipsec.conf statements: not reported by this agent version.',{exact:false}).waitFor();
  await page.getByText('ipsec.conf statements: the file was over 1 MiB, was not UTF-8 or contained NUL bytes',{exact:false}).waitFor();
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.locator('.startup-ipsec-commands b').count(),0);
  assert.equal(await page.evaluate(()=>window.__ipsecInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-ipsec-conf-'+width);}
  await page.setViewportSize({width:1440,height:1000});
  // #1624 increment 10: the starter charon's updown plugin decision from strongswan.conf (charon settings only).
  assert.match(await page.locator('.startup-ipsec-plugin').innerText(),/Not assessed: this agent version does not report strongswan\.conf\./);
  const loaded={state:'loaded',reason:'plugin_load_true',mode:'modular',config_path:'/etc/strongswan.conf',files:['/etc/strongswan.conf','/etc/strongswan.d/charon/updown.conf'],
   load_modular:{setting:'charon.load_modular',value:'yes',file:'/etc/strongswan.conf',line:2},plugin_load:{setting:'charon.plugins.updown.load',value:'yes',file:'/etc/strongswan.d/charon/updown.conf',line:2}};
  body.items=[row('/etc/ipsec.conf',{mechanism:'ipsec_conf',ipsec_conf_state:'parsed',ipsec_conf_statements:9,ipsec_conf:{...view,updown_plugin:loaded,commands:commands.map(c=>({...c,plugin_loaded:true}))}})];
  await page.reload();await page.locator('.startup-ipsec-plugin').waitFor();
  let plugin=await page.locator('.startup-ipsec-plugin').innerText();
  assert.match(plugin,/updown plugin \(starter's charon, charon settings only\): Loaded: charon\.plugins\.updown\.load is true\./);
  assert.match(plugin,/charon\.plugins\.updown\.load = yes \(\/etc\/strongswan\.d\/charon\/updown\.conf:2\)/);assert.match(plugin,/Evaluated from \/etc\/strongswan\.conf and 2 files\./);
  let rows=await page.locator('.startup-ipsec-commands').innerText();
  assert.match(rows,/Yes, as root, if strongSwan starter reads this file/);assert.doesNotMatch(rows,/and the updown plugin loads/);
  const off={...loaded,state:'not_loaded',reason:'plugin_load_false',plugin_load:{...loaded.plugin_load,value:'<i>no</i>'}};
  body.items=[row('/etc/ipsec.conf',{mechanism:'ipsec_conf',ipsec_conf_state:'parsed',ipsec_conf_statements:9,ipsec_conf:{...view,updown_plugin:off,root_commands:[],
   commands:commands.map(c=>({...c,runs:false,plugin_loaded:false})),gaps:[...gaps,{code:'strongswan_conf_value_redacted',blocking:true,file:'/etc/strongswan.conf',line:3,setting:'load'}]}})];
  await page.reload();await page.locator('.startup-ipsec-plugin').waitFor();
  await page.getByRole('heading',{name:'ipsec.conf updown commands (4 loaded connections · 0 run as root)',exact:true}).waitFor();
  plugin=await page.locator('.startup-ipsec-plugin').innerText();
  assert.match(plugin,/Not loaded: charon\.plugins\.updown\.load is false, so no command below runs\./);assert.match(plugin,/= <i>no<\/i>/);
  assert.equal(await page.locator('.startup-ipsec-plugin i').count(),0);
  rows=await page.locator('.startup-ipsec-commands').innerText();
  assert.equal((rows.match(/No: the updown plugin is not loaded/g)||[]).length,3);assert.doesNotMatch(rows,/Unknown: the local end is not resolved/);assert.match(rows,/No: starter ignores this connection/);
  await page.locator('.startup-ipsec-gaps summary').click();assert.match(await page.locator('.startup-ipsec-gaps').innerText(),/Blocking: Deciding load value redacted \/etc\/strongswan\.conf:3/);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);}
  await page.setViewportSize({width:1440,height:1000});
  // A configuration starter rejects loads no connection.
  body.items=[row('/etc/ipsec.conf',{mechanism:'ipsec_conf',ipsec_conf_state:'parsed',ipsec_conf_statements:3,ipsec_conf:{...view,commands:[],root_commands:[],
   config_rejected:{code:'also_missing',file:'/etc/ipsec.conf',line:7,connection:'a',section:'gone'},gaps:[{code:'config_rejected',blocking:true,reason:'also_missing',file:'/etc/ipsec.conf',line:7,connection:'a',section:'gone'}]}})];
  await page.reload();await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'ipsec.conf updown commands (0 loaded connections · 0 run as root)',exact:true}).waitFor();
  await page.getByText('starter rejects this configuration (also_missing at /etc/ipsec.conf:7), so it loads no connection.',{exact:false}).waitFor();
  await page.getByText('No connection is loaded with auto=add, route or start in the evaluated files.',{exact:true}).waitFor();
  await page.getByRole('link',{name:'Coverage',exact:true}).click();await page.getByText('Legacy IPsec ipsec.d configuration and credentials · 1 parsed file · not reported by this agent version',{exact:true}).waitFor();
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
