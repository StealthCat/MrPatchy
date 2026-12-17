const assert=require('assert/strict');
// autofs master-map entries render as escaped rows with blocking gaps; older agents and refused master maps are explained.
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const gap=(code,detail,extra)=>({code,detail,blocking:true,...extra});
 const autofs={nsswitch:{state:'reported',sources:['files','sss']},complete:false,origin:'not_assessed',authorizes_response:false,contract_version:1,
  programs:[],
  entries:[{mount_point:'/net',type:'hosts',format:null,map:null,resolved:'hosts',path:null},
   {mount_point:'/prog',type:'program',format:null,map:'/usr/lib/autofs/prog',resolved:'unknown',path:null},
   {mount_point:'/misc',type:null,format:null,map:'auto.misc',resolved:'unknown',path:null},
   {mount_point:'/<img src=x onerror=window.__autofsInjected=true>',type:null,format:null,map:'<b>evil</b>',resolved:'refused',path:null}],
  gaps:[gap('map_paths_not_observed','The agent never looks up map paths.'),gap('stat_not_observed','A map path was not stat-ed in this capture.',{path:'/etc/auto.misc',mount_point:'/misc'})],
  selection:{master_map_name:null,effective_name:'auto.master',source:'default',environment_path:'/etc/default/autofs',family:'debian',candidates:[],complete:true,reads_auto_master:true,
   sources:[{path:'/etc/autofs.conf',state:'reported'},{path:'/etc/default/autofs',state:'absent'},{path:'/etc/sysconfig/autofs',state:'not_in_scope'}]}};
 // #1375 increment 10: provenance from agent dpkg evidence. Stock ucf templates, an edited master map (custom), escaped paths.
 autofs.provenance={state:'evaluated',complete:true,safety:'not_assessed',authorizes_response:false,records:{},
  files:[{path:'/etc/autofs.conf',role:'autofs_conf',file_provenance:'unverifiable',file_basis:'maintainer_script_template'},
   {path:'/etc/auto.master',role:'master_map',file_provenance:'custom',file_basis:'no_owning_package'}],
  selection:{source:'autofs.conf',decided_by:'/etc/autofs.conf',file_provenance:'unverifiable',reads_auto_master:true},
  entries:[],review:{required:true,files:['/etc/autofs.conf','/etc/auto.master'],entries:['/prog','/<img src=x onerror=window.__autofsInjected=true>']},
  gaps:[{code:'ucf_managed_path',detail:'autofs postinst installs this path through <b>ucf</b>.',path:'/etc/auto.master'}]};
 const custom={...autofs,entries:[],selection:{...autofs.selection,master_map_name:'<i>auto.custom</i>',effective_name:'<i>auto.custom</i>',source:'autofs.conf',candidates:['<i>auto.custom</i>'],reads_auto_master:false}};
 custom.provenance={state:'not_reported',records:{},files:[],selection:null,entries:[],review:{required:false,files:[],entries:[]},complete:false,safety:'not_assessed',authorizes_response:false,
  gaps:[{code:'provenance_not_reported',detail:'The agent did not report package-database evidence for autofs files.'}]};
 const undetermined={...autofs,entries:autofs.entries.slice(0,1),gaps:[...autofs.gaps,gap('autofs_conf_not_observed','/etc/autofs.conf was not observed.')],selection:{...autofs.selection,master_map_name:null,effective_name:null,source:'undetermined',complete:false,reads_auto_master:null,
   sources:[{path:'/etc/autofs.conf',state:'not_reported'},{path:'/etc/default/autofs',state:'not_followed'},{path:'/etc/sysconfig/autofs',state:'absent'}]}};
 const row=(path,extra)=>({path,mechanism:'autofs',mechanism_label:'autofs master map',kind:'regular',uid:0,gid:0,mode:420,sha256:'d'.repeat(64),change:'not_compared',jobs_state:'not_crontab',...extra});
 const handler=route=>route.fulfill({json:{inspection_id:'autofs-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'autofs-digest',
  items:[row('/etc/auto.master',{autofs_state:'resolved',autofs}),row('/etc/auto.master.older',{autofs_state:'not_reported'}),row('/etc/auto.master.binary',{autofs_state:'binary'}),row('/etc/auto.master.custom',{autofs_state:'resolved',autofs:custom}),row('/etc/auto.master.undetermined',{autofs_state:'resolved',autofs:undetermined})],
  total:5,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/auto.master'],catalog:[{id:'autofs',label:'autofs master map · 4 master-map entries · map paths not looked up',observed_files:1}],missing_roots:[],skipped:0,gaps:['autofs gap'],note:'Bounded stored metadata.'}});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'autofs master-map entries (4 · 0 confirmed program maps)',exact:true}).waitFor();
  await page.getByText('incomplete (2 blocking gaps) and is not a safety verdict',{exact:false}).first().waitFor();
  await page.getByRole('heading',{name:'autofs master-map entries (1 · 0 confirmed program maps)',exact:true}).waitFor();
  await page.getByText('incomplete (3 blocking gaps) and is not a safety verdict',{exact:false}).waitFor();
  await page.getByText('The agent never looks up the map paths named here',{exact:false}).first().waitFor();
  await page.getByText(/Automount lookup order · files → sss/).first().waitFor();
  const text=await page.locator('.startup-autofs-maps').first().innerText();
  assert.match(text,/Built-in hosts map/);assert.match(text,/program:\/usr\/lib\/autofs\/prog/);assert.match(text,/Unknown/);assert.match(text,/auto\.misc/);
  assert.doesNotMatch(text,/Program map/);assert.doesNotMatch(text,/\troot/);
  assert.match(text,/Refused \(not executable\)/);assert.match(text,/<img src=x onerror/);assert.match(text,/<b>evil<\/b>/);
  const selections=page.locator('.startup-autofs-selection');
  assert.match(await selections.nth(0).innerText(),/Master map: auto\.master \(the default; neither file sets one\), so the entries below are effective\..*\/etc\/autofs\.conf reduced lines reported; \/etc\/default\/autofs absent; \/etc\/sysconfig\/autofs not in this inventory/s);
  assert.match(await selections.nth(1).innerText(),/Master map: <i>auto\.custom<\/i> \(set in autofs\.conf\)\. That map is not captured, so \/etc\/auto\.master is not read and no entries are listed\./);
  assert.match(await selections.nth(2).innerText(),/Master map selection: undetermined\. The entries below are from \/etc\/auto\.master, the assumed default.*not reported by this agent version; \/etc\/default\/autofs symlink, not followed/s);
  assert.equal(await page.locator('#content i').filter({hasText:'auto.custom'}).count(),0);
  const prov=page.locator('.startup-autofs-provenance');
  await prov.first().waitFor();
  const ptext=await prov.nth(0).innerText();
  assert.match(ptext,/Package provenance · review required\n/);assert.match(ptext,/not a safety verdict and never authorizes a response/);
  assert.match(ptext,/The master map was chosen in \/etc\/autofs\.conf \(Package template, not verified\)\./);
  assert.match(ptext,/\/etc\/autofs\.conf\tselection settings\tPackage template, not verified/);
  assert.match(ptext,/\/etc\/auto\.master\tmaster map\tCustom: no installed package owns this file/);
  assert.match(ptext,/Mount points defined in a file to review: \/prog, \/<img src=x onerror=window\.__autofsInjected=true>\./);
  assert.match(ptext,/autofs postinst installs this path through <b>ucf<\/b>\./);
  assert.match(await prov.nth(1).innerText(),/Package provenance: not reported\. This agent version or host did not report dpkg evidence for autofs files/);
  assert.equal(await prov.count(),3);  // the undetermined fixture spreads the evaluated provenance
  await page.locator('.startup-autofs-gaps summary').first().click();
  await page.getByText('A map path was not stat-ed in this capture.',{exact:false}).first().waitFor();
  await page.getByText('autofs master-map entries: not reported by this agent version.',{exact:false}).waitFor();
  await page.getByText('The master map was binary (NUL bytes), so no maps are shown.',{exact:false}).waitFor();
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.locator('#content b').filter({hasText:'evil'}).count(),0);assert.equal(await page.evaluate(()=>window.__autofsInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-autofs-'+width);}
  await page.getByRole('link',{name:'Coverage',exact:true}).click();await page.getByText('autofs master map · 4 master-map entries · map paths not looked up',{exact:true}).waitFor();
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
