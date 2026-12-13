const assert=require('assert/strict');
// Parsed request-key rules render as escaped rows; lookup-wide aborts, skipped drop-ins, older-agent and unreadable files are explained.
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const rule=(line,extra)=>({line,op:'create',type:'user',description:'*',callout_info:'*',pipe:false,command:'/usr/sbin/handler %k %d %c',command_truncated:false,redacted:false,kernel_upcall:true,requester_controlled:['callout_info','description'],fails_when_selected:null,code_runs:'on_matching_request',...extra});
 const report=(rules,extra)=>({parsed:true,rules,aborts:[],universal_abort_line:null,last_byte_dropped:false,truncated:false,redacted:false,lookups:{universal_aborts:[],complete:true},...extra});
 const prov=(extra)=>({state:'evaluated',provenance:'unverifiable',basis:'package_db_digest_match',verification:'unauthenticated',gaps:[],complete:true,safety:'not_assessed',authorizes_response:false,...extra});
 const conf=report([rule(2),rule(3,{type:'<img src=x onerror=window.__rkInjected=true>',pipe:true,command:'/usr/bin/pipe --password=[REDACTED]',redacted:true,command_truncated:true,requester_controlled:['stdin_callout_info']}),
  rule(4,{op:'negate',kernel_upcall:false,code_runs:'never',requester_controlled:[]}),rule(5,{command:'handler %d',fails_when_selected:'program_without_slash',code_runs:'fails_when_selected',requester_controlled:['description']}),
  rule(7,{shadowed_by:'/etc/request-key.d/zz-very-long-drop-in-name-for-narrow-screens.conf:1'})],
  {aborts:[{line:6,reason:'syntax_error',scope:['create','logon'],universal:false}],last_byte_dropped:true,read_position:3,
   provenance:prov({provenance:'modified',basis:'package_db_digest_differs',gaps:[{code:'x',detail:'<b>gap</b> from the record'},{code:'x',detail:'<b>gap</b> from the record'}]}),
   lookups:{universal_aborts:[],complete:true,read_order:['/etc/request-key.d/zz-very-long-drop-in-name-for-narrow-screens.conf','/etc/request-key.d/a.conf','/etc/request-key.conf'],read_order_complete:true}});
 const partial=report([rule(1)],{read_position:null,provenance:prov({state:'query_failed',provenance:'unknown',basis:null,verification:null,complete:false,gaps:[{code:'query_failed',detail:'dpkg-query evidence for request-key files was not collected.'}]}),lookups:{universal_aborts:[],complete:true,read_order:['/etc/request-key.d/d.conf','/etc/request-key.d/e.conf','/etc/request-key.conf'],read_order_complete:false}});
 const aborting=report([rule(1)],{provenance:prov({backend:'rpm',provenance:'custom',basis:'no_owning_package',verification:'none',complete:false,gaps:[{code:'diverted',detail:'The path is diverted.',path:'/etc/request-key.d/<i>z</i>.conf'}]}),aborts:[{line:2,reason:'syntax_error',scope:['create'],universal:true}],universal_abort_line:2,lookups:{universal_aborts:['/etc/request-key.d/a.conf:2'],complete:false}});
 const row=(path,mechanism,extra)=>({path,mechanism,mechanism_label:mechanism==='request_key'?'keyutils request-key configuration':'keyutils request-key drop-ins',kind:'regular',uid:0,gid:0,mode:420,sha256:'e'.repeat(64),change:'not_compared',jobs_state:'not_crontab',...extra});
 const handler=route=>route.fulfill({json:{inspection_id:'rk-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'rk-digest',
  items:[row('/etc/request-key.conf','request_key',{request_key_state:'parsed',request_key:conf}),row('/etc/request-key.d/a.conf','request_key_d',{request_key_state:'parsed',request_key:aborting}),
   row('/etc/request-key.d/b.conf','request_key_d',{request_key_state:'not_reported'}),row('/etc/request-key.d/notes.txt','request_key_d',{request_key_state:'skipped_name'}),
   row('/etc/request-key.d/c.conf','request_key_d',{request_key_state:'parsed',request_key:{...report([]),parsed:false,provenance:prov({state:'not_reported',provenance:'unknown',basis:null,verification:null,complete:false,gaps:[]})}}),
   row('/etc/request-key.d/d.conf','request_key_d',{request_key_state:'parsed',request_key:partial})],
  total:6,more:false,cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/request-key.conf','/etc/request-key.d'],
  catalog:[{id:'request_key',label:'keyutils request-key configuration · 5 parsed rules',observed_files:1},{id:'request_key_d',label:'keyutils request-key drop-ins · 1 parsed rule · every lookup aborts · not reported by this agent version',observed_files:4}],missing_roots:[],skipped:0,gaps:['request-key gap'],note:'Bounded stored metadata.'}});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  await page.getByRole('heading',{name:'request-key rules (5)',exact:true}).waitFor();
  const text=await page.locator('.startup-request-key-rules').first().innerText();
  assert.match(text,/\/usr\/sbin\/handler %k %d %c/);assert.match(text,/Requester controls %c callout information, %d description/);assert.match(text,/As root on a matching request/);
  assert.match(text,/<img src=x onerror=window\.__rkInjected=true>/);assert.match(text,/\| \/usr\/bin\/pipe --password=\[REDACTED\]/);
  assert.match(text,/Piped: reads callout information on standard input and returns the payload · Requester controls callout information on standard input · Credentials redacted · Truncated/);
  assert.match(text,/Never: the kernel upcall uses the create operation/);assert.match(text,/Fails when selected: Program has no slash; request-key crashes/);
  assert.match(text,/Never: \/etc\/request-key\.d\/zz-very-long-drop-in-name-for-narrow-screens\.conf:1 has the same patterns and is read first/);
  const order=await page.locator('.startup-request-key-order:not(.startup-request-key-order-partial)').innerText();
  assert.match(order,/^Read 3 of 3: \/etc\/request-key\.d\/zz-very-long-drop-in-name-for-narrow-screens\.conf → \/etc\/request-key\.d\/a\.conf → \/etc\/request-key\.conf\. When two rules match a request equally well, the one read first wins\.$/);
  assert.equal(await page.locator('.startup-request-key-order').count(),2);
  // An incomplete inventory shows only the observed relative order, never "Read N of M" (#1632 review).
  const observed=await page.locator('.startup-request-key-order-partial').innerText();
  assert.match(observed,/^Observed order of the captured files: \/etc\/request-key\.d\/d\.conf → \/etc\/request-key\.d\/e\.conf → \/etc\/request-key\.conf\. This inventory is incomplete, so other drop-ins may be read before or between them and read positions are not shown\./);
  assert.doesNotMatch(observed,/Read \d+ of/);
  await page.getByText('This agent version did not report the readdir() order of the drop-ins, so only rules within this file are compared for ties.',{exact:false}).waitFor();
  await page.getByText('Line 6: ends before the program · lookups matching create logon',{exact:true}).waitFor();
  await page.getByText('The final line has no newline, so request-key drops its last character, as shown',{exact:false}).waitFor();
  const notice=await page.locator('.startup-request-key-aborts').innerText();
  assert.match(notice,/Every kernel key lookup aborts/);assert.match(notice,/\/etc\/request-key\.d\/a\.conf:2/);
  const second=await page.locator('.startup-request-key-rules').nth(1).innerText();assert.match(second,/Not reached: every lookup aborts/);
  await page.getByText('Line 2: ends before the program · every kernel lookup',{exact:true}).waitFor();
  await page.getByText('Another request-key file was not parsed, so lookups that abort there are not shown',{exact:false}).waitFor();
  await page.getByText('request-key rules: not reported by this agent version.',{exact:false}).waitFor();
  await page.getByText('request-key skips this entry: only names ending in .conf that do not start with a dot are read.',{exact:true}).waitFor();
  await page.getByText('The file was over 64 KiB, was not UTF-8 or contained NUL bytes, so no rules are shown',{exact:false}).waitFor();
  // Package provenance from dpkg evidence (#1632 increment 7): class, basis, strength, gaps and state, escaped.
  const cards=page.locator('article.startup-file');
  const card=path=>cards.filter({has:page.getByRole('heading',{name:path,exact:true})});
  const confProv=await card('/etc/request-key.conf').locator('.startup-request-key-provenance').innerText();
  assert.match(confProv,/^Package provenance · Modified: differs from the packaged file\n/);
  assert.match(confProv,/Its md5 differs from the conffile digest in the target's own package database\. Verification: unauthenticated package database\. This describes where the file came from, not whether its rules are safe, and it never authorizes a response\./);
  assert.equal(await card('/etc/request-key.conf').locator('.startup-request-key-provenance-gaps li').count(),1);
  assert.match(confProv,/<b>gap<\/b> from the record/);
  assert.match(await card('/etc/request-key.conf').innerText(),/Origin: Modified: differs from the packaged file/);
  const custom=await card('/etc/request-key.d/a.conf').locator('.startup-request-key-provenance').innerText();
  assert.match(custom,/Package provenance · Custom: no installed package owns this file/);
  assert.match(custom,/RPM reports no package that owns this path\. Verification: none\. The package evidence for the request-key files is incomplete\./);
  assert.match(custom,/The path is diverted\. \/etc\/request-key\.d\/<i>z<\/i>\.conf/);
  const failed=await card('/etc/request-key.d/d.conf').locator('.startup-request-key-provenance').innerText();
  assert.match(failed,/Package provenance: not collected, because dpkg-query failed on the host\./);
  assert.match(await card('/etc/request-key.d/d.conf').innerText(),/Origin: not assessed/);
  const unparsed=await card('/etc/request-key.d/c.conf').locator('.startup-request-key-provenance').innerText();
  assert.match(unparsed,/Package provenance: not reported\./);
  assert.equal(await card('/etc/request-key.d/b.conf').locator('.startup-request-key-provenance').count(),0);
  assert.match(await card('/etc/request-key.d/b.conf').innerText(),/Origin: not assessed/);
  assert.equal(await page.locator('#content b, #content i').count(),0);
  assert.equal(await page.locator('#content img[src=x]').count(),0);assert.equal(await page.evaluate(()=>window.__rkInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-request-key-'+width);}
  await page.getByRole('link',{name:'Coverage',exact:true}).click();await page.getByText('keyutils request-key configuration · 5 parsed rules',{exact:true}).waitFor();
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
