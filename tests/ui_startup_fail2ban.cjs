const assert=require('assert/strict');
// fail2ban jails render target-controlled jail, filter, action, option, file and gap text as escaped text, never as markup.
module.exports=async(page,capture)=>{
 const host=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const payload='<img src=x onerror=window.__f2bInjected=true>';
 const tab={complete:false,reader_ok:true,starting_jails:1,withheld_keys:2,loaded_files:['/etc/fail2ban/jail.conf','/etc/fail2ban/jail.d/<b>evil</b>.local'],
  process:'alternate',server:{state:'configured',files:['/etc/fail2ban/fail2ban.conf'],settings:{socket:payload,dbmaxmatches:10}},
  provenance:{complete:false,total:1,review:[{path:payload,file_provenance:'custom',file_basis:'unowned',used_by:[payload],users_total:2}]},
  jails:[{jail:'sshd<script>window.__f2bInjected=true</script>',enabled:true,status:'starts',config_error:null,filter:{resolved:true,patterns:4,ignored:1,journal:true,name:'sshd<i>f</i>',files:['/etc/fail2ban/filter.d/<u>sshd</u>.conf']},
   actions:[{name:'iptables-multiport',kind:'command',resolution:{complete:true,commands:{actionban:payload},example:'Sample '+payload,families:{inet6:{actionban:'IPv6 '+payload}},flags:{actionstart_on_demand:true},runtime_tags:{actionban:['ip','<img src=x>']}},options:{port:payload,'"><svg onload=window.__f2bInjected=true>':'ssh'},files:['/etc/fail2ban/action.d/iptables-multiport.conf']},
    {name:'<em>notify</em>',kind:'python',options:{},path:'/etc/fail2ban/action.d/<s>notify</s>.py'}]},
   {jail:'apache',enabled:false,status:'not_started',config_error:null,filter:null,actions:[]}],
  gaps:[{code:'value_redacted',blocking:false,detail:'<marquee>x</marquee>'},{code:'<blink>custom_gap</blink>',blocking:true}]};
 const row={path:'/etc/fail2ban/jail.local',mechanism:'fail2ban_jail',mechanism_label:'fail2ban jails',kind:'regular',uid:0,gid:0,mode:420,sha256:'d'.repeat(64),change:'not_compared',jobs_state:'not_crontab',fail2ban_state:'parsed',package_origin:{provenance:"modified"},fail2ban:tab};
 const handler=route=>route.fulfill({json:{inspection_id:'f2b-receipt',created:Date.now()/1000,state:'collected',baseline_state:'not_compared',digest:'f2b-digest',items:[row],total:1,more:false,
  cron:{files:0,jobs:0,unparsed:0,truncated:false,not_reported:0},scope:['/etc/fail2ban/jail.local'],catalog:[],missing_roots:[],skipped:0,gaps:[],note:'Bounded stored metadata.'}});
 await page.route('**/api/hosts/*/security/startup-inventory?*',handler);
 try{
  await page.goto(new URL('/#servers/'+host+'/startup/files',page.url()).href);await page.locator('#startup-file-items').waitFor();
  const table=page.locator('table.startup-fail2ban-jails');await table.waitFor();
  await page.getByText('Alternate directory observed',{exact:false}).waitFor();
  await page.locator('.startup-fail2ban-server summary').click();
  assert.ok((await page.locator('.startup-fail2ban-server').innerText()).includes(payload));
  assert.ok((await table.innerText()).includes('4 failure patterns'));
  const review=page.locator('.startup-fail2ban-origins');
  await review.locator('summary').click();
  assert.ok((await review.innerText()).includes('Used by '+payload+' and 1 more'));
  assert.ok((await page.locator('#startup-file-items').innerText()).includes('Modified: differs from the packaged file'));
  await page.locator('.startup-action-templates > summary').click();
  assert.equal(await page.locator('.startup-action-templates pre').first().innerText(),payload);
  await page.getByText('IPv6 templates',{exact:true}).click();
  assert.equal(await page.locator('.startup-action-templates pre').nth(1).innerText(),'IPv6 '+payload);
  assert.ok((await table.innerText()).includes('Runtime tags · ip, <img src=x>'));
  await page.getByText('Example with a synthetic ticket',{exact:true}).click();
  assert.ok((await table.innerText()).includes('Sample '+payload));
  const text=await table.innerText();
  assert.ok(text.includes('port='+payload),text);
  assert.ok(text.includes('"><svg onload=window.__f2bInjected=true>=ssh'),text);
  assert.ok(text.includes('sshd<script>window.__f2bInjected=true</script>'),text);
  assert.ok(text.includes('sshd<i>f</i>')&&text.includes('<u>sshd</u>.conf')&&text.includes('<em>notify</em>')&&text.includes('<s>notify</s>.py'),text);
  const help=await page.locator('#startup-file-items').innerText();assert.ok(help.includes('jail.d/<b>evil</b>.local'),help);
  await page.locator('details.startup-fail2ban-gaps summary').click();
  const gaps=await page.locator('details.startup-fail2ban-gaps').innerText();assert.ok(gaps.includes('<marquee>x</marquee>')&&gaps.includes('<blink>custom'),gaps);
  for(const tag of ['img','svg','script','b','i','u','em','s','marquee','blink'])assert.equal(await page.locator('#startup-file-items '+tag).count(),0,tag);
  assert.equal(await page.evaluate(()=>window.__f2bInjected),undefined);
  for(const width of [320,768,1440]){await page.setViewportSize({width,height:1000});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await capture('startup-fail2ban-'+width);}
 }finally{await page.unroute('**/api/hosts/*/security/startup-inventory?*',handler);await page.setViewportSize({width:1440,height:1000});await page.goto(new URL('/#activity',page.url()).href);}
};
