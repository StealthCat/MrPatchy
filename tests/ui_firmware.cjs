const assert=require('node:assert/strict');
module.exports=async page=>{
 const id=await page.evaluate(async()=>(await(await fetch('/api/hosts')).json())[0].id);
 const path='**/api/hosts/*/firmware/inventory';
 const release={version:'2.0',issues:['CVE-2026-12345','VENDOR-123'],battery_threshold:45,size_bytes:4096,notes:'Safer wake-up.',update_message:'Connect AC power.',remote:'lvfs',urgency:'high',flags:['trusted-metadata'],checksums:['a'.repeat(128)]};
 const device={device_id:'child',parent_id:'board',parent_state:'resolved',composite_group:1,requirements:['require-ac','install-all-releases'],plugin:'uefi_capsule',name:'<img src=x>',version:'1.0',flags:[],guids:[],available_releases:[release],status:'update_available',releases:[{version:'9.99'}]};
 let calls=0;
 const handler=route=>{
  assert.equal(route.request().method(),'GET');
  calls++;
  return route.fulfill({json:{observed_at:1800000000,advisories:{complete:false,disclaimer:'Limited coverage.',devices:[{name:'UEFI',version:'1.0',coverage:'published',references:[{id:'CVE-2026-32145',state:'exposed_fix_blocked',fixed_in:'2.0',remote:'lvfs'}]}]},catalogs:[{id:'lvfs',kind:'download',metadata_status:'stale',metadata_age_seconds:691200,signing:'jcat',trust:'review_required',automatic_reports:false,automatic_security_reports:true,approval_required:true},{id:'older',kind:'local',metadata_status:'disabled'}],runtime:{version:1,daemon:'2.1.6',runtime:'2.1.5',compile:'2.1.4',plugins:{uefi_capsule:['ready'],test:['disabled','test-only']}},context:{version:1,id:'ubuntu',version_id:'26.04',architecture:'x86_64',environment:'container',service:'inactive'},operation_checks:{version:1,operations:{enumerate:'ok',discover:'ok'}},collection:calls===1?{}:{reason:'fwupdmgr is not installed'},classification:{devices:calls===1?[device,{...device,device_id:'board',parent_id:null,name:'Main board',status:'pending_activation',staged_version:'2.1',update_state:'needs-reboot',available_releases:[]}]:[]}}});
 };
 await page.route(path,handler);
 try{
  await page.goto(new URL('/#servers/'+id+'/overview',page.url()).href);
  await page.locator('.server-workbench-heading summary').click();
  assert.equal(calls,0);
  await page.locator('#server-firmware').click();
  const body=page.locator('#modal-body');
  const bios='**/api/hosts/*/firmware/bios';
  let biosReads=0;
  await page.route(bios,route=>{
   assert.equal(route.request().method(),'GET');
   biosReads++;
   return route.fulfill({json:{status:'reported',reboot_pending:true,summary:{disclaimer:'Reported only.'},settings:[
    {id:'<img src=x>',type:'integer',current:0,min:0,max:12,step:1,read_only:true,reasons:[]},
    {id:'AdminPassword',sensitive:true,type:'string',reasons:['sensitive']}] }});
  });
  try{
   await body.getByText('BIOS and UEFI settings',{exact:true}).click();
   assert.equal(biosReads,0);
   await body.getByText('Read BIOS settings',{exact:true}).click();
   await body.getByText('<img src=x> · 0',{exact:true}).click();
   assert.equal(biosReads,1);
   assert.equal(await body.locator('img').count(),0);
   assert.match(await body.innerText(),/Reboot pending · Yes[\s\S]*Range · 0 to 12[\s\S]*AdminPassword · Withheld/);
  }finally{await page.unroute(bios);}
  const hsi='**/api/hosts/*/firmware/security';
  const requests=[];
  await page.route(hsi,route=>{
   requests.push(route.request().method());
   return route.fulfill({json:{hsi:'HSI:1!',fwupd_version:'2.0.1',observed_at:1800000000,
    exceptions:[],baseline:{approved_by:'<img src=x>',approved_at:1799999999,reason:'Reviewed'},
    history:[{action:'comparison',at:1799999999,status:'drifted',actor:'Admin',reason:'<img src=x>',
     current_baseline:false,hsi:{before:'HSI:2',after:'HSI:1!'},total_changes:1,
     counts:{regressed:1,coverage_lost:0,improved:0},changes:[{id:'Old',kind:'regressed',before:'passed',after:'failed'}]}],
    review:'a'.repeat(64),reviewed_at:1800000000,comparison:{status:'drifted',requires_review:true,
     changes:[{appstream_id:'Example',kind:'regressed',before:{status:'passed'},after:{status:'failed'}}]},
    summary:{counts:{failed:1},disclaimer:'Measurements only.'},attributes:[
     {name:'<img src=x>',appstream_id:'org.fwupd.hsi.Example',status:'failed',result:'not-enabled',rule_version:'2.0'}]}});
  });
  try{
   await body.getByText('Host security',{exact:true}).click();
   assert.deepEqual(requests,[]);
   await body.getByRole('button',{name:'Read security attributes',exact:true}).click();
   await body.getByText('<img src=x> · failed').click();
   assert.match(await body.innerText(),/HSI:1![\s\S]*1 failed[\s\S]*Rule version · 2.0/);
   assert.deepEqual(requests,['GET']);
   await body.getByText('Example · regressed').click();
   assert.equal(await body.locator('.hsi-comparison img').count(),0);
   await body.getByText('Comparison history · 1').click();
   await body.locator('.hsi-history details summary').click();
   assert.match(await body.innerText(),/Earlier baseline · Admin · <img src=x>/);
   await body.getByText('Record comparison',{exact:true}).click();
   await body.getByLabel('Comparison note').fill('Check drift');
   const recordPath=hsi+'/comparisons';
   await page.route(recordPath,route=>{
    assert.equal(route.request().method(),'POST');
    assert.equal(route.request().postDataJSON().reason,'Check drift');
    return route.fulfill({json:{recorded:true,authorizes_change:false}});
   });
   try{
    await body.getByText('Save comparison',{exact:true}).click();
    await body.getByText(/Comparison recorded/).waitFor();
   }finally{await page.unroute(recordPath);}
   await body.getByRole('button',{name:'Read security attributes',exact:true}).click();
   await body.getByText('Security exceptions · 0').click();
   await body.getByLabel('Days until expiry').fill('12');
   await body.locator('[data-hsi-exception] input[name=reason]').fill('Waiting for vendor');
   const exceptionPath=hsi+'/exceptions';
   await page.route(exceptionPath,route=>{
    assert.equal(route.request().method(),'POST');
    assert.deepEqual(route.request().postDataJSON(),{action:'request',attribute:'org.fwupd.hsi.Example',
     days:12,reason:'Waiting for vendor',review:'a'.repeat(64),reviewed_at:1800000000});
    return route.fulfill({json:{saved:true,authorizes_change:false}});
   });
   try{
    await body.getByText('Request exception',{exact:true}).click();
    await body.getByText(/Exception review saved/).waitFor();
   }finally{await page.unroute(exceptionPath);}
   await body.getByRole('button',{name:'Read security attributes',exact:true}).click();
   await body.getByText('Replace baseline',{exact:true}).click();
   await body.getByLabel('Reason for approval').fill('Reviewed change');
   const path=hsi+'/baseline';
   await page.route(path,route=>{
    const r=route.request();
    assert.equal(r.method(),'PUT');
    assert.deepEqual(r.postDataJSON(),{review:'a'.repeat(64),reviewed_at:1800000000,reason:'Reviewed change'});
    return route.fulfill({json:{saved:true,authorizes_change:false}});
   });
   try{
    await body.getByRole('button',{name:'Confirm replacement'}).click();
    await body.getByText(/Baseline saved/).waitFor();
   }finally{await page.unroute(path);}
  }finally{await page.unroute(hsi);}
  await body.getByText('Catalog age at collection').click();
  assert.match(await body.innerText(),/lvfs · download · stale · 192 h/);
  assert.match(await body.innerText(),/Signature format · jcat · Review required/);
  assert.match(await body.innerText(),/Approval required · on/);
  assert.match(await body.innerText(),/Automatic reports · off · Automatic security reports · on/);
  assert.match(await body.innerText(),/Automatic reports · unknown · Automatic security reports · unknown/);
  await body.getByText('Operation checks at collection').click();
  assert.match(await body.innerText(),/Cached updates · Listing received/);
  assert.match(await body.innerText(),/ubuntu 26.04 · x86_64 · Container/);
  assert.match(await body.innerText(),/fwupd service before collection · inactive/);
  assert.match(await body.innerText(),/Device plugins · uefi_capsule/);
  assert.match(await body.innerText(),/fwupd daemon · 2.1.6/);
  await body.getByText('Reported plugins (2)').click();
  await body.getByLabel('Filter plugins').fill('DISABLED');
  assert.match(await body.innerText(),/1 of 2 plugins/);
  assert.equal(await body.locator('[data-plugin-list] li:visible').count(),1);
  await body.getByLabel('Filter plugins').fill('');
  assert.equal(await body.locator('[data-plugin-list] li:visible').count(),2);
  assert.equal(calls,1);
  await body.getByText('Firmware advisories · Partial assessment').click();
  await body.getByText('UEFI · Published references (1)').click();
  assert.match(await body.innerText(),/CVE-2026-32145 · Fix blocked[\s\S]*Fixed in 2.0/);
  await body.getByText('Release details').click();
  assert.match(await body.innerText(),/2\.0 · lvfs · high urgency/);
  assert.doesNotMatch(await body.innerText(),/9\.99/);
  assert.match(await body.innerText(),/Safer wake-up/);
  assert.match(await body.innerText(),/Connect AC power/);
  assert.equal(await body.getByRole('link',{name:'CVE-2026-12345'}).getAttribute('href'),'https://nvd.nist.gov/vuln/detail/CVE-2026-12345');
  assert.match(await body.innerText(),/Reboot required to activate/);
  assert.match(await body.innerText(),/Pending activation/);
  assert.match(await body.innerText(),/Staged version · 2.1/);
  assert.match(await body.innerText(),/Minimum battery · 45%/);
  assert.match(await body.innerText(),/Install every intermediate release/);
  await body.locator('article').filter({hasText:'2.0 · lvfs'}).getByText('Device details').click();
  assert.match(await body.innerText(),/Parent · Main board/);
  assert.match(await body.innerText(),/Related components/);
  assert.equal(await body.locator('img').count(),0);
  for(const width of [1440,768,320]){
   await page.setViewportSize({width,height:740});
   const overflow=await body.evaluate(el=>[el.clientWidth,el.scrollWidth,...[...el.querySelectorAll('*')].filter(x=>x.scrollWidth>x.clientWidth+1&&x.clientWidth).map(x=>x.tagName+'.'+x.className)]);
   assert(overflow[1]<=overflow[0]+1,JSON.stringify([width,overflow]));
  }
  await page.keyboard.press('Escape');
  await page.locator('.server-command summary').click();
  await page.locator('#server-firmware').click();
  await body.getByText(/fwupdmgr is not installed/).waitFor();
  assert.equal(await body.locator('article').count(),0);
  const pi='**/api/hosts/*/firmware/rpi-eeprom',piReads=[];
  await page.route(pi,route=>{
   piReads.push(route.request().method());
   return route.fulfill({json:{observed_at:1800000000,model:'Raspberry Pi 5 <img src=x>',
    classification:{status:'pending_reboot',release_requires_review:true,
     detail:{release:'latest',current_epoch:1705327657,latest_epoch:1726077525}},
    bootloader_version:{version:'1234567',build:'release'},auto_update_service:{enabled:'enabled',active:'inactive'}}});
  });
  try{
   await body.getByText('Raspberry Pi boot EEPROM',{exact:true}).click();
   assert.deepEqual(piReads,[]);
   await body.getByText('Check EEPROM',{exact:true}).click();
   await body.getByText('Staged update awaits reboot').waitFor();
   assert.match(await body.innerText(),/Review this release stream[\s\S]*1234567[\s\S]*enabled · inactive/);
   assert.deepEqual(piReads,['GET']);
   assert.equal(await body.locator('img').count(),0);
   assert(await body.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  }finally{await page.unroute(pi);}
  await page.keyboard.press('Escape');
  assert.equal(calls,2);
  await page.goto(new URL('/#servers',page.url()).href);
  const listing=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/firmware/inventory');
  await page.locator('#fleet-firmware').click();
  // The fleet can contain several uncollected servers. Exercise the same
  // server as the live inventory and history checks throughout the test.
  const target=(await (await listing).json()).items.find(item=>item.host_id===id);
  assert.ok(target);
  const serverRow=body.locator('#firmware-rows article').filter({has:page.getByText(target.name,{exact:true})});
  await serverRow.getByText(/not collected/).waitFor();
  assert(await serverRow.getByText('View saved').isDisabled());
  await body.getByRole('button',{name:'Manage policies'}).click();
  const rulesButton=name=>body.getByRole('button',{name,exact:true});
  const readRules=async()=>await (await page.request.get(new URL('/api/firmware/policies',page.url()).href)).json();
  assert.equal((await readRules()).layers.length,0);
  await page.setViewportSize({width:320,height:850});
  await rulesButton('Add rule').click();
  await body.locator('[name=server]').selectOption('fleet');
  await body.locator('[name=min_version]').fill('1.2');
  await body.locator('[name=reboot_rule]').selectOption('manual');
  await body.locator('[name=note]').fill('<img src=x> review');
  assert(await body.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  await rulesButton('Review changes').click();
  assert.equal((await readRules()).layers.length,0);
  assert.equal(await body.locator('img').count(),0);
  await rulesButton('Back').click();
  assert.equal(await body.locator('[name=min_version]').inputValue(),'1.2');
  await rulesButton('Review changes').click();
  await rulesButton('Save rule').click();
  await body.getByText('Rule saved.',{exact:true}).waitFor();
  assert(await body.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  assert.deepEqual((await readRules()).layers[0].policy,{min_version:'1.2',reboot_rule:'manual'});
  await rulesButton('Edit rule').click();
  await body.locator('.policy-limits summary').click();
  await body.locator('[name=channelMode]').selectOption('list');
  await rulesButton('Review changes').click();
  await body.getByText(/Enter 1 to 64 channels/).waitFor();
  await body.locator('[name=channels]').fill(Array.from({length:65},(_,i)=>'channel-'+i).join('\n'));
  await rulesButton('Review changes').click();
  await body.getByText(/Enter 1 to 64 channels/).waitFor();
  await body.locator('[name=channels]').fill('stable\n<vendor>\nstable');
  assert(await body.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
  await body.locator('[name=exclusion]').selectOption('yes');
  await body.locator('[name=defer]').fill('2020-01-01T12:00');
  await rulesButton('Review changes').click();
  await body.getByText(/Choose a future UTC deferral/).waitFor();
  const defer=Math.floor((await readRules()).as_of)+3600;
  await body.locator('[name=defer]').fill(new Date(defer*1000).toISOString().slice(0,19));
  await body.locator('[name=reason]').fill('Waiting for <vendor>');
  await rulesButton('Review changes').click();
  await body.getByText(/Enter a future UTC expiry/).waitFor();
  const until=Math.floor((await readRules()).as_of)+86400;
  await body.locator('[name=expires]').fill(new Date(until*1000).toISOString().slice(0,19));
  await rulesButton('Review changes').click();
  await body.getByText('Waiting for <vendor>',{exact:true}).waitFor();
  await body.getByText('<vendor> · stable',{exact:true}).waitFor();
  assert.equal(await body.locator('vendor').count(),0);
  await rulesButton('Back').click();
  assert.equal(await body.locator('[name=channels]').inputValue(),'<vendor>\nstable');
  await rulesButton('Review changes').click();
  await rulesButton('Save rule').click();
  await body.getByText('Rule saved.',{exact:true}).waitFor();
  assert.deepEqual((await readRules()).layers[0].policy.exception,{expires_at:until,reason:'Waiting for <vendor>'});
  await rulesButton('Edit rule').click();
  const limits=(await readRules()).layers[0].policy;
  assert.deepEqual(limits.approved_channels,['<vendor>','stable']);
  assert.equal(limits.deferred_until,defer);
  assert.equal(limits.excluded,true);
  await body.locator('[name=exclusion]').selectOption('');
  await body.locator('[name=channelMode]').selectOption('');
  await body.locator('[name=defer]').fill('');
  await body.locator('[name=reason]').fill('');
  await body.locator('[name=expires]').fill('');
  await rulesButton('Review changes').click();
  await rulesButton('Save rule').click();
  await body.getByText('Rule saved.',{exact:true}).waitFor();
  assert.deepEqual((await readRules()).layers[0].policy,{min_version:'1.2',reboot_rule:'manual'});
  await rulesButton('Edit rule').click();
  await body.locator('[name=pin_version]').fill('1.0');
  await rulesButton('Review changes').click();
  await rulesButton('Save rule').click();
  await body.getByText(/Check the version pin/).waitFor();
  await rulesButton('Back').click();
  await body.locator('[name=pin_version]').fill('2.0');
  await rulesButton('Review changes').click();
  const stale=route=>route.fulfill({status:409,json:{detail:'changed'}});
  await page.route('**/api/firmware/policies',stale);
  try{
   await rulesButton('Save rule').click();
   await rulesButton('Reload rules').waitFor();
   assert(await rulesButton('Save rule').isDisabled());
  }finally{await page.unroute('**/api/firmware/policies',stale);}
  await rulesButton('Reload rules').click();
  await rulesButton('Add rule').click();
  await body.locator('[name=server]').selectOption('0');
  await body.locator('[name=deviceClass]').fill('UEFI_Capsule');
  await body.locator('[name=pin_version]').fill('2.0');
  await rulesButton('Review changes').click();
  await rulesButton('Save rule').click();
  await body.getByText('Rule saved.',{exact:true}).waitFor();
  const rules=(await readRules()).layers;
  assert.equal(rules.length,2);
  assert.equal(rules[1].scope,'host_device_class');
  assert.equal(rules[1].device_class,'uefi_capsule');
  assert.equal(rules[0].note,'<img src=x> review');
  await rulesButton('Edit rule').last().click();
  await body.locator('[name=pin_version]').fill('2.1');
  await rulesButton('Review changes').click();
  await rulesButton('Save rule').click();
  await body.getByText('Rule saved.',{exact:true}).waitFor();
  assert.equal((await readRules()).layers[1].policy.pin_version,'2.1');
  const ended={expires_at:100,reason:'Window closed'};
  let cleanup;
  const expiredRoute=route=>{
   if(route.request().method()==='PUT'){
    cleanup=route.request().postDataJSON();
    return route.fulfill({status:409,json:{detail:'Stale policy'}});
   }
   return route.fulfill({json:{as_of:101,revision:'earlier',policy_valid:true,orphaned:[],servers:{},layers:[
    {...rules[0],policy:{min_version:'1.2',exception:ended}},
    {...rules[1],policy:{exception:ended}}
   ]}});
  };
  await page.route('**/api/firmware/policies',expiredRoute);
  try{
   await rulesButton('Back to fleet firmware').click();
   await rulesButton('Manage policies').click();
   await rulesButton('Review expired exceptions').click();
   assert.match(await body.innerText(),/Remove entire rule/);
   assert.match(await body.innerText(),/Remove exception only/);
   await rulesButton('Back').click();
   assert.equal(cleanup,undefined);
   await rulesButton('Review expired exceptions').click();
   await rulesButton('Remove expired exceptions').click();
   await rulesButton('Reload rules').waitFor();
   assert.equal(cleanup.expected_revision,'earlier');
   assert.equal(cleanup.layers.length,1);
   assert.deepEqual(cleanup.layers[0].policy,{min_version:'1.2'});
   assert(await rulesButton('Remove expired exceptions').isDisabled());
   await rulesButton('Reload rules').click();
   await rulesButton('Review expired exceptions').waitFor();
  }finally{await page.unroute('**/api/firmware/policies',expiredRoute);}
  const guarded=route=>route.fulfill({json:{policy_valid:true,orphaned:[],servers:{},layers:[
   {...rules[0],policy:{...rules[0].policy,unattended:{enabled:true}}}
  ]}});
  await page.route('**/api/firmware/policies',guarded);
  try{
   await rulesButton('Back to fleet firmware').click();
   await rulesButton('Manage policies').click();
   await body.getByText(/Review existing unattended permissions/).waitFor();
   assert(await rulesButton('Add rule').isDisabled());
   assert.equal(await body.locator('[data-edit],[data-remove]').count(),0);
  }finally{await page.unroute('**/api/firmware/policies',guarded);}
  await rulesButton('Back to fleet firmware').click();
  await rulesButton('Manage policies').click();
  for(const remaining of [1,0]){
   await rulesButton('Remove rule').last().click();
   await rulesButton('Confirm removal').click();
   await body.getByText('Rule removed.',{exact:true}).waitFor();
   assert.equal((await readRules()).layers.length,remaining);
  }
  await page.setViewportSize({width:1440,height:1000});
  await rulesButton('Back to fleet firmware').click();
  await body.getByText('Check policy on this page',{exact:true}).click();
  const assessment=body.locator('#firmware-assessment');
  await assessment.getByText(/servers assessed on this page/).waitFor();
  assert.match(await assessment.innerText(),/stale unknown/);
  const exportPage=assessment.getByRole('button',{name:'Download page as JSON'});
  const [file]=await Promise.all([page.waitForEvent('download'),exportPage.click()]);
  assert.match(file.suggestedFilename(),/^mrpatchy-firmware-offset-0-\d+\.json$/);
  const exported=JSON.parse(await require('node:fs/promises').readFile(await file.path(),'utf8'));
  assert.equal(exported.format,'mrpatchy.firmware-compliance-page.v1');
  assert.equal(exported.authorizes_firmware_operation,false);
  assert.ok(exported.host_counts.stale_unknown>0);
  assert.ok(exported.items.some(item=>item.host_id===id));
  const policyPath='**/api/firmware/compliance?*';
  const changed=route=>route.fulfill({json:{...exported,page_revision:'changed'}});
  await page.route(policyPath,changed);
  try{
   await exportPage.click();
   await assessment.getByText(/evidence changed/).waitFor();
  }finally{await page.unroute(policyPath,changed);}
  await body.getByText('Check entire fleet',{exact:true}).click();
  await assessment.getByText(/servers assessed across the fleet/).waitFor();
  const exportFleet=assessment.getByRole('button',{name:'Download fleet as JSON'});
  const [whole]=await Promise.all([page.waitForEvent('download'),exportFleet.click()]);
  assert.match(whole.suggestedFilename(),/^mrpatchy-firmware-fleet-\d+\.json$/);
  const fleetData=JSON.parse(await require('node:fs/promises').readFile(await whole.path(),'utf8'));
  assert.equal(fleetData.format,'mrpatchy.firmware-compliance-fleet.v1');
  assert.equal(fleetData.authorizes_firmware_operation,false);
  assert.equal(fleetData.items.length,fleetData.coverage.expected);
  const allPath='**/api/firmware/compliance/fleet';
  const staleFleet=route=>route.fulfill({json:{...fleetData,fleet_revision:'different'}});
  await page.route(allPath,staleFleet);
  try{
   await exportFleet.click();
   await assessment.getByText(/evidence changed/).waitFor();
  }finally{await page.unroute(allPath,staleFleet);}
  assert.equal(calls,2);
  const changes=[],schedule='**/api/hosts/*/firmware/daily';
  await page.route(schedule,route=>{
   const data=route.request().postDataJSON();
   assert.match(data.scope,/^[a-f0-9]{64}$/);
   changes.push([route.request().method(),data.enabled]);
   return route.fulfill({json:{enabled:data.enabled}});
  });
  try{
   await serverRow.getByText('Enable daily collection').click();
   await serverRow.getByText('Disable daily collection').click();
   await serverRow.getByText('Enable daily collection').waitFor();
   assert.deepEqual(changes,[['PUT',true],['PUT',false]]);
   assert.equal(calls,2);
  }finally{await page.unroute(schedule);}
  const reads=[],historyRoute='**/api/hosts/*/firmware/history*';
  const entry={id:3,attempted:1800000000,collected:1800000001,outcome:'ok',summary:{devices:1,statuses:{},missing_since_previous:0,changes:{version_changed:1}}};
  await page.route(historyRoute,route=>{
   const detail=route.request().url().endsWith('?observation_id=3');
   if(new URL(route.request().url()).searchParams.get('search')==='NIC & board'){
    assert.equal(route.request().method(),'GET');
    return route.fulfill({json:{limit:10,without_evidence:1,items:[{...entry,matches:[{device_id:'NIC',name:'<img>',before:'1.0',version:'1.2',status:'update_available'}]}]}});
   }
   reads.push([route.request().method(),detail]);
   return route.fulfill({json:detail?{...entry,evidence:{observed_at:1800000001,missing_since_previous:['<img>'],comparison:{observed_at:1799999900,changes:[{device_id:'child',kind:'version_changed',before:'<img>',after:'1.0'}]},collection:{},classification:{devices:[{...device,status:'blocked_requirements',flags:['locked'],available_releases:[]}]}}}:
    {limit:10,items:[{id:4,attempted:1800001000,outcome:'transport_failed',summary:{}},entry]}});
  });
  try{
   await serverRow.getByText('History',{exact:true}).click();
   await body.getByText(/No device list saved/).waitFor();
   assert.match(await body.innerText(),/1 version change\b/);
   await body.getByLabel('Device name, ID, vendor or version').fill('NIC & board');
   await body.getByText('Search observations').click();
   await body.getByText(/1.0 → 1.2/).waitFor();
   assert.equal(await body.locator('img').count(),0);
   await body.getByText('View observation').click();
   await body.getByText(/Historical attempt/).waitFor();
   await body.getByText('Blocked by requirements').waitFor();
   await body.getByText(/Device locked/).waitFor();
   await body.getByText(/Changes since/).click();
   assert.match(await body.innerText(),/<img> → 1.0/);
   assert.match(await body.innerText(),/Catalog freshness is unverified/);
   await body.getByText(/Missing since previous observation/).click();
   assert.match(await body.innerText(),/<img>/);
   assert.equal(await body.locator('img').count(),0);
   await body.getByText('Back to firmware history').click();
   await body.getByText(/1.0 → 1.2/).waitFor();
   await body.getByText('Clear search').click();
   await body.getByText(/No device list saved/).waitFor();
   await body.getByText('Back to fleet firmware').click();
   await serverRow.getByText(/not collected/).waitFor();
   assert.deepEqual(reads,[['GET',false],['GET',true],['GET',false]]);
   assert.equal(calls,2);
  }finally{await page.unroute(historyRoute);}
  const methods=[];
  const snapshot='**/api/hosts/*/firmware/snapshot';
  await page.route(snapshot,route=>{
   methods.push(route.request().method());
   if(methods.length===2)return route.fulfill({json:{stale:false,attempted:1800000000,outcome:'ok',
    policy_review:{token:'a'.repeat(64),classes:['nvme'],assignments:[{eligible:false},{eligible:true}]},
    evidence:{observed_at:1800000000,collection:{},classification:{devices:[
     {...device,device_id:'first',name:'a'.repeat(190),available_releases:[]},device]}}}});
   return route.fulfill({json:{stale:true,attempted:1800000000,outcome:'transport_failed',
    evidence:{observed_at:1700000000,collection:{},classification:{devices:[device]}}}});
  });
  try{
   await serverRow.getByText('Collect',{exact:true}).click();
   await body.getByText(/Stale or unavailable/).waitFor();
   assert.match(await body.innerText(),/transport failed/);
   assert.match(await body.innerText(),/Operation checks unavailable/);
   await body.getByText('Back to fleet firmware').click();
   await serverRow.getByText(/not collected/).waitFor();
   assert.deepEqual(methods,['POST']);
   const preview='**/api/firmware/policies/preview?*';
   await page.route(preview,route=>{
    const params=new URL(route.request().url()).searchParams;
    assert.equal(route.request().method(),'GET');
    assert.equal(params.get('device_index'),'1');
    assert.equal(params.get('device_class'),'nvme');
    assert.equal(params.has('installed_version'),false);
    assert.equal(params.get('saved_review'),'a'.repeat(64));
    return route.fulfill({json:{assessment:{category:'noncompliant',installed_version:'1.0',reasons:['below_minimum']},
     effective:{min_version:'2.0'},layers_applied:[{layer:'class:nvme'}],conflicts:[]}});
   });
   try{
    await serverRow.getByText('Collect',{exact:true}).click();
    const review=body.locator('.firmware-policy-review');
    await review.locator('summary').click();
    await review.locator('[name=device_index]').selectOption('1');
    await review.locator('[name=device_class]').selectOption('nvme');
    await review.getByText('Check version').click();
    await review.getByText('Does not meet policy').waitFor();
    assert.match(await review.innerText(),/Minimum 2.0[\s\S]*class:nvme/);
    assert.equal(await body.locator('img').count(),0);
    assert(await body.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
    const assignPath='**/api/hosts/*/firmware/device-class';
    let write;
    await page.route(assignPath,route=>{
     write=route.request().postDataJSON();
     return route.fulfill({json:{policy_review:{token:'b'.repeat(64),classes:['nvme'],assignments:[{eligible:false},{eligible:true,device_class:'nvme'}]}}});
    });
    try{
     await review.getByText('Use class in reports').click();
     await review.getByText('Cancel',{exact:true}).click();
     assert.equal(write,undefined);
     await review.getByText('Use class in reports').click();
     await review.getByText('Confirm class change').click();
     await review.getByText('Class saved for reports.').waitFor();
     assert.deepEqual(write,{device_index:1,device_class:'nvme',saved_review:'a'.repeat(64)});
     await review.getByText('Saved class · nvme').waitFor();
    }finally{await page.unroute(assignPath);}
    await review.locator('[name=device_index]').selectOption('0');
    assert.equal(await review.locator('[role=status]').innerText(),'');
   }finally{await page.unroute(preview);}
   await page.keyboard.press('Escape');
  }finally{await page.unroute(snapshot);}
 }finally{
  await page.unroute(path,handler);
  await page.setViewportSize({width:1440,height:1000});
  await page.goto(new URL('/#activity',page.url()).href);
 }
};
