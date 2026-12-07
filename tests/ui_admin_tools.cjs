const assert=require('assert/strict');
// Administrator features that previously had API endpoints only (#1684): each panel loads,
// saves through the existing endpoint with its revision, and reports refusals in place.
module.exports=async(page,capture)=>{
 const url=path=>new URL(path,page.url()).href;
 const csrf=async()=>(await (await page.request.get(url('/api/session'))).json()).csrf;
 const host=await page.evaluate(async()=>{let list=await(await fetch('/api/hosts')).json();if(list.length)return list[0].id;const session=await(await fetch('/api/session')).json();return(await(await fetch('/api/hosts',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':session.csrf},body:JSON.stringify({name:'admin-tools-host',address:'192.0.2.44'})})).json()).id;});

 // Saved fleet queries on the Servers page: create, run, edit, stale edit, delete.
 await page.goto(url('/#servers'));
 const queries=page.locator('#saved-fleet-queries');
 await queries.getByRole('heading',{name:'Saved queries'}).waitFor();
 await queries.getByRole('button',{name:'+ New saved query'}).click();
 const queryForm=page.locator('#fleet-query-form');
 await queryForm.locator('[name=name]').fill('UI overdue openssl');
 await queryForm.locator('[name=package]').fill('openssl');
 await queryForm.locator('[name=overdue_only]').check();
 await queryForm.getByRole('button',{name:'Create saved query'}).click();
 const row=queries.locator('tr',{hasText:'UI overdue openssl'});
 await row.waitFor();
 assert.match(await row.textContent(),/package contains “openssl” · overdue updates/);
 let stored=(await (await page.request.get(url('/api/fleet/queries'))).json()).find(q=>q.name==='UI overdue openssl');
 assert.deepEqual(stored.filter,{os:'',package:'openssl',state:'',enabled:null,updates_only:false,overdue_only:true});
 await row.getByRole('button',{name:'Run'}).click();
 await page.locator('#fleet-query-results').filter({hasText:'matching servers'}).waitFor();
 if(capture)await capture('saved-query-results',false);
 await page.locator('#close-modal').click();
 await row.getByRole('button',{name:'Edit'}).click();
 await queryForm.locator('[name=enabled]').selectOption('true');
 await queryForm.getByRole('button',{name:'Save changes'}).click();
 await queries.locator('tr',{hasText:'enabled only'}).waitFor();
 stored=(await (await page.request.get(url('/api/fleet/queries'))).json()).find(q=>q.id===stored.id);
 assert.equal(stored.version,2);assert.equal(stored.filter.enabled,true);
 // Another administrator edits the query while this dialog is open: the save is refused in place.
 await queries.locator('tr',{hasText:'UI overdue openssl'}).getByRole('button',{name:'Edit'}).click();
 const other=await page.request.put(url('/api/fleet/queries/'+stored.id),{headers:{'X-CSRF-Token':await csrf()},data:{name:'UI overdue openssl',filter:stored.filter,expected_version:2}});
 assert.equal(other.status(),200);
 await queryForm.getByRole('button',{name:'Save changes'}).click();
 await queryForm.locator('[role=status]').filter({hasText:'changed; reload'}).waitFor();
 await page.locator('#close-modal').click();
 await page.goto(url('/#servers'));
 await queries.locator('tr',{hasText:'UI overdue openssl'}).getByRole('button',{name:'Delete'}).click();
 await page.getByRole('button',{name:'Delete saved query'}).click();
 await queries.locator('tr',{hasText:'UI overdue openssl'}).waitFor({state:'detached'});
 // A name-only edit keeps the compliance criteria of a query saved from the compliance summary (#2047).
 const compliance={enabled:true,overdue_only:true,compliance:'overdue',overdue_age:'31+'};
 const created=await page.request.post(url('/api/fleet/queries'),{headers:{'X-CSRF-Token':await csrf()},data:{name:'UI long overdue',filter:compliance}});
 assert.equal(created.status(),200);const saved=await created.json();
 const before=await (await page.request.get(url('/api/fleet/queries/'+saved.id+'/results'))).json();
 await page.goto(url('/#servers'));
 const complianceRow=queries.locator('tr',{hasText:'UI long overdue'});
 assert.match(await complianceRow.textContent(),/compliance is overdue · an update 31\+ days past its deadline/);
 await complianceRow.getByRole('button',{name:'Edit'}).click();
 assert.equal(await queryForm.locator('[name=compliance]').inputValue(),'overdue');assert.equal(await queryForm.locator('[name=overdue_age]').inputValue(),'31+');
 await queryForm.locator('[name=name]').fill('UI long overdue renamed');
 await queryForm.getByRole('button',{name:'Save changes'}).click();
 await queries.locator('tr',{hasText:'UI long overdue renamed'}).waitFor();
 let edited=(await (await page.request.get(url('/api/fleet/queries'))).json()).find(q=>q.id===saved.id);
 assert.equal(edited.version,2);assert.deepEqual(edited.filter,{os:'',package:'',state:'',enabled:true,updates_only:false,overdue_only:true,compliance:'overdue',overdue_age:'31+'});
 const results=await (await page.request.get(url('/api/fleet/queries/'+saved.id+'/results'))).json();
 assert.deepEqual(results.query.filter,edited.filter);
 assert.deepEqual(results.hosts.map(h=>h.id),before.hosts.map(h=>h.id));assert.equal(results.matched_hosts,before.matched_hosts);
 // Clearing both criteria in the editor removes them, leaving a legacy-shaped definition.
 await queries.locator('tr',{hasText:'UI long overdue renamed'}).getByRole('button',{name:'Edit'}).click();
 await queryForm.locator('[name=compliance]').selectOption('');await queryForm.locator('[name=overdue_age]').selectOption('');
 await queryForm.getByRole('button',{name:'Save changes'}).click();
 await queries.locator('tr',{hasText:'UI long overdue renamed'}).filter({hasNotText:'compliance is'}).waitFor();
 edited=(await (await page.request.get(url('/api/fleet/queries'))).json()).find(q=>q.id===saved.id);
 assert.equal(edited.version,3);assert.equal('compliance' in edited.filter,false);assert.equal('overdue_age' in edited.filter,false);
 await page.request.delete(url('/api/fleet/queries/'+saved.id),{headers:{'X-CSRF-Token':await csrf()}});

 // Change freezes on Patch schedules: add, save, and refuse a stale list.
 await page.goto(url('/#schedules'));
 const freezes=page.locator('#change-freezes');
 await freezes.locator('#freeze-form').waitFor();
 const local=offsetDays=>{const d=new Date(Date.now()+offsetDays*86400e3),p=n=>String(n).padStart(2,'0');return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;};
 await freezes.locator('[name=start]').fill(local(2));
 await freezes.locator('[name=end]').fill(local(1));
 await freezes.locator('[name=reason]').fill('Backwards freeze');
 await freezes.getByRole('button',{name:'Add to list'}).click();
 await freezes.locator('#freeze-status').filter({hasText:'must end after it starts'}).waitFor();
 await freezes.locator('[name=end]').fill(local(3));
 await freezes.locator('[name=reason]').fill('Quarter-end close');
 await freezes.getByRole('button',{name:'Add to list'}).click();
 await freezes.locator('#freeze-rows tr',{hasText:'Quarter-end close'}).waitFor();
 await freezes.getByRole('button',{name:'Save change freezes'}).click();
 await freezes.locator('#freeze-rows tr',{hasText:'admin'}).waitFor();
 let freezeView=await (await page.request.get(url('/api/operations/freezes'))).json();
 assert.equal(freezeView.freezes.length,1);assert.equal(freezeView.freezes[0].reason,'Quarter-end close');assert.equal(freezeView.blocked,false);
 if(capture)await capture('change-freezes');
 const changed=await page.request.put(url('/api/operations/freezes'),{headers:{'X-CSRF-Token':await csrf()},data:{freezes:[],expected_revision:freezeView.revision}});
 assert.equal(changed.status(),200);
 await freezes.locator('[data-freeze-remove]').first().click();
 await freezes.getByRole('button',{name:'Save change freezes'}).click();
 await freezes.locator('#freeze-status').filter({hasText:'reload it before editing'}).waitFor();
 // A freeze scoped to one server blocks only that server, and its Maintenance tab says until when (#1947).
 await page.reload();await freezes.locator('#freeze-form').waitFor();
 await freezes.locator('#freeze-rows').filter({hasText:'No change freezes'}).waitFor();
 await freezes.locator('[name=start]').fill(local(-1));await freezes.locator('[name=end]').fill(local(2));
 await freezes.locator('[name=reason]').fill('Database migration');
 await freezes.locator('[name=servers]').selectOption([host]);
 await freezes.getByRole('button',{name:'Add to list'}).click();
 const hostName=await page.evaluate(async id=>(await(await fetch('/api/hosts')).json()).find(h=>h.id===id).name,host);
 await freezes.locator('#freeze-rows tr',{hasText:'Database migration'}).filter({hasText:hostName}).waitFor();
 await freezes.getByRole('button',{name:'Save change freezes'}).click();
 await freezes.locator('[role=status]').filter({hasText:'server-scoped freeze is active'}).waitFor();
 freezeView=await (await page.request.get(url('/api/operations/freezes'))).json();
 assert.deepEqual(freezeView.freezes.map(f=>f.server_ids),[[host]]);assert.equal(freezeView.blocked,false);assert.equal(freezeView.scoped_active,1);
 if(capture)await capture('change-freezes-scoped');
 await page.goto(url('/#servers/'+encodeURIComponent(host)+'/maintenance'));
 await page.locator('#server-freeze').filter({hasText:'This server is frozen until'}).waitFor();
 assert.match(await page.locator('#server-freeze').textContent(),/Database migration · this server/);
 const cleared=await page.request.put(url('/api/operations/freezes'),{headers:{'X-CSRF-Token':await csrf()},data:{freezes:[],expected_revision:freezeView.revision}});
 assert.equal(cleared.status(),200);
 await page.reload();
 await page.locator('#server-freeze').filter({hasText:'No change freeze applies to this server now'}).waitFor();

 // Application probes on the server Maintenance tab.
 await page.goto(url('/#servers/'+encodeURIComponent(host)+'/maintenance'));
 const probes=page.locator('#server-app-probes');
 await probes.getByRole('heading',{name:'Application probes'}).waitFor();
 await probes.getByRole('button',{name:'+ Add probe'}).click();
 const probe=probes.locator('[data-probe="0"]');
 await probe.locator('[name=name]').fill('web-health');
 await probe.locator('[name=port]').fill('8080');
 await probe.locator('[name=path]').fill('/healthz');
 await probe.locator('[name=reason]').fill('Storefront must answer after patching');
 await probes.getByRole('button',{name:'+ Add probe'}).click();
 const tcp=probes.locator('[data-probe="1"]');
 await tcp.locator('[name=kind]').selectOption('tcp');
 assert.equal(await tcp.locator('[name=path]').isVisible(),false,'TCP probes take no path');
 await tcp.locator('[name=name]').fill('db');await tcp.locator('[name=port]').fill('5432');await tcp.locator('[name=reason]').fill('Database listener');
 await tcp.locator('[name=required]').uncheck();
 await probes.getByRole('button',{name:'Save probes'}).click();
 await probes.locator('#probe-status').filter({hasText:'Probes saved.'}).waitFor();
 const savedProbes=await (await page.request.get(url('/api/operations/'+host+'/probes'))).json();
 assert.deepEqual(savedProbes.probes,[{name:'web-health',kind:'http',port:8080,timeout:5,required:true,reason:'Storefront must answer after patching',path:'/healthz',expect_status:200},{name:'db',kind:'tcp',port:5432,timeout:5,required:false,reason:'Database listener'}]);
 if(capture)await capture('application-probes');

 // Spool settings on Agent health (#519/#1937): the form starts from the last reported
 // capacity and reserve, so changing the batch size keeps them; success and an
 // unconfirmed target are both reported.
 let spoolReply={status:200,json:{configured:true,version:1,batch_limit_bytes:131072,capacity_bytes:200000000,reserve_bytes:5000000}},spoolBody=null;
 await page.route('**/api/operations/*/spool',route=>{spoolBody=route.request().postDataJSON();return route.fulfill(spoolReply);});
 await page.route('**/api/hosts/*/spool-health',route=>route.fulfill({json:{status:'fresh',pressure:'ok',queue:{pending_batches:0,queued_bytes:0,capacity_bytes:200000000,utilization_percent:0,batch_limit_bytes:262144,reserve:{reserve_bytes:5000000,free_bytes:9000000000,evicted_batches:0,unmeasured:0}},loss:{dropped_batches:0,lost_observations:0,by_reason:{},unclassified_batches:0}}}));
 await page.goto(url('/#servers/'+encodeURIComponent(host)+'/agent'));
 const spool=page.locator('#server-spool-limit');
 await spool.locator('[name=kib]').waitFor();
 await page.waitForFunction(()=>document.querySelector('#server-spool-limit [name=capacity]')?.value==='200'&&document.querySelector('#server-spool-limit [name=reserve]')?.value==='5');
 assert.equal(await spool.locator('[name=kib]').inputValue(),'256');
 await spool.locator('[name=kib]').fill('128');
 await spool.getByRole('button',{name:'Apply to agent'}).click();
 await spool.locator('#spool-limit-status').filter({hasText:'confirmed a 128 KiB batch limit, 200 MB capacity and 5 MB free-space reserve'}).waitFor();
 assert.deepEqual(spoolBody,{batch_limit_bytes:131072,capacity_bytes:200000000,reserve_bytes:5000000});
 // Out-of-range capacity is refused in the browser and never sent.
 spoolBody=null;
 await spool.locator('[name=capacity]').fill('7');
 await spool.getByRole('button',{name:'Apply to agent'}).click();
 assert.equal(await spool.locator('[name=capacity]').evaluate(input=>input.validity.rangeUnderflow),true);
 assert.equal(spoolBody,null);
 await spool.locator('[name=capacity]').fill('200');
 if(capture)await capture('agent-spool-settings');
 spoolReply={status:502,json:{detail:'Target did not confirm the requested spool configuration. Check collector state before retrying.'}};
 await spool.getByRole('button',{name:'Apply to agent'}).click();
 await spool.locator('#spool-limit-status').filter({hasText:'did not confirm'}).waitFor();
 await page.unroute('**/api/operations/*/spool');
 await page.unroute('**/api/hosts/*/spool-health');

 // SSO identities on Users: list, unbind, and confirm a replacement after a conflict.
 let bindings=[{subject_digest:'0123456789abcdef',username:'admin'}],bindRequests=[],holdNext=null;
 await page.route('**/api/operations/sso-bindings',route=>route.fulfill({json:bindings}));
 await page.route('**/api/operations/sso-bindings/*',route=>{assert.equal(route.request().method(),'DELETE');bindings=[];return route.fulfill({json:{ok:true}});});
 await page.route('**/api/operations/sso-binding',route=>{const body=route.request().postDataJSON();bindRequests.push(body);
  if(holdNext){const held=holdNext;holdNext=null;return held.then(()=>route.fulfill({status:409,json:{detail:'This subject is already bound to admin. Resend with replace_username set to confirm the replacement.'}}));}
  return body.replace_username?route.fulfill({json:{ok:true,subject_digest:'fedcba9876543210'}}):route.fulfill({status:409,json:{detail:'This subject is already bound to admin. Resend with replace_username set to confirm the replacement.'}});});
 await page.goto(url('/#users'));
 const sso=page.locator('#sso-bindings');
 await sso.locator('tr',{hasText:'0123456789abcdef'}).waitFor();
 await sso.getByRole('button',{name:'Unbind'}).click();
 await page.getByRole('button',{name:'Unbind identity'}).click();
 await sso.getByText('No SSO identities are bound.').waitFor();
 await sso.locator('summary',{hasText:'Bind an identity'}).click();
 await sso.locator('[name=subject]').fill('provider-subject-1');
 await sso.getByRole('button',{name:'Bind identity'}).click();
 // Editing the subject or choosing another account withdraws the confirmation, so a
 // replacement can never send values the confirmation did not name.
 await sso.getByRole('button',{name:'Replace with admin'}).waitFor();
 await sso.locator('[name=subject]').fill('provider-subject-2');
 await sso.getByRole('button',{name:'Replace with admin'}).waitFor({state:'detached'});
 await sso.locator('[name=subject]').fill('provider-subject-1');
 await sso.getByRole('button',{name:'Bind identity'}).click();
 await sso.getByRole('button',{name:'Replace with admin'}).waitFor();
 await sso.locator('[name=username]').evaluate(select=>{select.add(new Option('other-admin · admin','other-admin'));select.value='other-admin';select.dispatchEvent(new Event('change',{bubbles:true}));});
 await sso.getByRole('button',{name:'Replace with admin'}).waitFor({state:'detached'});
 await sso.locator('[name=username]').selectOption('admin');
 await sso.getByRole('button',{name:'Bind identity'}).click();
 const replace=sso.getByRole('button',{name:'Replace with admin'});
 await replace.waitFor();
 // A value changed without an input event still cannot alter the pinned request.
 await sso.locator('[name=subject]').evaluate(input=>{input.value='provider-subject-9';});
 await replace.click();
 await page.locator('#toast').filter({hasText:'SSO identity bound'}).waitFor();
 assert.deepEqual(bindRequests,[{subject:'provider-subject-1',username:'admin'},{subject:'provider-subject-1',username:'admin'},{subject:'provider-subject-1',username:'admin'},{subject:'provider-subject-1',username:'admin',replace_username:'admin'}]);
 // An edit made while the request is still pending makes it stale: its late conflict neither
 // offers a confirmation nor rewrites the status of the form the administrator is editing.
 let release;holdNext=new Promise(resolve=>{release=resolve;});
 await sso.locator('summary',{hasText:'Bind an identity'}).click();
 await sso.locator('[name=subject]').fill('provider-subject-3');
 await sso.getByRole('button',{name:'Bind identity'}).click();
 await sso.locator('#sso-bind-status').filter({hasText:'Saving'}).waitFor();
 for(let i=0;i<100&&bindRequests.length<5;i++)await page.waitForTimeout(20);
 assert.equal(bindRequests.length,5);
 await sso.locator('[name=subject]').fill('provider-subject-4');
 release();
 await sso.getByRole('button',{name:'Bind identity'}).waitFor({state:'visible'});
 await page.waitForFunction(()=>!document.querySelector('#sso-bind-form button').disabled);
 assert.equal(await sso.getByRole('button',{name:/Replace with/}).count(),0);
 assert.equal(await sso.locator('#sso-bind-status').textContent(),'');
 assert.deepEqual(bindRequests[4],{subject:'provider-subject-3',username:'admin'});
 await page.unroute('**/api/operations/sso-bindings');await page.unroute('**/api/operations/sso-bindings/*');await page.unroute('**/api/operations/sso-binding');

 // Settings search reaches the new sections.
 await page.goto(url('/#settings'));
 await page.locator('#settings-search').fill('backup');
 await page.locator('#settings-hub a[href="#settings/recovery"]').waitFor();
 await page.locator('#settings-search').fill('webhook');
 await page.locator('#settings-hub a[href="#settings/integrations"]').waitFor();

 // Backup & recovery: record a backup receipt; readiness shows it and still lists what is missing.
 await page.goto(url('/#settings/recovery'));
 await page.getByRole('heading',{name:/Recovery readiness/}).waitFor();
 await page.locator('.recovery-receipt summary').click();
 const receipt=page.locator('#recovery-receipt-form');
 await receipt.locator('[name=completed]').fill(local(-0.1));
 for(const [name,value] of [['environment','production'],['adapter','restic'],['backup_id','backup-1'],['database_id','db-1'],['trust_id','trust-1'],['archive_sha256','a'.repeat(64)],['key_fingerprint','b'.repeat(64)],['declared_scope','database, uploads']])await receipt.locator(`[name=${name}]`).fill(value);
 await receipt.locator('[name=key_verified_at]').fill(local(-1));
 await receipt.getByRole('button',{name:'Record receipt'}).click();
 const backupRow=page.locator('tr',{hasText:'Backup'}).first();
 await backupRow.locator('.badge.ok').waitFor();
 assert.match(await page.locator('.notice',{hasText:'What is missing'}).textContent(),/archive verification: missing/);
 if(capture)await capture('recovery-readiness');

 // AI usage inventory and Alerts & sign-in links.
 await page.goto(url('/#settings/ai/usage'));
 await page.locator('#ai-connection-inventory tr',{hasText:'Update scoring'}).waitFor();
 await page.goto(url('/#settings/integrations'));
 await page.getByRole('button',{name:'Open fleet workflows'}).click();
 await page.getByRole('heading',{name:'Reviewed fleet workflows'}).waitFor();
 await page.locator('#close-modal').click();
 await page.getByRole('button',{name:'Open enterprise controls'}).click();
 await page.getByRole('heading',{name:'Enterprise and recovery controls'}).waitFor();
 await page.locator('#close-modal').click();

 // Incident case owner and notes, with stale ownership reported in place.
 const caseUrl='**/api/hosts/*/security/incidents/incident-1/';
 let ownerBody=null,noteBody=null,priorityBody=null;
 const originalDeadline=Date.UTC(2026,5,1,14,30,37)/1000;
 let caseState={owner:'',revision:0,severity:'high',deadline:originalDeadline,overdue:true};
 let priorityConflict=false;
 await page.route(caseUrl+'case',route=>{
  if(route.request().method()==='PUT'){
   priorityBody=route.request().postDataJSON();
   if(priorityConflict)return route.fulfill({status:409,json:{detail:'Case changed; reopen it before saving'}});
   caseState={...caseState,severity:priorityBody.severity,deadline:priorityBody.deadline,
    revision:caseState.revision+1,overdue:priorityBody.deadline!==null};
  }
  return route.fulfill({json:caseState});
 });
 await page.route(caseUrl+'owner',route=>{ownerBody=route.request().postDataJSON();return route.fulfill({status:409,json:{detail:'Case ownership changed; refresh before assigning'}});});
 await page.route(caseUrl+'notes',route=>{noteBody=route.request().postDataJSON();return route.fulfill({json:{recorded:true}});});
 const incidentList='**/api/hosts/*/security/incidents?offset=0';
 await page.route(incidentList,route=>route.fulfill({json:{items:[{
  id:'incident-1',evidence:{path:'/tmp/sample'},state:'open',updated:originalDeadline
 }],more:false}}));
 await page.goto(url('/#servers/'+encodeURIComponent(host)+'/security'));
 await page.locator('#security-incidents').getByRole('button',{name:'Incident case'}).click();
 await page.getByRole('heading',{name:'Incident case',exact:true}).waitFor();
 const serverName=await page.evaluate(hostId=>hostName(hostId),host);
 assert.ok((await page.locator('#modal-body').textContent()).includes('Server: '+serverName),'the case dialog names its server');
 const priorityForm=page.locator('#incident-priority-form');
 const severity=priorityForm.getByLabel('Severity');
 const deadline=priorityForm.getByLabel('Response deadline');
 assert.equal(await severity.inputValue(),'high');
 assert.equal(await deadline.inputValue(),await page.evaluate(t=>AdminTools.toLocalInput(t),originalDeadline));
 await priorityForm.getByText('Response deadline overdue').waitFor();
 const viewport=page.viewportSize();
 for(const width of [320,768,1440]){
  await page.setViewportSize({width,height:viewport.height});
  assert.ok(await page.locator('#modal').evaluate(dialog=>dialog.scrollWidth<=dialog.clientWidth+1),'Incident case fits without horizontal scrolling at '+width);
  if(capture){await priorityForm.scrollIntoViewIfNeeded();await capture('incident-case-'+width,false);}
 }
 await page.setViewportSize(viewport);
 await severity.selectOption('critical');
 await priorityForm.getByLabel('Reason').fill('Escalating the investigation');
 await priorityForm.getByRole('button',{name:'Save case priority'}).click();
 await priorityForm.getByRole('status').filter({hasText:'Case priority saved.'}).waitFor();
 assert.deepEqual(priorityBody,{severity:'critical',deadline:originalDeadline,reason:'Escalating the investigation',expected_revision:0});

 await deadline.fill('');
 await priorityForm.getByLabel('Reason').fill('Clearing the case deadline');
 await priorityForm.getByRole('button',{name:'Save case priority'}).click();
 await priorityForm.getByText('No response deadline').waitFor();
 assert.deepEqual(priorityBody,{severity:'critical',deadline:null,reason:'Clearing the case deadline',expected_revision:1});

 priorityConflict=true;
 const localDeadline='2026-06-02T10:45';
 await deadline.fill(localDeadline);
 await priorityForm.getByLabel('Reason').fill('Updating the case deadline');
 await priorityForm.getByRole('button',{name:'Save case priority'}).click();
 await priorityForm.getByRole('status').filter({hasText:'reopen it before saving'}).waitFor();
 assert.equal(await deadline.inputValue(),localDeadline);
 assert.equal(priorityBody.deadline,await page.evaluate(value=>new Date(value).getTime()/1000,localDeadline));
 assert.equal(priorityBody.expected_revision,2);
 const ownerForm=page.locator('#incident-owner-form');
 await ownerForm.locator('[name=owner]').selectOption('admin');
 await ownerForm.locator('[name=reason]').fill('Taking this investigation');
 await ownerForm.getByRole('button',{name:'Save owner'}).click();
 await ownerForm.locator('[role=status]').filter({hasText:'refresh before assigning'}).waitFor();
 assert.deepEqual(ownerBody,{owner:'admin',reason:'Taking this investigation',expected_revision:2});
 // Ticket and recovery links: add, list as a safe external reference, remove with a reason.
 const linksForm=page.locator('#incident-links-form');
 await linksForm.getByText('No linked tickets or recovery procedures.').waitFor();
 let linkBody=null,removeBody=null;
 await page.route(caseUrl+'case/links',route=>{
  linkBody=route.request().postDataJSON();
  caseState={...caseState,revision:caseState.revision+1,links:[{id:'link-1',kind:linkBody.kind,label:linkBody.label,url:linkBody.url}]};
  return route.fulfill({json:caseState});
 });
 await page.route(caseUrl+'case/links/link-1',route=>{
  removeBody={method:route.request().method(),...route.request().postDataJSON()};
  caseState={...caseState,revision:caseState.revision+1,links:[]};
  return route.fulfill({json:caseState});
 });
 await linksForm.getByLabel('Type').selectOption('recovery');
 await linksForm.getByLabel('Label').fill('Restore <web> tier');
 await linksForm.getByLabel('URL').fill('https://wiki.example.test/runbooks/web');
 await linksForm.getByLabel(/^Reason/).fill('Recovery runbook for this host');
 await linksForm.getByRole('button',{name:'Add link'}).click();
 const added=linksForm.getByRole('link',{name:'Restore <web> tier'});
 await added.waitFor();
 assert.deepEqual(linkBody,{kind:'recovery',label:'Restore <web> tier',url:'https://wiki.example.test/runbooks/web',reason:'Recovery runbook for this host',expected_revision:2});
 assert.equal(await added.getAttribute('href'),'https://wiki.example.test/runbooks/web');
 assert.equal(await added.getAttribute('rel'),'noopener noreferrer');
 assert.equal(await added.getAttribute('target'),'_blank');
 if(capture){await linksForm.scrollIntoViewIfNeeded();await capture('incident-case-links',false);}
 assert.match(await linksForm.locator('#incident-links').textContent(),/Recovery procedure: Restore <web> tier/);
 await linksForm.getByRole('button',{name:'Remove Restore <web> tier'}).click();
 await linksForm.getByRole('status').filter({hasText:'at least 10 characters'}).waitFor();
 assert.equal(removeBody,null,'removal without a reason is not sent');
 await linksForm.getByLabel(/^Reason/).fill('Runbook moved to the new wiki');
 await linksForm.getByRole('button',{name:'Remove Restore <web> tier'}).click();
 await linksForm.getByText('No linked tickets or recovery procedures.').waitFor();
 assert.deepEqual(removeBody,{method:'DELETE',reason:'Runbook moved to the new wiki',expected_revision:3});
 await page.unroute(caseUrl+'case/links');await page.unroute(caseUrl+'case/links/link-1');
 const noteForm=page.locator('#incident-note-form');
 await noteForm.locator('[name=note]').fill('Hash matches a known test file.');
 await noteForm.getByRole('button',{name:'Add note'}).click();
 await noteForm.locator('[role=status]').filter({hasText:'Note added'}).waitFor();
 assert.deepEqual(noteBody,{note:'Hash matches a known test file.'});
 await page.locator('#close-modal').click();
 for(const suffix of ['case','owner','notes'])await page.unroute(caseUrl+suffix);
 await page.unroute(incidentList);

 // A case dialog whose requests finish after navigation is discarded, not opened on the new page.
 let releaseCase;const caseGate=new Promise(resolve=>releaseCase=resolve);let caseLoaded=false;
 await page.route(caseUrl+'case',async route=>{await caseGate;caseLoaded=true;return route.fulfill({json:{owner:'',revision:0}});});
 await page.evaluate(hostId=>{window.lateCase=AdminTools.incidentCase(hostId,{id:'incident-1',evidence:{path:'/tmp/late'}},null);},host);
 await page.goto(url('/#servers'));
 await page.locator('#saved-fleet-queries').getByRole('heading',{name:'Saved queries'}).waitFor();
 releaseCase();
 await page.evaluate(()=>window.lateCase);
 assert.equal(caseLoaded,true);
 assert.equal(await page.locator('#modal').evaluate(dialog=>dialog.open),false,'a late incident case dialog must not open after navigation');
 await page.unroute(caseUrl+'case');
};
