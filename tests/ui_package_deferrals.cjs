const assert=require('assert/strict');
// Package deferrals on Patch schedules (#2703): the stored API (#2457) is listed, created,
// revised and deleted from the page with its revision; refusals stay in place; text is escaped;
// and the admin can explicitly enable or disable enforcement.
module.exports=async(page,capture)=>{
 const url=path=>new URL(path,page.url()).href;
 const csrf=async()=>(await (await page.request.get(url('/api/session'))).json()).csrf;
 const view=async()=>(await (await page.request.get(url('/api/operations/deferrals'))).json());
 const local=offsetDays=>{const d=new Date(Date.now()+offsetDays*86400e3),p=n=>String(n).padStart(2,'0');return `${d.getFullYear()}-${p(d.getMonth()+1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;};
 const iso=offsetDays=>new Date(Date.now()+offsetDays*86400e3).toISOString().replace('Z','+00:00');
 // Start from an empty store so the assertions below are independent of earlier modules.
 for(const row of (await view()).deferrals){
  if(['active','pending'].includes(row.state))await page.request.post(url('/api/operations/deferrals/'+row.id+'/revise'),{headers:{'X-CSRF-Token':await csrf()},data:{action:'revoked',expected_revision:(await view()).revision}});
  await page.request.delete(url('/api/operations/deferrals/'+row.id+'?expected_revision='+(await view()).revision),{headers:{'X-CSRF-Token':await csrf()}});
 }
 await page.goto(url('/#schedules'));
 const card=page.locator('#package-deferrals');
 await card.locator('#deferral-form').waitFor();
 await card.locator('#deferral-rows').filter({hasText:'No package deferrals are saved.'}).waitFor();
 assert.match(await card.locator('[role=note]').textContent(),/Does not change dispatch\..*do not change what is dispatched/);

 for(const enabled of [true,false]){
  await card.locator('#deferral-mode').click();
  assert.equal((await view()).applied_by_scheduler,!enabled);
  await page.locator('#deferral-confirm').click();
  await card.locator('[role=note]').filter({hasText:enabled?'Enforcement enabled.':'Does not change dispatch.'}).waitFor();
  assert.equal((await view()).applied_by_scheduler,enabled);
 }

 // An API refusal (expiry beyond 90 days) is shown in place and nothing is stored.
 await card.locator('[name=package]').fill('openssl');
 await card.locator('[name=reason]').fill('Too long');
 await card.locator('[name=expires]').fill(local(120));
 await card.getByRole('button',{name:'Save deferral'}).click();
 await card.locator('#deferral-status').filter({hasText:'at most 90 days'}).waitFor();
 assert.equal((await view()).deferrals.length,0);

 // Create a server-scoped deferral whose text would be markup if not escaped.
 const hosts=await (await page.request.get(url('/api/hosts'))).json();
 const host=hosts.find(h=>!h.deleted_at);
 await card.locator('[name=version]').fill('3.0.13-0ubuntu3');
 await card.locator('[name=reason]').fill('<img src=x onerror=window.deferralXss=1> vendor certification');
 await card.locator('[name=expires]').fill(local(7));
 await card.locator('[name=servers]').selectOption([host.id]);
 await card.getByRole('button',{name:'Save deferral'}).click();
 await card.locator('#deferral-status').filter({hasText:'Deferral saved'}).waitFor();
 let stored=await view();
 assert.equal(stored.deferrals.length,1);
 const created=stored.deferrals[0];
 assert.equal(created.state,'active');assert.deepEqual(created.deferral.server_ids,[host.id]);
 assert.equal(created.deferral.package,'openssl');assert.equal(created.deferral.version,'3.0.13-0ubuntu3');
 assert.equal(stored.applied_by_scheduler,false);
 const row=card.locator(`tr[data-deferral="${created.id}"]`);
 const text=await row.textContent();
 assert.match(text,/active/);assert.match(text,/version 3\.0\.13-0ubuntu3/);assert.match(text,new RegExp(host.name.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')));
 assert.match(text,/<img src=x onerror=window\.deferralXss=1> vendor certification/);
 assert.equal(await row.locator('img').count(),0);
 assert.equal(await page.evaluate(()=>window.deferralXss),undefined);
 if(capture)await capture('package-deferrals');

 // The owner cannot review their own deferral, so the button is offered only to another administrator.
 assert.equal(await row.getByRole('button',{name:'Mark reviewed'}).count(),0);
 assert.match(text,/Needs review by another administrator/);
 const reviewerName='deferral-reviewer',reviewerPassword='deferral-reviewer-password';
 assert.equal((await page.request.put(url('/api/users'),{headers:{'X-CSRF-Token':await csrf()},data:{username:reviewerName,password:reviewerPassword,role:'admin',enabled:true,create:true}})).status(),200);
 const reviewerContext=await page.context().browser().newContext({viewport:{width:1440,height:1000}});
 try{
  assert.equal((await reviewerContext.request.post(url('/api/login'),{data:{username:reviewerName,password:reviewerPassword}})).status(),200);
  const reviewer=await reviewerContext.newPage();
  await reviewer.goto(url('/#schedules'));
  const reviewerRow=reviewer.locator(`#package-deferrals tr[data-deferral="${created.id}"]`);
  await reviewerRow.getByRole('button',{name:'Mark reviewed'}).click();
  await reviewer.locator('#deferral-status').filter({hasText:'Review recorded.'}).waitFor();
  assert.match(await reviewer.locator(`#package-deferrals tr[data-deferral="${created.id}"]`).textContent(),/Reviewed by deferral-reviewer/);
  assert.equal(await reviewer.locator(`#package-deferrals tr[data-deferral="${created.id}"]`).getByRole('button',{name:'Mark reviewed'}).count(),0);
 }finally{await reviewerContext.close();}
 await page.reload();await card.locator('#deferral-form').waitFor();
 assert.match(await card.locator(`tr[data-deferral="${created.id}"]`).textContent(),/Reviewed by deferral-reviewer/);
 // Extend through the dialog; extending clears the review.
 await card.locator(`tr[data-deferral="${created.id}"]`).getByRole('button',{name:'Extend'}).click();
 await page.locator('#deferral-extend-expires').fill(local(14));
 await page.getByRole('button',{name:'Extend deferral'}).click();
 await card.locator('#deferral-status').filter({hasText:'Deferral extended.'}).waitFor();
 stored=await view();
 assert.deepEqual(stored.deferrals[0].history.map(h=>[h.action,h.actor]),[['created','admin'],['reviewed',reviewerName],['extended','admin']]);
 assert.ok(stored.deferrals[0].deferral.expires_at>created.deferral.expires_at);
 assert.equal(stored.deferrals[0].deferral.review,null);
 // Disable the temporary reviewer so later modules see the same accounts.
 assert.equal((await page.request.put(url('/api/users'),{headers:{'X-CSRF-Token':await csrf()},data:{username:reviewerName,role:'admin',enabled:false}})).status(),200);

 // A stale revision is refused inside the dialog without losing the page.
 const other=await page.request.post(url('/api/operations/deferrals'),{headers:{'X-CSRF-Token':await csrf()},data:{package:'curl',reason:'Other admin',expires_at:iso(5),expected_revision:stored.revision}});
 assert.equal(other.status(),200);
 await card.locator(`tr[data-deferral="${created.id}"]`).getByRole('button',{name:'Revoke'}).click();
 await page.getByRole('button',{name:'Revoke deferral'}).click();
 await page.locator('#deferral-dialog-status').filter({hasText:'reload them before editing'}).waitFor();
 await page.locator('#close-modal').click();
 assert.equal((await view()).deferrals.find(d=>d.id===created.id).state,'active');

 // After a reload, revoke and then delete the ended deferral.
 await page.reload();await card.locator('#deferral-form').waitFor();
 await card.locator('tr',{hasText:'curl'}).waitFor();
 await card.locator(`tr[data-deferral="${created.id}"]`).getByRole('button',{name:'Revoke'}).click();
 await page.getByRole('button',{name:'Revoke deferral'}).click();
 await card.locator('#deferral-status').filter({hasText:'Deferral revoked.'}).waitFor();
 const revoked=card.locator(`tr[data-deferral="${created.id}"]`);
 assert.match(await revoked.textContent(),/revoked/);
 assert.equal(await revoked.getByRole('button',{name:'Revoke'}).count(),0);
 await revoked.getByRole('button',{name:'Delete'}).click();
 await page.getByRole('button',{name:'Delete deferral'}).click();
 await card.locator('#deferral-status').filter({hasText:'Deferral deleted.'}).waitFor();
 await revoked.waitFor({state:'detached'});
 stored=await view();
 assert.deepEqual(stored.deferrals.map(d=>d.deferral.package),['curl']);

 // A malformed stored container shows the API error and no edit controls.
 await page.route(url('/api/operations/deferrals'),route=>route.fulfill({json:{revision:'',deferrals:[],servers:{},policy_valid:false,error:'Saved package deferrals are malformed; an administrator must repair them before they can change.',authorizes_dispatch:false,applied_by_scheduler:false,note:'Deferrals are recorded for review only.'}}));
 await page.reload();
 await card.locator('[role=alert]').filter({hasText:'malformed'}).waitFor();
 assert.equal(await card.locator('#deferral-form').count(),0);
 await page.unroute(url('/api/operations/deferrals'));

 // Phone width: the card fits without horizontal page scroll.
 await page.reload();await card.locator('#deferral-form').waitFor();
 const size=page.viewportSize();
 await page.setViewportSize({width:390,height:900});
 await card.locator('#deferral-form').scrollIntoViewIfNeeded();
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth+1),'no horizontal page scroll at 390px');
 if(capture)await capture('package-deferrals-mobile');
 await page.setViewportSize(size);

 // Clean up for later modules.
 for(const r of (await view()).deferrals){
  await page.request.post(url('/api/operations/deferrals/'+r.id+'/revise'),{headers:{'X-CSRF-Token':await csrf()},data:{action:'revoked',expected_revision:(await view()).revision}});
  await page.request.delete(url('/api/operations/deferrals/'+r.id+'?expected_revision='+(await view()).revision),{headers:{'X-CSRF-Token':await csrf()}});
 }
};
