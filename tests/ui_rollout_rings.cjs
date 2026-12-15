const assert=require('assert/strict');
// Saved rollout ring definitions in Settings → Alerts & sign-in (#2709, part of #339): the stored
// API (#1946) is listed, created, edited and deleted from the page with its revision; stale and
// invalid writes are refused in place with the form kept; unknown server IDs stay visible;
// text is escaped; and the card states that definitions never start a rollout.
module.exports=async(page,capture)=>{
 const url=path=>new URL(path,page.url()).href;
 // Wait for the old table to leave the DOM before selecting the refreshed revision.
 const reopenIntegrations=async()=>{
  await page.goto(url('/#settings'));
  await page.locator('#settings-search').waitFor();
  await page.goto(url('/#settings/integrations'));
 };
 const csrf=async()=>(await (await page.request.get(url('/api/session'))).json()).csrf;
 const base='/api/operations/rollout-ring-definitions';
 const list=async()=>(await (await page.request.get(url(base+'?limit=100'))).json());
 const detail=async id=>(await (await page.request.get(url(base+'/'+id))).json());
 const jobs=async()=>(await (await page.request.get(url('/api/jobs'))).json());
 // Start from an empty catalog so the assertions below are independent of earlier modules.
 for(const row of await list())await page.request.delete(url(`${base}/${row.id}?expected_revision=${row.revision}`),{headers:{'X-CSRF-Token':await csrf()}});
 const hosts=(await (await page.request.get(url('/api/hosts'))).json()).filter(h=>!h.deleted_at);
 assert.ok(hosts.length>=1,'needs at least one server');
 const jobsBefore=(await jobs()).length;

 await page.goto(url('/#settings/integrations'));
 const card=page.locator('#rollout-rings');
 await card.locator('#rollout-ring-status').filter({hasText:'No rollout ring definitions are saved.'}).waitFor();
 assert.match(await card.locator('[role=note]').textContent(),/plans only.*does not start, schedule or approve a rollout/);

 // Create: one canary ring, one later ring with an availability limit.
 await card.getByRole('button',{name:'+ New ring definition'}).click();
 const form=page.locator('#rollout-ring-form');
 await form.waitFor();
 assert.match(await form.locator('legend').first().textContent(),/canary/);
 await form.locator('[name=name]').fill('Prod-Web');
 await form.locator('.rollout-ring-row').nth(0).locator('[name=ring-hosts]').selectOption([hosts[0].id]);
 await form.locator('.rollout-ring-row').nth(0).locator('[name=ring-soak]').fill('5400');
 await form.getByRole('button',{name:'+ Add ring'}).click();
 const second=form.locator('.rollout-ring-row').nth(1);
 assert.match(await second.innerText(),/At least one server must succeed/);
 // Typed values in the first ring survive redrawing the rows.
 assert.equal(await form.locator('.rollout-ring-row').nth(0).locator('[name=ring-soak]').inputValue(),'5400');
 await second.locator('[name=ring-name]').fill('wave-1');
 // The same server in two rings is refused by the API and shown in place; nothing is stored.
 await second.locator('[name=ring-hosts]').selectOption([hosts[0].id]);
 await form.getByRole('button',{name:'+ Add limit'}).click();
 await form.locator('[name=limit-name]').fill('dc1');
 await form.locator('[name=limit-max]').fill('1');
 await form.getByRole('button',{name:'Create definition'}).click();
 await form.locator('#rollout-ring-form-status').filter({hasText:/appears more than once/}).waitFor();
 assert.equal((await list()).length,0);
 assert.equal(await form.locator('[name=name]').inputValue(),'Prod-Web');
 // Fix the conflict: the later ring uses the other server, or a stored unknown ID if only one exists.
 if(hosts.length>1)await second.locator('[name=ring-hosts]').selectOption([hosts[1].id]);
 else{await second.getByRole('button',{name:'Remove ring 2'}).click();}
 await form.getByRole('button',{name:'Create definition'}).click();
 await card.locator('#rollout-ring-status').filter({hasText:'1 saved definition shown'}).waitFor();
 let rows=await list();
 assert.equal(rows.length,1);assert.equal(rows[0].name,'prod-web');assert.equal(rows[0].revision,1);
 let stored=await detail(rows[0].id);
 assert.deepEqual(stored.definition.rings[0],{name:'canary',canary:true,hosts:[hosts[0].id],max_parallel:1,soak_seconds:5400,max_failures:0});
 assert.deepEqual(stored.definition.limits,[{scope:'site',name:'dc1',max_unavailable:1}]);
 const row=card.locator(`tr[data-ring="${rows[0].id}"]`);
 let text=await row.textContent();
 assert.match(text,/prod-web/);assert.match(text,/Revision 1/);assert.match(text,/canary/);assert.match(text,/90 minutes soak/);
 assert.match(text,/site dc1: at most 1 unavailable/);assert.ok(text.includes(hosts[0].name));
 if(capture)await capture('rollout-rings');
 await row.getByRole('button',{name:'Preview'}).click();
 const preview=page.locator('#modal .ring-preview');
 await preview.getByText('Availability limits',{exact:true}).waitFor();
 assert.ok((await preview.textContent()).includes(hosts[0].id));
 assert.match(await preview.textContent(),/site dc1/);
 assert.match(await preview.textContent(),/unavailable · (remaining capacity unknown|[0-9]+ remaining)/);
 assert.match(await preview.textContent(),/does not reserve capacity/);
 await preview.locator('summary').click();
 assert.match(await preview.locator('code').textContent(),/^[a-f0-9]{64}$/);
 const viewport=page.viewportSize();
 await page.setViewportSize({width:320,height:800});
 assert.equal(await page.locator('#modal').evaluate(el=>el.scrollWidth>el.clientWidth+1),false);
 await page.setViewportSize(viewport);
 await page.keyboard.press('Escape');
 await preview.waitFor({state:'hidden'});
 assert.equal((await jobs()).length,jobsBefore);

 // A definition that names a server no longer in the fleet keeps it, labelled unknown.
 const ghost='retired-server-01';
 const markup='<img src=x onerror=window.ringXss=1>';
 const second2=await page.request.post(url(base),{headers:{'X-CSRF-Token':await csrf()},data:{name:'legacy',definition:{version:1,rings:[{name:'canary',canary:true,hosts:[ghost]}],limits:[{scope:'service',name:'api',max_unavailable:0}]}}});
 assert.equal(second2.status(),201);
 const legacy=await second2.json();
 await reopenIntegrations();
 await card.locator('#rollout-ring-status').filter({hasText:'2 saved definitions shown'}).waitFor();
 assert.match(await card.locator(`tr[data-ring="${legacy.id}"] .unknown-server`).textContent(),/Unknown server retired-server-01/);

 // Edit: the stored unknown server stays selected; an HTML-like reason never renders as markup.
 await card.locator(`[data-ring-edit="${legacy.id}"]`).click();
 await form.waitFor();
 const ghostOption=form.locator('.rollout-ring-row').nth(0).locator(`[name=ring-hosts] option[value="${ghost}"]`);
 assert.equal(await ghostOption.evaluate(o=>o.selected),true);
 assert.equal(await form.locator('[name=limit-scope]').inputValue(),'service');
 await form.locator('.rollout-ring-row').nth(0).locator('[name=ring-name]').fill(markup);
 await form.getByRole('button',{name:'Save changes'}).click();
 await form.locator('#rollout-ring-form-status').filter({hasText:/ring name/i}).waitFor();
 assert.equal(await page.locator('#modal img').count(),0);
 assert.equal(await page.evaluate(()=>window.ringXss),undefined);
 assert.equal((await detail(legacy.id)).revision,1);
 // Stale revision: another administrator saves first, so this save is refused and the form is kept.
 await form.locator('.rollout-ring-row').nth(0).locator('[name=ring-name]').fill('first');
 const concurrent=await page.request.put(url(base+'/'+legacy.id),{headers:{'X-CSRF-Token':await csrf()},data:{name:'legacy',expected_revision:1,definition:{version:1,rings:[{name:'canary',canary:true,hosts:[ghost],max_parallel:2}],limits:[]}}});
 assert.equal(concurrent.status(),200);
 await form.getByRole('button',{name:'Save changes'}).click();
 await form.locator('#rollout-ring-form-status').filter({hasText:'Ring definition changed. Reload it before saving.'}).waitFor();
 assert.equal(await form.locator('.rollout-ring-row').nth(0).locator('[name=ring-name]').inputValue(),'first');
 assert.equal((await detail(legacy.id)).definition.rings[0].max_parallel,2);
 await page.locator('#close-modal').click();
 // After reloading, the edit applies at the current revision and the unknown server is preserved.
 await reopenIntegrations();
 await card.locator(`[data-ring-edit="${legacy.id}"]`).waitFor();
 await card.locator(`[data-ring-edit="${legacy.id}"]`).click();
 await form.waitFor();
 await form.locator('.rollout-ring-row').nth(0).locator('[name=ring-name]').fill('first');
 await form.locator('.rollout-ring-row').nth(0).locator('[name=ring-hosts]').selectOption([ghost,hosts[0].id]);
 // hosts[0] is already used by prod-web, which is allowed across definitions.
 await form.getByRole('button',{name:'Save changes'}).click();
 await card.locator(`tr[data-ring="${legacy.id}"]`).filter({hasText:'Revision 3'}).waitFor();
 stored=await detail(legacy.id);
 assert.equal(stored.definition.rings[0].name,'first');assert.deepEqual(stored.definition.rings[0].hosts,[ghost,hosts[0].id]);
 assert.equal(stored.definition.rings[0].max_parallel,2);

 // Soak precision: a definition seeded with non-minute soak values keeps them exactly when only
 // its name is edited, and the list shows the exact values rather than rounded minutes.
 const precise=await page.request.post(url(base),{headers:{'X-CSRF-Token':await csrf()},data:{name:'precise',definition:{version:1,rings:[{name:'canary',canary:true,hosts:['precise-a'],soak_seconds:29},{name:'wave-1',hosts:['precise-b'],soak_seconds:90}],limits:[]}}});
 assert.equal(precise.status(),201);
 const preciseRow=await precise.json();
 await reopenIntegrations();
 const preciseTr=card.locator(`tr[data-ring="${preciseRow.id}"]`);
 await preciseTr.waitFor();
 text=await preciseTr.textContent();
 assert.match(text,/29 seconds soak/);assert.match(text,/90 seconds soak/);
 await card.locator(`[data-ring-edit="${preciseRow.id}"]`).click();
 await form.waitFor();
 assert.equal(await form.locator('.rollout-ring-row').nth(0).locator('[name=ring-soak]').inputValue(),'29');
 await form.locator('[name=name]').fill('precise-renamed');
 await form.getByRole('button',{name:'Save changes'}).click();
 await card.locator(`tr[data-ring="${preciseRow.id}"]`).filter({hasText:'precise-renamed'}).waitFor();
 const renamed=await detail(preciseRow.id);
 assert.equal(renamed.name,'precise-renamed');assert.equal(renamed.revision,2);
 assert.deepEqual(renamed.definition.rings.map(r=>r.soak_seconds),[29,90]);
 assert.equal((await page.request.delete(url(`${base}/${preciseRow.id}?expected_revision=2`),{headers:{'X-CSRF-Token':await csrf()}})).status(),204);

 // Delete with a stale revision is refused in place; the current revision deletes.
 await card.locator(`[data-ring-delete="${rows[0].id}"]`).click();
 const bump=await page.request.put(url(base+'/'+rows[0].id),{headers:{'X-CSRF-Token':await csrf()},data:{name:'prod-web',expected_revision:1,definition:stored.definition}});
 assert.equal(bump.status(),200);
 await page.getByRole('button',{name:'Delete definition'}).click();
 await page.locator('#rollout-ring-delete-status').filter({hasText:'Reload it before deleting'}).waitFor();
 assert.equal((await list()).length,2);
 await page.locator('#close-modal').click();
 await reopenIntegrations();
 await card.locator(`[data-ring-delete="${rows[0].id}"]`).click();
 await page.getByRole('button',{name:'Delete definition'}).click();
 await card.locator('#rollout-ring-status').filter({hasText:'1 saved definition shown'}).waitFor();
 assert.deepEqual((await list()).map(r=>r.id),[legacy.id]);
 // Nothing here queues, schedules or approves work.
 assert.equal((await jobs()).length,jobsBefore);

 // 390 px: the card and form stay within the viewport.
 const size=page.viewportSize();
 await page.setViewportSize({width:390,height:844});
 try{
  await card.locator(`[data-ring-edit="${legacy.id}"]`).click();
  await form.waitFor();
  const overflow=await page.evaluate(()=>document.documentElement.scrollWidth-document.documentElement.clientWidth);
  assert.ok(overflow<=1,'no horizontal page scroll at 390 px, got '+overflow);
  if(capture)await capture('rollout-rings-390');
  await page.locator('#close-modal').click();
 }finally{await page.setViewportSize(size);}
 // Clean up so later modules see an empty catalog.
 const last=await detail(legacy.id);
 await page.request.delete(url(`${base}/${legacy.id}?expected_revision=${last.revision}`),{headers:{'X-CSRF-Token':await csrf()}});
};
