const assert=require('assert/strict');
// Settings → API service tokens (#2707): list, issue with a one-time secret, revoke, refusals and escaping.
module.exports=async(page,capture=async()=>{})=>{
 await page.locator('[data-nav=settings]').click();
 await page.getByRole('heading',{name:'Workspace settings'}).waitFor();
 await page.locator('#settings-search').fill('bearer');
 assert.deepEqual(await page.locator('#settings-hub a[href^="#settings/"]').evaluateAll(links=>links.map(a=>a.getAttribute('href'))),['#settings/tokens']);
 await page.locator('#settings-hub [href="#settings/tokens"]').click();
 await page.getByRole('heading',{name:'API service tokens'}).first().waitFor();
 const listStatus=page.locator('#service-token-list-status');
 await listStatus.filter({hasText:'No service tokens have been issued.'}).waitFor();
 assert.match(await page.locator('#service-token-scope').textContent(),/viewer-level, read-only access: GET requests to an explicit allowlist/);
 // Issue a real token through the API and show its secret exactly once.
 const hostile='<img src=x onerror=window.__tokenXss=1> reader';
 await page.locator('#service-token-form [name=name]').fill(hostile);
 await page.locator('#service-token-form [name=days]').selectOption('7');
 const issued=page.waitForResponse(r=>r.url().endsWith('/api/settings/service-tokens')&&r.request().method()==='POST');
 await page.getByRole('button',{name:'Issue token',exact:true}).click();
 const response=await issued;assert.equal(response.status(),201);
 const sent=JSON.parse(response.request().postData());
 assert.deepEqual(sent,{name:hostile,expires_in_seconds:7*86400});
 const secret=(await response.json()).token;
 assert.match(secret,/^mpst_[a-f0-9]{32}\.[A-Za-z0-9_-]{43}$/);
 const field=page.locator('#service-token-value');
 await field.waitFor();
 assert.equal(await field.inputValue(),secret);
 assert.equal(await field.evaluate(el=>el.readOnly),true);
 assert.match(await page.locator('#service-token-secret').textContent(),/cannot be shown again/);
 await page.locator('#service-token-rows tr').first().waitFor();
 assert.equal(await page.locator('#service-token-rows tr').count(),1);
 assert.equal(await page.locator('#service-token-rows tr td').first().textContent(),hostile);
 assert.equal(await page.evaluate(()=>window.__tokenXss),undefined);
 assert.equal(await page.locator('#service-token-rows img').count(),0);
 assert.equal(await page.locator('#service-token-rows .badge').textContent(),'active');
 assert.match(await page.locator('#service-token-rows tr td').nth(4).textContent(),/Never used/);
 // The secret never reaches the URL or browser storage.
 const stored=await page.evaluate(()=>JSON.stringify({...localStorage})+JSON.stringify({...sessionStorage})+location.href);
 assert.equal(stored.includes(secret.split('.')[1]),false);
 // The token works as a bearer credential on an allowlisted read and is refused elsewhere.
 const bearer=await page.evaluate(async token=>{
  const read=await fetch('/api/hosts',{headers:{Authorization:'Bearer '+token},credentials:'omit'});
  const write=await fetch('/api/settings/service-tokens',{headers:{Authorization:'Bearer '+token},credentials:'omit'});
  return [read.status,write.status];
 },secret);
 assert.deepEqual(bearer,[200,403]);
 await page.setViewportSize({width:390,height:844});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth),false);
 await capture('settings-service-tokens-issued-mobile');
 await page.setViewportSize({width:1440,height:1000});
 await capture('settings-service-tokens-issued');
 // Dismissing clears the secret from the page.
 await page.getByRole('button',{name:'I have stored it',exact:true}).click();
 assert.equal(await page.locator('#service-token-value').count(),0);
 assert.equal(await page.locator('#service-token-secret').isHidden(),true);
 assert.equal((await page.content()).includes(secret.split('.')[1]),false);
 // A refusal is reported without losing the page or showing a secret.
 const refuse=route=>route.request().method()==='POST'?route.fulfill({status:422,json:{detail:'Synthetic refusal'}}):route.continue();
 await page.route('**/api/settings/service-tokens',refuse);
 try{
  await page.locator('#service-token-form [name=name]').fill('second');
  await page.getByRole('button',{name:'Issue token',exact:true}).click();
  await page.locator('#service-token-issue-status').filter({hasText:'Synthetic refusal'}).waitFor();
  assert.equal(await page.locator('#service-token-secret').isHidden(),true);
  assert.equal(await page.locator('#service-token-form [name=name]').inputValue(),'second');
 }finally{await page.unroute('**/api/settings/service-tokens',refuse);}
 // Revoke: cancel first, then confirm.
 await page.getByRole('button',{name:'Revoke',exact:true}).click();
 await page.getByRole('button',{name:'Cancel',exact:true}).click();
 assert.equal(await page.locator('#service-token-rows .badge').textContent(),'active');
 await page.getByRole('button',{name:'Revoke',exact:true}).click();
 const failRevoke=route=>route.fulfill({status:404,json:{detail:'Service token not found'}});
 await page.route('**/api/settings/service-tokens/*',failRevoke);
 try{
  await page.getByRole('button',{name:'Revoke token',exact:true}).click();

  await page.locator('#service-token-rows [role=status]').filter({hasText:'Service token not found'}).waitFor();
 }finally{await page.unroute('**/api/settings/service-tokens/*',failRevoke);}
 await page.getByRole('button',{name:'Revoke token',exact:true}).click();
 await page.locator('#service-token-rows .badge').filter({hasText:'revoked'}).waitFor();
 await listStatus.filter({hasText:'is revoked'}).waitFor();
 assert.equal(await page.getByRole('button',{name:'Revoke',exact:true}).count(),0);
 const revoked=await page.evaluate(async token=>(await fetch('/api/hosts',{headers:{Authorization:'Bearer '+token},credentials:'omit'})).status,secret);
 assert.equal(revoked,401);
 await capture('settings-service-tokens-revoked');
 const form=page.locator('#service-token-form');
 await form.locator('[name=access]').selectOption('selected');
 await form.locator('[name=name]').fill('Scoped inventory');
 await form.getByRole('button',{name:'Issue token'}).click();
 await page.getByText('Select between 1 and 100 enabled servers.').waitFor();
 const choice=form.locator('[name=host_id]').first();
 await choice.check();
 assert.equal(await form.locator('[name=group_id]').inputValue(),'');
 await form.locator('[name=group_id]').evaluate(select=>select.add(new Option('Unknown group','unknown-test-group')));
 await form.locator('[name=group_id]').selectOption('unknown-test-group');
 const deniedGroup=page.waitForResponse(r=>r.url().endsWith('/api/settings/service-tokens')&&r.request().method()==='POST');
 await form.getByRole('button',{name:'Issue token'}).click();
 const refused=await deniedGroup;
 assert.equal(refused.status(),400);
 assert.equal(refused.request().postDataJSON().group_id,'unknown-test-group');
 await form.locator('[name=group_id]').selectOption('');
 await form.locator('[name=allow_refresh]').check();
 const host=await choice.inputValue();
 const scopedResponse=page.waitForResponse(r=>r.url().endsWith('/api/settings/service-tokens')&&r.request().method()==='POST');
 await form.getByRole('button',{name:'Issue token'}).click();
 const scoped=await (await scopedResponse).json();
 assert.deepEqual(scoped.scope.host_ids,[host]);
 assert.deepEqual(scoped.scope.post_routes,['/api/hosts/{host_id}/actions/refresh']);
 await page.getByText('Repository refresh allowed',{exact:true}).waitFor();
 const hosts=await page.evaluate(async token=>(await (await fetch('/api/hosts',{headers:{Authorization:'Bearer '+token},credentials:'omit'})).json()).map(h=>h.id),scoped.token);
 assert.deepEqual(hosts,[host]);
 await page.locator('#service-token-done').click();
 // Paging: a full page offers Show more and appends the next offset.
 const many=Array.from({length:50},(_,n)=>({id:n.toString(16).padStart(32,'0'),name:'bulk '+n,created:1e9+n,expires:4e9,last_used:null,revoked:null}));
 const pages=route=>{const url=new URL(route.request().url());if(route.request().method()!=='GET')return route.continue();return route.fulfill({json:url.searchParams.get('offset')==='0'?many:[{...many[0],id:'f'.repeat(32),name:'last page'}]});};
 await page.route('**/api/settings/service-tokens?*',pages);
 try{
  await page.locator('[href="#settings/integrations"]').first().click();
  await page.locator('[href="#settings/tokens"]').first().click();
  await page.locator('#service-token-rows tr').nth(49).waitFor();
  await page.getByRole('button',{name:'Show more',exact:true}).click();
  await page.locator('#service-token-rows tr').nth(50).waitFor();
  assert.equal(await page.getByRole('button',{name:'Show more',exact:true}).isHidden(),true);
 }finally{await page.unroute('**/api/settings/service-tokens?*',pages);}
 await page.locator('[data-nav=settings]').click();
 await page.getByRole('heading',{name:'Workspace settings'}).waitFor();
};
