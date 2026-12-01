const assert=require('assert/strict');
// Settings navigation (#513): one grouped index, persistent grouped section navigation,
// search by familiar terms, cross-links outside Settings, focused AI pages,
// stable #settings/<section> deep links and Back/Forward.
module.exports=async(page,capture)=>{
 const url=path=>new URL(path,page.url()).href;
 await page.setViewportSize({width:1440,height:1000});
 await page.goto(url('/#settings'));
 await page.getByRole('heading',{name:'Set your own rhythm.'}).waitFor();
 const hub=page.locator('#settings-hub');
 // The index replaces the former pill row and card grid; it is the only navigation on this page.
 assert.equal(await page.locator('.settings-nav').count(),0,'the index page has a single navigation');
 assert.deepEqual(await hub.locator('.settings-group > h2').allTextContents(),['Patching & fleet','AI & security','Platform','Alerts & access','Elsewhere in Mr Patchy']);
 assert.equal(await hub.locator('a[href^="#settings/"]').count(),9,'every Settings section is listed once');
 assert.equal(await page.locator('#breadcrumb').textContent(),'Workspace / Settings');
 if(capture)await capture('settings-index');
 const search=page.locator('#settings-search');
 await search.fill('password');
 assert.deepEqual(await hub.locator('.settings-row-name').allTextContents(),['Database','Users & roles','Your account']);
 await search.fill('nonsense-term');
 await hub.getByText('No settings match.',{exact:false}).waitFor();
 await search.fill('');
 // Cross-link: "Your account" opens the account dialog.
 await hub.locator('[data-open-account]').click();
 await page.getByRole('heading',{name:/^Account · /}).waitFor();
 await page.locator('#close-modal').click();

 // Section pages: grouped persistent navigation marks the current location.
 await hub.locator('a[href="#settings/patching"]').click();
 const nav=page.locator('.settings-nav');
 await page.locator('#patch-settings-form').waitFor();
 assert.equal(await nav.locator('[aria-current=page]').getAttribute('href'),'#settings/patching');
 assert.equal(await page.locator('#breadcrumb').textContent(),'Workspace / Settings / Patch policy');
 assert.equal(await page.title(),'Patch policy · Settings · Mr Patchy');
 assert.deepEqual(await nav.locator('.settings-nav-group > h2').allTextContents(),['Patching & fleet','AI & security','Platform','Alerts & access','Elsewhere']);
 if(capture)await capture('settings-section-navigation');
 // The filter narrows the navigation by familiar terms; Enter opens the first match.
 const filter=page.locator('#settings-nav-filter');
 await filter.fill('mysql');
 assert.deepEqual(await nav.locator('a[href^="#settings/"]:visible').evaluateAll(items=>items.map(a=>a.getAttribute('href'))),['#settings/database']);
 await filter.press('Enter');
 await page.locator('#database-form').waitFor();
 assert.equal(await nav.locator('[aria-current=page]').getAttribute('href'),'#settings/database');
 // Back/Forward follow the stable routes.
 await page.goBack();
 await page.locator('#patch-settings-form').waitFor();
 await page.goForward();
 await page.locator('#database-form').waitFor();
 // A direct deep link to a section still works after a reload.
 await page.goto(url('/#settings/https'));await page.reload();
 await page.locator('#tls-button').waitFor();
 assert.equal(await page.locator('.settings-nav [aria-current=page]').getAttribute('href'),'#settings/https');

 // AI settings are split into focused pages, nested under AI & models while it is open.
 await page.locator('.settings-nav a[href="#settings/ai"]').click();
 await page.locator('#ai-model-form').waitFor();
 const sub=nav.locator('.settings-subnav a');
 assert.deepEqual(await sub.allTextContents(),['Connection & model','Usage limits','Spend reports','Where AI is used']);
 assert.equal(await nav.locator('[aria-current=page]').getAttribute('href'),'#settings/ai');
 assert.equal(await page.locator('#ai-settings-form').count(),0,'usage limits are on their own page');
 assert.equal(await page.locator('#ai-spend-history').count(),0,'spend reports are on their own page');
 await page.locator('#ai-status-summary').getByRole('link',{name:'Change usage limits'}).click();
 await page.locator('#ai-settings-form').waitFor();
 assert.equal(await nav.locator('[aria-current=page]').getAttribute('href'),'#settings/ai/limits');
 assert.equal(await page.locator('#breadcrumb').textContent(),'Workspace / Settings / AI & models / Usage limits');
 assert.equal(await page.title(),'Usage limits · AI & models · Settings · Mr Patchy');
 assert.equal(await page.locator('#ai-model').count(),0,'the model picker stays on Connection & model');
 await sub.filter({hasText:'Spend reports'}).click();
 await page.locator('#ai-spend-purpose').waitFor();
 await sub.filter({hasText:'Where AI is used'}).click();
 await page.locator('#ai-connection-inventory h2').waitFor();
 await page.goBack();await page.locator('#ai-spend-history').waitFor();
 // An unknown AI page falls back to Connection & model without a dead end.
 await page.goto(url('/#settings/ai/nope'));
 await page.locator('#ai-model-form').waitFor();
 assert.equal(await page.evaluate(()=>location.hash),'#settings/ai');
 // Searching the index finds AI pages by what they hold.
 await page.goto(url('/#settings'));
 await page.locator('#settings-search').fill('daily cap');
 assert.deepEqual(await page.locator('#settings-hub .settings-row-name').allTextContents(),['AI & models › Usage limits']);
 await page.locator('#settings-search').fill('csv');
 await page.locator('#settings-hub a[href="#settings/ai/spend"]').click();
 await page.locator('#ai-spend-history').waitFor();
 // Other sections have no sub-pages.
 await page.locator('.settings-nav a[href="#settings/history"]').click();
 await page.locator('[name=history_days]').waitFor();
 assert.equal(await nav.locator('.settings-subnav').count(),0);

 // Narrow screens: one scrolling row of sections, the current one in view, no page overflow.
 for(const width of [320,390,768]){
  await page.setViewportSize({width,height:900});
  await page.goto(url('/#settings/recovery'));
  await page.getByRole('heading',{name:/Recovery readiness/}).waitFor();
  const layout=await page.evaluate(()=>{const nav=document.querySelector('.settings-nav'),current=nav.querySelector('[aria-current=page]').getBoundingClientRect(),box=nav.getBoundingClientRect();
   return {overflow:document.documentElement.scrollWidth>innerWidth,row:nav.scrollHeight<=nav.clientHeight+2,visible:current.left>=box.left-1&&current.right<=box.right+1};});
  assert.deepEqual(layout,{overflow:false,row:true,visible:true},'settings navigation at '+width+'px');
  if(capture&&width===390)await capture('settings-section-navigation-mobile');
 }
 await page.setViewportSize({width:1440,height:1000});
};
