const assert=require('assert/strict');
// Saved fleet queries filtered by server asset details (#2434): the form trims and stores owner and site,
// stores only the set fields, describes them in the list, re-fills them on edit and fits narrow screens.
module.exports=async(page,capture)=>{
 const url=path=>new URL(path,page.url()).href;
 await page.goto(url('/#servers'));
 const queries=page.locator('#saved-fleet-queries');
 await queries.getByRole('heading',{name:'Saved queries'}).waitFor();
 await queries.getByRole('button',{name:'+ New saved query'}).click();
 const form=page.locator('#fleet-query-form');
 await form.locator('[name=name]').fill('UI payments production');
 await form.getByLabel('Owner is').fill('  payments  ');
 await form.getByLabel('Site is').fill('lon1');
 await form.getByLabel('Environment').selectOption('production');
 await form.getByLabel('Criticality').selectOption('critical');
 assert.match(await form.textContent(),/Servers without that detail do not match/);
 await form.getByRole('button',{name:'Create saved query'}).click();
 const row=queries.locator('tr',{hasText:'UI payments production'});
 await row.waitFor();
 assert.match(await row.textContent(),/owner is “payments” · site is “lon1” · environment is production · criticality is critical/);
 const stored=(await (await page.request.get(url('/api/fleet/queries'))).json()).find(q=>q.name==='UI payments production');
 assert.deepEqual(stored.filter,{os:'',package:'',state:'',enabled:null,updates_only:false,overdue_only:false,
  owner:'payments',site:'lon1',environment:'production',criticality:'critical'});
 await row.getByRole('button',{name:'Run'}).click();
 const results=page.locator('#fleet-query-results');
 await results.filter({hasText:'matching servers'}).waitFor();
 if(capture)await capture('saved-query-asset-results',false);
 await page.locator('#close-modal').click();
 for(const width of [320,768,1440]){
  await page.setViewportSize({width,height:900});
  await row.getByRole('button',{name:'Edit'}).click();
  assert.equal(await form.getByLabel('Owner is').inputValue(),'payments');
  assert.equal(await form.getByLabel('Site is').inputValue(),'lon1');
  assert.equal(await form.getByLabel('Environment').inputValue(),'production');
  assert.equal(await form.getByLabel('Criticality').inputValue(),'critical');
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth),'no horizontal scroll at '+width);
  await page.locator('#close-modal').click();
 }
 await page.setViewportSize({width:1440,height:1000});
 // Clearing every asset field stores none of them, so the definition stays readable by earlier releases.
 await row.getByRole('button',{name:'Edit'}).click();
 await form.getByLabel('Owner is').fill('');await form.getByLabel('Site is').fill('');
 await form.getByLabel('Environment').selectOption('');await form.getByLabel('Criticality').selectOption('');
 await form.getByRole('button',{name:'Save changes'}).click();
 await row.filter({hasText:'All active servers'}).waitFor();
 const cleared=(await (await page.request.get(url('/api/fleet/queries'))).json()).find(q=>q.name==='UI payments production');
 assert.deepEqual(cleared.filter,{os:'',package:'',state:'',enabled:null,updates_only:false,overdue_only:false});
 await row.getByRole('button',{name:'Delete'}).click();
 await page.getByRole('button',{name:'Delete saved query'}).click();
 await row.waitFor({state:'detached'});
};
