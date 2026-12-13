const assert=require('assert/strict');
// Saved fleet queries filtered by open CVE exposure (#2150): the form normalises and stores the CVE,
// the list describes it, results state the coverage semantics, and the form fits narrow screens.
module.exports=async(page,capture)=>{
 const url=path=>new URL(path,page.url()).href;
 await page.goto(url('/#servers'));
 const queries=page.locator('#saved-fleet-queries');
 await queries.getByRole('heading',{name:'Saved queries'}).waitFor();
 await queries.getByRole('button',{name:'+ New saved query'}).click();
 const form=page.locator('#fleet-query-form');
 await form.getByLabel('Open exposure to CVE').fill(' cve-2024-3094 ');
 await form.locator('[name=name]').fill('UI xz exposure');
 await form.getByRole('button',{name:'Create saved query'}).click();
 const row=queries.locator('tr',{hasText:'UI xz exposure'});
 await row.waitFor();
 assert.match(await row.textContent(),/open exposure to CVE-2024-3094/);
 const stored=(await (await page.request.get(url('/api/fleet/queries'))).json()).find(q=>q.name==='UI xz exposure');
 assert.deepEqual(stored.filter,{os:'',package:'',state:'',enabled:null,updates_only:false,overdue_only:false,cve:'CVE-2024-3094'});
 await row.getByRole('button',{name:'Run'}).click();
 const results=page.locator('#fleet-query-results');
 await results.filter({hasText:'matching servers'}).waitFor();
 assert.match(await results.textContent(),/Servers never scanned, or whose scans did not include the package, do not match/);
 if(capture)await capture('saved-query-cve-results',false);
 const [download]=await Promise.all([page.waitForEvent('download'),page.locator('#export-query-page').click()]);
 const stream=await download.createReadStream();let text='';
 stream.setEncoding('utf8');
 for await(const chunk of stream)text+=chunk;
 const report=JSON.parse(text);
 assert.equal(report.query.id,stored.id);
 assert.equal(report.query.version,stored.version);
 assert.equal(report.offset,0);assert.ok(report.as_of>0);
 await page.locator('#close-modal').click();
 // The edit form shows the stored CVE and fits phone, tablet and desktop widths without horizontal scrolling.
 for(const width of [320,768,1440]){
  await page.setViewportSize({width,height:900});
  await row.getByRole('button',{name:'Edit'}).click();
  assert.equal(await form.getByLabel('Open exposure to CVE').inputValue(),'CVE-2024-3094');
  assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth),'no horizontal scroll at '+width);
  await page.locator('#close-modal').click();
 }
 await page.setViewportSize({width:1440,height:1000});
 await row.getByRole('button',{name:'Delete'}).click();
 await page.getByRole('button',{name:'Delete saved query'}).click();
 await row.waitFor({state:'detached'});
 await queries.getByRole('button',{name:'+ New saved query'}).click();
 await form.locator('[name=name]').fill('Retained checksum');
 await form.locator('[name=sha256]').fill('AB'.repeat(32));
 await form.getByRole('button',{name:'Create saved query'}).click();
 const hash=queries.locator('tr',{hasText:'Retained checksum'});
 await hash.getByRole('button',{name:'Run'}).click();
 await results.filter({hasText:'Historical matches'}).waitFor();
 await page.setViewportSize({width:320,height:850});
 assert.ok(await page.locator('#modal').evaluate(n=>n.scrollWidth<=n.clientWidth+1));
 await page.locator('#close-modal').click();
 await page.setViewportSize({width:1440,height:1000});
 await hash.getByRole('button',{name:'Delete'}).click();
 await page.getByRole('button',{name:'Delete saved query'}).click();
 await hash.waitFor({state:'detached'});
};
