const assert=require('assert/strict');
module.exports=async page=>{
 const size=page.viewportSize();
 await page.goto(new URL('/#servers',page.url()).href);
 await page.locator('#time-to-fix').click();
 const result=page.locator('#timing-results');
 await result.filter({hasText:'valid exposures'}).waitFor();
 assert.match(await result.innerText(),/No effective fixes verified/);
 assert.match(await result.locator('.timing-inventory').innerText(),/Inventory checked .+on or after .+Each page and export checks again/);
 await page.setViewportSize({width:320,height:810});
 await result.locator('[data-timing=fixed]').click();
 await result.locator('[data-timing=fixed][aria-pressed=true]').waitFor();
 assert.ok(await page.locator('#modal').evaluate(node=>node.scrollWidth<=node.clientWidth+1));
 const [download]=await Promise.all([page.waitForEvent('download'),page.locator('#timing-download').click()]);
 const stream=await download.createReadStream();stream.setEncoding('utf8');
 let text='';
 for await(const part of stream)text+=part;
 const data=JSON.parse(text);
 assert.ok(data.inventory_fresh_after>0&&data.inventory_fresh_after<data.inventory_checked_at);
 assert.equal(data.definition_version,2);assert.equal(data.bucket,'fixed');
 assert.equal(data.matching_rows,data.fixed);assert.equal(data.effective_fix_verified,0);
 assert.ok(data.items.every(i=>i.category==='fixed'));
 const pattern='**/api/cve-exposure/timing?*';
 const fixture=async route=>{
  const selected=new URL(route.request().url()).searchParams.get('inspect_id');
  const item={id:'chosen',name:'Lab',host_id:'lab',advisory_id:'Example',package:'libc',category:'fixed',
   reboot_state:'required',reboot_observed:data.as_of,first_affected_at:data.as_of-60,last_observed_at:data.as_of,
   first_affected_version:'1',resolved_at:data.as_of,resolved_version:'2',duration_seconds:60};
  if(selected==='chosen')item.boot_change={before:data.as_of-10,after:data.as_of};
  if(selected==='chosen')item.installed_source={state:'matches_resolution',version:'2<img src=x>',binary_count:2,reboot_marker:'binary_listed',kernel_release:'name_matches'};
  await route.fulfill({json:{...data,matching_rows:1,items:[item]}});
 };
 await page.route(pattern,fixture);
 try{
  await result.locator('[data-timing=fixed]').click();
  await result.getByRole('button',{name:'Check installed source'}).click();
  await result.locator('.installed-source').waitFor();
  assert.match(await result.innerText(),/Installed source matches the resolved version.*2<img src=x>/);
  assert.match(await result.innerText(),/Boot identity changed between/);
  assert.match(await result.locator('.kernel-attribution').innerText(),/build and fix remain unverified/);
  assert.match(await result.locator('.reboot-attribution').innerText(),/pending reboot names an installed binary/);
  assert.equal(await result.locator('.installed-source img').count(),0);
  assert.ok(await page.locator('#modal').evaluate(node=>node.scrollWidth<=node.clientWidth+1));
  const [selected]=await Promise.all([page.waitForEvent('download'),page.locator('#timing-download').click()]);
  const input=await selected.createReadStream();input.setEncoding('utf8');
  let contents='';for await(const part of input)contents+=part;
  assert.equal(JSON.parse(contents).items[0].installed_source.binary_count,2);
  assert.equal(JSON.parse(contents).items[0].installed_source.reboot_marker,'binary_listed');
  assert.equal(JSON.parse(contents).items[0].installed_source.kernel_release,'name_matches');
  assert.equal(JSON.parse(contents).items[0].boot_change.after,data.as_of);
 }finally{await page.unroute(pattern,fixture);}
 await page.locator('#close-modal').click();
 await page.setViewportSize(size);
};
