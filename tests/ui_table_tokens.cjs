const assert=require('assert/strict');
// Narrow tables may wrap long paths, but must not split a status word or a date in the middle (#3425).
module.exports=async(page,host='unlisted-server')=>{
 const now=Date.now()/1000,long='/usr/local/bin/'+'a/very/deep/path/'.repeat(8)+'binary-with-long-name';
 const findings=['pending','unknown','error','high'].map((verdict,index)=>({id:String(index).repeat(64),host_id:host,executable:index%2?'/usr/local/bin/tool':long,last_seen:now-index*3600,verdict,retry_state:null,next_at:0}));
 const history=[0,1,2].map(index=>({observed:now-index*86400,recorded:now,name:index?'openssl':'a-package-with-an-extraordinarily-long-name-libfoo-bar-baz-dev-dbgsym',host_id:host,action:'upgraded',before:['1.0-1'],after:['1.1-1'],state_before:'',state_after:'',source:'inventory',actor:'',job_id:'',assessment:null}));
 const triage=route=>route.fulfill({json:findings}),changes=route=>route.fulfill({json:{items:history,more:false}});
 await page.route('**/api/investigations?*',triage);await page.route('**/api/package-history?*',changes);
 const go=async hash=>{await page.evaluate(h=>{location.hash=h;return render();},hash);};
 // Every whitespace-separated token of the matched cells must sit on one line.
 const split=selector=>page.locator(selector).evaluateAll(cells=>{const broken=[];
  for(const cell of cells){const walker=document.createTreeWalker(cell,NodeFilter.SHOW_TEXT);
   for(let node=walker.nextNode();node;node=walker.nextNode())for(const match of node.data.matchAll(/\S+/g)){
    const range=document.createRange();range.setStart(node,match.index);range.setEnd(node,match.index+match[0].length);
    if(new Set([...range.getClientRects()].map(rect=>Math.round(rect.top))).size>1)broken.push(match[0]);}}
  return broken;});
 const viewport=page.viewportSize();
 try{
  for(const width of [390,1440]){
   await page.setViewportSize({width,height:width===390?844:1000});
   await go('#triage-queue');await page.locator('#triage-queue-results tbody tr').first().waitFor();
   assert.deepEqual(await split('#triage-queue-results td:last-child, #triage-queue-results td small'),[],'triage text is split at '+width);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'the triage queue scrolls sideways at '+width);
   const path=await page.locator('#triage-queue-results td:first-child').first().evaluate(cell=>({inside:cell.getBoundingClientRect().width<=cell.closest('.table-wrap').clientWidth,lines:cell.querySelector('code').getClientRects().length}));
   assert.equal(path.inside,true);if(width===390)assert.ok(path.lines>1,'a long executable path no longer wraps');
   await go('#history');await page.locator('#package-history-table tbody tr').first().waitFor();
   assert.deepEqual(await split('#package-history-table td:first-child'),[],'history dates are split at '+width);
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true,'package history scrolls sideways at '+width);
  }
 }finally{
  await page.setViewportSize(viewport);
  await page.unroute('**/api/investigations?*',triage);await page.unroute('**/api/package-history?*',changes);
  await go('#overview');
 }
};
