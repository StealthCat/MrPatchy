const assert=require('assert/strict');

// Trusted repository verification status card on fleet AI activity (#2712).
module.exports=async(page,capture)=>{
  const pattern='**/api/investigation-status/trusted-verification';
  const originalViewport=page.viewportSize();
  let calls=0,release,requestStarted;
  const held=new Promise(resolve=>release=resolve),started=new Promise(resolve=>requestStarted=resolve);
  const populated={pending:88612,awaiting_check:1200,unverified:{mismatch:3,unverified:412},resolved_without_ai:86997,
    top_gaps_sample:{remote_network_activity:150,executable_unowned:240,'custom_<b>gap</b>':2,interpreter_program_unverified:240,ignored:-1,bad:'7'}};
  const routeHandler=async route=>{
    switch(++calls){
      case 1:return route.fulfill({status:503,json:{detail:'Internal fixture details'}});
      case 2:return route.fulfill({json:{pending:0,awaiting_check:0,unverified:{},resolved_without_ai:5,top_gaps_sample:{}}});
      case 3:return route.fulfill({json:populated});
      case 4:return route.fulfill({json:{pending:'many',awaiting_check:-1,unverified:[],resolved_without_ai:1.5,top_gaps_sample:null}});
      default:requestStarted();await held;return route.fulfill({json:populated});
    }
  };
  await page.route(pattern,routeHandler);
  try{
    await page.locator('[data-nav=ai-logs]').click();
    const panel=page.getByRole('region',{name:'Trusted verification before AI',exact:true});
    await panel.getByText('authorizes no response').waitFor();
    assert.equal(calls,0,'the card loads on demand only');
    await panel.getByRole('button',{name:'Load verification status'}).click();
    await panel.getByRole('status').filter({hasText:'Verification status is unavailable'}).waitFor();
    assert.equal(await panel.getByText('Internal fixture details').count(),0);
    assert.equal(await page.locator('#ai-log-table').isVisible(),true);
    await panel.getByRole('button',{name:'Retry verification status'}).click();
    await panel.getByRole('status').filter({hasText:'No process investigation is pending.'}).waitFor();
    assert.equal(await panel.locator('.status-facts').textContent(),'0 pending process investigations0 not yet checked5 resolved without AI');
    assert.equal(await panel.getByRole('table').count(),0);
    assert.equal(await panel.locator('.trusted-verification-gaps').isVisible(),false);
    await panel.getByRole('button',{name:'Refresh verification status'}).click();
    await panel.getByRole('status').filter({hasText:'Point-in-time read.'}).waitFor();
    const facts=await panel.locator('.status-facts span').allTextContents();
    assert.deepEqual(facts.map(t=>t.replace(/ | /g,' ')),['88,612 pending process investigations','1,200 not yet checked','3 content differs from the trusted source','412 not verified','86,997 resolved without AI']);
    const table=panel.getByRole('region',{name:'Most common reasons AI is still needed'});
    const rows=await table.locator('tbody tr').evaluateAll(trs=>trs.map(tr=>[...tr.cells].map(td=>td.firstChild.textContent)));
    // Highest counts first, ties by code; non-positive and non-integer counts are dropped.
    assert.deepEqual(rows,[
      ['Executable not owned by an installed package','240'],
      ['Program run by an interpreter is not a verified script','240'],
      ['Remote network activity','150'],
      ['custom_<b>gap</b>','2'],
    ]);
    assert.equal(await table.locator('code').first().textContent(),'executable_unowned');
    assert.equal(await panel.locator('b').count(),0,'server text renders as text');
    for(const width of [320,768,1440]){
      await page.setViewportSize({width,height:900});
      assert.equal(await table.getByRole('row',{name:/Remote network activity/}).isVisible(),true);
      const wide=await page.evaluate(()=>[...document.querySelectorAll('body *')].filter(e=>e.getBoundingClientRect().right>window.innerWidth+1).slice(0,8).map(e=>e.tagName+'.'+e.className+' '+Math.round(e.getBoundingClientRect().right)));
      assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=window.innerWidth),true,width+' '+JSON.stringify(wide));
      await capture('ai-trusted-verification-'+width);
    }
    // Malformed counts render as Unavailable and hide the reasons table.
    await panel.getByRole('button',{name:'Refresh verification status'}).click();
    await panel.locator('.status-facts').filter({hasText:'Unavailable pending process investigations'}).waitFor();
    assert.equal(await panel.locator('.status-facts').textContent(),'Unavailable pending process investigationsUnavailable not yet checkedUnavailable resolved without AI');
    assert.equal(await panel.locator('.trusted-verification-gaps').isVisible(),false);
    // A late reply after leaving the page must not touch the old card or throw.
    await panel.getByRole('button',{name:'Refresh verification status'}).click();await started;
    const response=page.waitForResponse(pattern);
    await page.locator('[data-nav=overview]').click();
    await page.getByRole('heading',{name:'Fleet overview'}).waitFor();
    release();await response;
    assert.equal(await panel.count(),0);
  }finally{
    release();await page.unroute(pattern,routeHandler);await page.setViewportSize(originalViewport);
  }
};
