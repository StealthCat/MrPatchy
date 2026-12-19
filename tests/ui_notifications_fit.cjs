const assert=require('assert/strict');

module.exports=async(page,capture)=>{
  const original=page.viewportSize();
  const items=Array.from({length:8},(_,i)=>({
    id:String(i).repeat(64),revision:1,source:'patch_schedules',severity:i?'high':'medium',
    host_id:'4d222084-e047-4fdc-bee9-b0fb0b36a7da',created:1760000000,lifecycle:i?'resolved':'active',
    reason:i?i===1?'High patch window missed. Waiting for an online server with fresh telemetry and no integrity findings.':'Long'.repeat(500):'7 scheduled runs failed, were blocked, or missed their start window. Review Patch schedules and Activity.',
    deep_link:'#activity',read:false,dismissed:false
  }));
  let total=105,attempts=0,batch;
  const routes=[
    ['**/api/notifications/unread-count',r=>r.fulfill({json:{unread:total}})],
    [/\/api\/notifications\?/,r=>r.fulfill({json:{items:total?items:[],total,more:total>8}})],
    ['**/api/notifications/read-batch',r=>{batch=r.request().postDataJSON().items;return r.fulfill({json:{marked:batch.length}});}],
    ['**/api/notifications/dismiss-all',r=>{
      assert.equal(r.request().method(),'POST');
      if(++attempts===1)return r.fulfill({status:503,json:{detail:'Please retry dismissal'}});
      total=0;return r.fulfill({json:{dismissed:105}});
    }]
  ];
  try{
    for(const args of routes)await page.route(...args);
    await page.evaluate(()=>{window.NotificationShell.reset();window.NotificationShell.start();});
    const panel=page.locator('#notification-panel'),dismiss=panel.getByRole('button',{name:'Dismiss all'});
    await page.locator('#notification-button').click();
    await panel.locator('.notification-item').first().waitFor();
    for(const [width,height] of [[1440,900],[761,700],[760,700],[696,734],[660,600],[641,600],[360,640],[320,568],[640,360],[1280,734]]){
      await page.setViewportSize({width,height});
      await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done(true)))));
      const bounds=await panel.evaluate(p=>{
        const b=p.getBoundingClientRect();
        return [p.scrollWidth-p.clientWidth,p.scrollHeight-p.clientHeight,b.left>=0,b.right<=innerWidth,b.bottom<=innerHeight];
      });
      assert.deepEqual(bounds,[0,0,true,true,true],String(width));
      assert.ok(await dismiss.isVisible());
      assert.ok(await panel.locator('.notification-center-link').isVisible());
      if(height>=640)assert.ok(await panel.locator('.notification-item:visible').count()>0);
      await capture('notifications-fit-'+width,false);
    }
    const shown=await panel.locator('.notification-item:visible').count();
    assert.ok(shown<8);
    await panel.locator('#notification-read-shown').click();
    await page.waitForFunction(()=>document.querySelector('#notification-status').textContent.includes('marked read'));
    assert.deepEqual(batch,items.slice(0,shown).map(({id,revision})=>({id,revision})));
    await dismiss.click();
    await page.waitForFunction(()=>document.querySelector('#notification-status').textContent.includes('Please retry'));
    assert.ok(await dismiss.isEnabled());
    await dismiss.click();
    await panel.getByText('All caught up.').waitFor();
    assert.equal(attempts,2);
    assert.ok(await dismiss.isDisabled());
    assert.ok(await page.locator('#notification-badge').isHidden());
  }finally{
    await page.evaluate(()=>window.NotificationShell.reset());
    for(const args of routes)await page.unroute(...args);
    await page.setViewportSize(original);
  }
};
