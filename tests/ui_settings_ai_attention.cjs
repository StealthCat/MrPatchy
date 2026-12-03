const assert=require('assert/strict');
// Critical AI state stays visible from the AI landing page (#1975): provider backoff, blocked
// update scores and a reached daily cap are summarized on Connection & model with a link to the
// Usage limits page that resolves them. Nothing shows when none applies, and values are escaped.
module.exports=async(page,capture)=>{
 const url=path=>new URL(path,page.url()).href,now=Date.now()/1000;let state='critical';
 const patch=json=>state==='critical'?{...json,ai_control_mode:'daily_cap',ai_scoring_blocked:3,
  ai_provider_backoff:{blocked:true,failures:4,next_at:now+900,updated_at:now-60,reason:'Provider HTTP 429',revision:'r1'},
  ai_budget:{...(json.ai_budget||{}),mode:'daily_cap',enabled:true,cap_usd:'10.00',counted_usd:'10.250000',remaining_usd:'0.000000',next_reset:now+3600,next_reset_authoritative:true}}
  :state==='hostile'?{...json,ai_control_mode:'rate_and_daily',ai_scoring_blocked:'<img src=x onerror=window.__attentionInjected=true>',
  ai_provider_backoff:{blocked:true,failures:'<b>4</b>',next_at:now+900},
  ai_budget:{...(json.ai_budget||{}),enabled:true,cap_usd:'<i>cap</i>',counted_usd:'<img src=x onerror=window.__attentionInjected=true>',remaining_usd:'0',next_reset:null}}
  :state==='disabled-cap'?{...json,ai_control_mode:'daily_cap',ai_scoring_blocked:0,ai_provider_backoff:{blocked:false},
  ai_budget:{...(json.ai_budget||{}),enabled:false,remaining_usd:'0.000000'}}
  :{...json,ai_scoring_blocked:0,ai_provider_backoff:{blocked:false}};
 const handler=async route=>{if(route.request().method()!=='GET')return route.fallback();const response=await route.fetch();return route.fulfill({response,json:patch(await response.json())});};
 await page.route(/\/api\/settings$/,handler);
 try{
  await page.setViewportSize({width:1440,height:1000});
  await page.goto(url('/#settings/ai'));await page.reload();
  const notice=page.locator('#ai-attention');
  await notice.waitFor();
  // It leads the landing page, above the pause control and the connection forms.
  assert.equal(await page.evaluate(()=>document.querySelector('#settings-section').firstElementChild.id),'ai-attention');
  assert.deepEqual(await notice.locator('li').evaluateAll(items=>items.map(li=>li.dataset.attention)),['provider-backoff','scoring-blocked','cap-reached']);
  const text=await notice.innerText();
  assert.match(text,/Needs attention/);
  assert.match(text,/Provider backoff active · 4 consecutive transient failure\(s\) · next eligible /);
  assert.match(text,/3 update scores are blocked by a non-transient AI provider failure/);
  assert.match(text,/Daily AI spend cap reached · counted \$10\.250000 of \$10\.00; capped AI work waits for the reset at /);
  // The landing page summarizes; it does not grow the controls that live on Usage limits.
  assert.equal(await page.locator('#provider-backoff-clear, #scoring-blocked-retry, #ai-settings-form').count(),0);
  if(capture)await capture('settings-ai-attention');
  // Each summary is reachable at phone, tablet and desktop widths without page overflow.
  for(const width of [390,768,1440]){
   await page.setViewportSize({width,height:900});
   const layout=await page.evaluate(()=>{const box=document.querySelector('#ai-attention').getBoundingClientRect();return {overflow:document.documentElement.scrollWidth>innerWidth,inside:box.left>=0&&box.right<=innerWidth+1};});
   assert.deepEqual(layout,{overflow:false,inside:true},'attention summary at '+width+'px');
  }
  await page.setViewportSize({width:1440,height:1000});
  // Keyboard users reach the resolving page from the summary with a visible focus ring.
  const link=notice.getByRole('link',{name:'Review and resolve on Usage limits →'});
  await link.focus();await page.keyboard.press('Tab');await page.keyboard.press('Shift+Tab');
  assert.equal(await link.evaluate(a=>a===document.activeElement&&getComputedStyle(a).outlineStyle!=='none'),true);
  await page.keyboard.press('Enter');
  await page.locator('#ai-settings-form').waitFor();
  assert.equal(await page.evaluate(()=>location.hash),'#settings/ai/limits');
  assert.equal(await page.locator('.settings-nav [aria-current=page]').getAttribute('href'),'#settings/ai/limits');
  // The resolving controls are where the summary points.
  await page.locator('#provider-backoff-clear').waitFor();
  await page.locator('#scoring-blocked-retry').waitFor();
  // Back returns to the landing page with the summary intact.
  await page.goBack();
  await notice.waitFor();
  // Values from the server are text, never markup.
  state='hostile';await page.reload();await notice.waitFor();
  assert.equal(await notice.locator('img, b, i').count(),0);
  assert.equal(await page.evaluate(()=>window.__attentionInjected===true),false);
  assert.match(await notice.innerText(),/waits for the next reset/);
  // A disabled budget is not reported as a reached cap; with nothing critical, no summary renders.
  for(const quiet of ['disabled-cap','quiet']){
   state=quiet;await page.reload();await page.locator('#ai-status-summary').waitFor();
   assert.equal(await page.locator('#ai-attention').count(),0,quiet);
  }
 }finally{
  await page.unroute(/\/api\/settings$/,handler);
  await page.setViewportSize({width:1440,height:1000});
 }
};
