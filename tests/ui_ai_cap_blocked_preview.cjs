const assert=require('assert/strict');
// Settings → AI shows work the current daily cap blocks, and how much the proposed
// controls would fit, in the live effects panel (#2753). The blocked rows come from the
// server preview; this module substitutes a fixed preview summary so the rendering is
// checked without seeding blocked work through the browser.
module.exports=async(page,capture)=>{
 const summary={investigations:{blocked:2,would_fit:1,quote_unknown:1},update_scores:{blocked:3,would_fit:3,quote_unknown:0},
  proposed_daily_cap_usd:'1.00',note:'Saving does not unblock this work. After saving, use Retry blocked investigations or Retry blocked scores.'};
 const route=async r=>{const response=await r.fetch();const body=await response.json();
  await r.fulfill({response,json:{...body,cap_blocked:body.cap_blocked??(JSON.parse(r.request().postData()||'{}').ai_daily_cap_usd===1?summary:null)}});};
 await page.route('**/api/settings/ai/preview',route);
 try{
  await page.goto(new URL('/#settings/ai/limits',page.url()).href);await page.reload();
  const form=page.locator('#ai-settings-form'),panel=page.locator('#ai-control-effects');
  const mode=form.locator('[name=ai_control_mode]'),cap=form.locator('[name=ai_daily_cap_usd]');
  await mode.waitFor();
  await mode.selectOption('daily_cap');
  await cap.fill('1');
  const note=panel.locator('.ai-cap-blocked');
  await note.waitFor();
  const text=await note.innerText();
  assert.match(text,/Work blocked because its reservation exceeds the whole daily cap/);
  assert.match(text,/2 investigations blocked · 1 would fit under \$1\.00\/day · 1 without a recorded reservation/);
  assert.match(text,/3 update scores blocked · 3 would fit under \$1\.00\/day/);
  assert.doesNotMatch(text,/3 update scores blocked[^\n]*without a recorded reservation/);
  assert.match(text,/Saving does not unblock this work/);
  await capture('settings-ai-cap-blocked');
  // Without blocked work the panel shows no note.
  await cap.fill('2');
  await panel.getByText('$2',{exact:false}).waitFor();
  assert.equal(await panel.locator('.ai-cap-blocked').count(),0);
 }finally{await page.unroute('**/api/settings/ai/preview',route);}
};
