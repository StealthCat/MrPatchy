const assert=require('assert/strict');
// Settings → AI shows the daily-cap headroom the proposed controls would leave (#2782).
// The uncapped and unchanged-spend cases use the real server preview. The exhausted case
// substitutes a fixed preview result so the warning is checked without seeding ledger rows.
module.exports=async(page,capture)=>{
 const reset=1793491200;
 const exhausted={cap_usd:'0.3',counted_usd:'0.4',remaining_usd:'0',next_reset:reset,exhausted:true,remaining_change_usd:'-0.6',
  note:'Counted spend uses the same conservative ledger total as admission. Estimates are not provider invoices.'};
 const route=async r=>{const response=await r.fetch();const body=await response.json();
  const sent=JSON.parse(r.request().postData()||'{}');
  await r.fulfill({response,json:{...body,budget_after:sent.ai_daily_cap_usd===0.3?exhausted:body.budget_after}});};
 await page.route('**/api/settings/ai/preview',route);
 try{
  await page.goto(new URL('/#settings/ai/limits',page.url()).href);await page.reload();
  const form=page.locator('#ai-settings-form'),panel=page.locator('#ai-control-effects');
  const mode=form.locator('[name=ai_control_mode]'),cap=form.locator('[name=ai_daily_cap_usd]');
  await mode.waitFor();
  const original=await mode.inputValue();
  // An uncapped proposal shows no headroom line.
  await mode.selectOption('rate');
  await panel.locator('.ai-control-effects-list, strong').first().waitFor();
  await page.waitForTimeout(400);
  assert.equal(await panel.locator('.ai-budget-after').count(),0);
  // A capped proposal shows the real headroom from the server preview.
  await mode.selectOption('daily_cap');
  await cap.fill('2');
  const note=panel.locator('.ai-budget-after');
  await note.waitFor();
  await page.waitForFunction(()=>/of \$2\b/.test(document.querySelector('#ai-control-effects .ai-budget-after')?.innerText||''));
  let text=await note.innerText();
  assert.match(text,/Daily-cap headroom after saving: \$[0-9.]+ of \$2 \(counted \$[0-9.]+\)/);
  assert.equal(await note.getAttribute('data-exhausted'),'false');
  assert.doesNotMatch(text,/Saving leaves no daily-cap headroom/);
  // A cap below counted spend warns that capped work waits for the reset.
  await cap.fill('0.3');
  await page.waitForFunction(()=>document.querySelector('#ai-control-effects .ai-budget-after')?.dataset.exhausted==='true');
  text=await note.innerText();
  assert.match(text,/Daily-cap headroom after saving: \$0 of \$0\.3 \(counted \$0\.4\) · \$0\.6 less than now/);
  assert.match(text,/Saving leaves no daily-cap headroom\. Capped AI work waits until the reset at .+ or until counted spend is released\./);
  assert.match(text,/Estimates are not provider invoices/);
  await capture('settings-ai-budget-after');
  await mode.selectOption(original);
 }finally{await page.unroute('**/api/settings/ai/preview',route);}
};
