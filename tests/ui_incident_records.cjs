const assert=require('assert/strict');
module.exports=async page=>{
 const host=await page.evaluate(async()=>(await (await fetch('/api/hosts')).json())[0].id);
 const base='**/api/hosts/*/security/incidents',one=base+'/record-case',records=one+'/suppressions';
 const finding={path:'/tmp/<img src=x>',sha256:'a'.repeat(64)},fingerprint_digest='b'.repeat(64);
 let submitted,revoked,refuse=true;
 const routes=[
  [base+'?offset=0',r=>r.fulfill({json:{items:[{id:'record-case',state:'open',updated:1,evidence:finding}],more:false}})],
  [one+'/case',r=>r.fulfill({json:{owner:'admin',revision:1}})],
  [records+'?include_evidence=true',r=>r.fulfill({json:{finding,fingerprint_digest,as_of:1700000000,items:[{verified:false}]}})],
  [records,r=>{
   submitted=r.request().postDataJSON();
   if(refuse)return r.fulfill({status:409,json:{detail:'Detection changed'}});
   return r.fulfill({json:{...submitted,id:'r1',verified:true,state:'active',created_at:1,created_by:'admin',fingerprint:finding,digest:'c'.repeat(64),evaluation:{outcome:'suppressed',reason:'Matches'}}});
  }],
  [records+'/r1/revoke',r=>{
   revoked=r.request().postDataJSON();
   return r.fulfill({json:{...submitted,id:'r1',verified:true,state:'revoked',created_by:'admin',created_at:1,revoked_by:'admin',revoked_at:2,revoke_note:revoked.note,fingerprint:finding,evaluation:{outcome:'revoked',reason:'No longer active'}}});
  }]
 ];
 try{
  for(const pair of routes)await page.route(...pair);
  await page.goto(new URL('/#servers/'+encodeURIComponent(host)+'/security',page.url()).href);
  await page.locator('#security-incidents').getByRole('button',{name:'Incident case'}).click();
  const panel=page.locator('#incident-records');
  await panel.locator('summary').first().click();
  await panel.getByText(/failed verification/).waitFor();
  assert.equal(await panel.locator('img').count(),0);
  await panel.getByLabel('Record owner').selectOption({label:'admin'});
  await panel.getByLabel('Expires in days').fill('2');
  await panel.getByLabel('Justification').fill('Confirmed test fixture');
  const create=panel.getByRole('button',{name:'Create suppression record'});
  await create.click();
  await panel.getByRole('status').filter({hasText:'Detection changed'}).waitFor();
  assert.equal(await panel.getByLabel('Justification').inputValue(),'Confirmed test fixture');
  assert.deepEqual(submitted.server_ids,[host]);
  assert.equal(submitted.expected_fingerprint,fingerprint_digest);
  assert.ok(submitted.expires_at>=1700172800&&submitted.expires_at<1700172860);
  refuse=false;
  await create.click();
  await panel.getByLabel('Revocation reason').fill('Review ended early');
  await panel.getByRole('button',{name:'Revoke record'}).click();
  await panel.getByText(/Revoked by admin/).waitFor();
  assert.deepEqual(revoked,{expected_digest:'c'.repeat(64),note:'Review ended early'});
  await create.waitFor();
  assert.equal(await panel.locator('img').count(),0);
 }finally{
  await page.keyboard.press('Escape');
  for(const pair of routes)await page.unroute(...pair);
 }
};
