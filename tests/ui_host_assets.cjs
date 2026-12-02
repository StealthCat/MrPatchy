const assert=require('node:assert/strict');
module.exports=async(page,capture)=>{
 const origin=new URL('/',page.url()).href,id='asset-ui';
 const host={id,name:'Asset fixture',address:'192.0.2.43',port:22,state:'online',enabled:true,integrity:[],asset:{tags:[],site:'',owner:'',environment:'',criticality:''},asset_revision:''};
 let conflict=false,viewer=false;const writes=[];
 const list=route=>route.fulfill({json:[host]});
 const summary=route=>route.fulfill({json:{host,system:{},collector:{},counts:{packages:0,held:0,updates:0,overdue:0,unapproved:0,pending_ai:0},jobs:{}}});
 const spool=route=>route.fulfill({json:{status:'unavailable',reason:'No stored counters.'}});
 const identity=async route=>{const response=await route.fetch();const data=await response.json();return route.fulfill({json:{...data,role:viewer?'viewer':'admin'}});};
 const update=route=>{
  const body=route.request().postDataJSON();writes.push(body);
  if(conflict)return route.fulfill({status:409,json:{detail:'Asset details changed. Reload the server before editing again.'}});
  assert.equal(body.expected_revision,host.asset_revision);
  host.asset={...body.asset,tags:[...new Set(body.asset.tags.map(t=>t.toLowerCase()))].sort()};host.asset_revision='saved-revision';
  return route.fulfill({json:{asset:host.asset,asset_revision:host.asset_revision}});
 };
 const routes=[['**/api/hosts',list],['**/api/identity',identity],['**/api/hosts/'+id+'/summary',summary],['**/api/hosts/'+id+'/spool-health',spool],['**/api/hosts/'+id+'/asset',update]];
 for(const [path,handler]of routes)await page.route(path,handler);
 try{
  await page.goto(origin+'#servers/'+id+'/overview');
  const card=page.locator('[data-server-asset]');await card.getByRole('heading',{name:'Asset details'}).waitFor();
  const edit=card.getByRole('button',{name:'Edit asset details'});await edit.focus();await page.keyboard.press('Enter');
  const dialog=page.getByRole('dialog'),form=dialog.locator('#server-asset-form');
  await form.getByLabel('Tags',{exact:true}).fill('Web, backup, Web');
  await form.getByLabel('Site',{exact:true}).fill('London');
  await form.getByLabel('Owner',{exact:true}).fill('<img src=x onerror=alert(1)>');
  await form.getByLabel('Environment',{exact:true}).selectOption('production');
  await form.getByLabel('Criticality',{exact:true}).selectOption('high');
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  if(capture)await capture('asset-editor-'+page.viewportSize().width);
  await form.getByRole('button',{name:'Save asset details'}).click();
  await dialog.waitFor({state:'hidden'});await card.getByText('London',{exact:true}).waitFor();
  assert.equal(writes[0].expected_revision,'');assert.equal(writes[0].asset.criticality,'high');
  assert.equal(await card.locator('img').count(),0);await card.getByText('<img src=x onerror=alert(1)>',{exact:true}).waitFor();
  await page.reload();await card.getByText('London',{exact:true}).waitFor();
  conflict=true;await card.getByRole('button',{name:'Edit asset details'}).click();
  await form.getByLabel('Site',{exact:true}).fill('Unsaved town');
  await form.getByRole('button',{name:'Save asset details'}).click();
  await form.locator('[data-asset-feedback]').filter({hasText:'changed'}).waitFor();
  assert.equal(await form.getByLabel('Site',{exact:true}).inputValue(),'Unsaved town');
  assert.equal(writes[1].expected_revision,'saved-revision');await page.keyboard.press('Escape');
  viewer=true;await page.reload();await card.getByText('London',{exact:true}).waitFor();
  assert.equal(await card.getByRole('button',{name:'Edit asset details'}).count(),0);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  if(capture)await capture('asset-readonly-'+page.viewportSize().width);
 }finally{for(const [path,handler]of routes)await page.unroute(path,handler);}
};
