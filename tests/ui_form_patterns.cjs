const assert=require('assert/strict');
const fs=require('fs');
const path=require('path');
// Browsers compile a pattern attribute with the v flag and ignore one that does not compile,
// which silently drops client-side validation (#3422).
module.exports=async page=>{
 const folder=path.resolve(__dirname,'..','app','static');let checked=0;
 for(const file of fs.readdirSync(folder).filter(name=>name.endsWith('.js'))){
  for(const match of fs.readFileSync(path.join(folder,file),'utf8').matchAll(/pattern="([^"]*)"/g)){
   if(match[1].includes("'+"))continue; // built from a fixed confirmation word at run time
   const source=match[1].replace(/\\\\/g,'\\');checked++;
   assert.doesNotThrow(()=>new RegExp(source,'v'),file+' renders an invalid pattern: '+source);
  }
 }
 assert.ok(checked>20,'pattern attributes were not found');
 const go=async hash=>{await page.evaluate(h=>{location.hash=h;return render();},hash);};
 const warnings=[],listen=message=>{if(/Pattern attribute value/.test(message.text()))warnings.push(message.text());};
 let writes=0;const count=request=>{if(request.method()==='PUT'&&new URL(request.url()).pathname==='/api/users')writes++;};
 page.on('console',listen);page.on('request',count);
 try{
  await go('#users');await page.locator('#new-user').click();
  const name=page.locator('#modal [name=username]');await name.waitFor();
  await name.fill('bad name!');
  assert.equal(await name.evaluate(field=>field.validity.patternMismatch),true,'an invalid username passes the browser check');
  await page.locator('#modal [name=password]').fill('pattern-test-password-long');await page.locator('#modal [name=confirm_password]').fill('pattern-test-password-long');
  await page.locator('#modal-body button[type=submit], #modal-body button.primary').first().click();
  assert.equal(await page.locator('#modal').evaluate(dialog=>dialog.open),true);
  assert.equal(writes,0,'an invalid username was sent to the server');
  await name.fill('good.name-1_x');
  assert.equal(await name.evaluate(field=>field.validity.valid),true,'a valid username is refused');
  await page.locator('#close-modal').click();
  await go('#notifications');
  const source=page.locator('#notification-filters [name=source]');await source.waitFor();
  await source.fill('Bad Source');
  assert.equal(await source.evaluate(field=>field.validity.patternMismatch),true,'an invalid source passes the browser check');
  await source.fill('job-notifications.v2_x');
  assert.equal(await source.evaluate(field=>field.validity.valid),true,'a valid source is refused');
  await source.fill('');
  assert.deepEqual(warnings,[]);
 }finally{
  page.off('console',listen);page.off('request',count);
  if(await page.locator('#modal').evaluate(dialog=>dialog.open))await page.locator('#close-modal').click();
  await go('#overview');
 }
};
