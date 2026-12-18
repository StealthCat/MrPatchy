const assert=require('assert/strict');
const fs=require('fs');
const path=require('path');
// The style-src 'self' policy discards inline style attributes, so layout rules must come from classes (#3423).
module.exports=async page=>{
 const folder=path.resolve(__dirname,'..','app','static');
 for(const file of fs.readdirSync(folder).filter(name=>/\.(js|html)$/.test(name)))
  assert.equal(/\sstyle=["'`]/.test(fs.readFileSync(path.join(folder,file),'utf8')),false,file+' renders an inline style attribute');
 const go=async hash=>{await page.evaluate(h=>{location.hash=h;return render();},hash);};
 const blocked=[],listen=message=>{if(/Content Security Policy/.test(message.text()))blocked.push(message.text());};
 page.on('console',listen);
 try{
  await go('#settings/tokens');
  const access=page.locator('#service-token-form [name=access], form [name=access]').first();await access.waitFor();
  await access.selectOption('selected');
  const options=page.locator('#token-options');await options.waitFor({state:'visible'});
  const style=await options.evaluate(node=>{const rem=parseFloat(getComputedStyle(document.documentElement).fontSize),s=getComputedStyle(node);return {limit:parseFloat(s.maxHeight)/rem,overflow:s.overflowY,wrap:s.overflowWrap,height:node.getBoundingClientRect().height,rem};});
  assert.equal(style.limit,14,'the server list has no height limit');assert.equal(style.overflow,'auto');assert.equal(style.wrap,'anywhere');
  assert.ok(style.height<=14*style.rem+1);
  // The shared classes that replaced the other attributes carry the same declarations.
  const shared=await page.evaluate(()=>{const probe=document.createElement('div');probe.innerHTML='<code class="wrap-anywhere">x</code><meter class="signal-meter"></meter>';document.body.append(probe);
   const rem=parseFloat(getComputedStyle(document.documentElement).fontSize),result=[getComputedStyle(probe.firstChild).overflowWrap,parseFloat(getComputedStyle(probe.lastChild).width)/rem];probe.remove();return result;});
  assert.deepEqual(shared,['anywhere',5]);
  assert.deepEqual(blocked,[]);
 }finally{
  page.off('console',listen);
  await go('#overview');
 }
};
