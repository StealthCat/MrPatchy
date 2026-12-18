const assert=require('assert/strict');
// Distribution upgrade visibility (#3196): the fleet overview names every server with an available
// upgrade wherever it sorts, lists and the server header label it in words, and the server Overview
// states the status with a direct plan action. Unverified Ubuntu offers are explained, never asserted.
module.exports=async(page,capture)=>{
 const now=Date.now()/1000;let role='admin',writes=0,planLists=0;
 const mk=(i,name,os_upgrade,extra={})=>({id:'up-'+i,name,address:'192.0.2.'+(i+10),port:22,architecture:'amd64',state:'online',enabled:true,deleted_at:0,
  last_seen:now-30,integrity:[],error:'',repo_error:'',package_manager:'apt',os_upgrade,...extra});
 const ubuntu=(status,extra={})=>({status,distribution:'ubuntu',from_version:'22.04',to_version:'24.04',checked:now-600,message:'Ubuntu note '+status,...extra});
 const none={status:'unsupported',message:'No supported adjacent stable release path'};
 const rows=[mk(0,'Aardvark',none,{error:'Agent verification unavailable; telemetry ingestion paused. Review Agent health.'}),mk(1,'Badger',none),mk(2,'Civet',none),mk(3,'Dormouse',none),
  mk(4,'Web <img src=x onerror="window.__upgradeInjected=true">',ubuntu('available',{offered_version:'24.04.3',offer_checked:now-60,message:'Ubuntu has offered 24.04.3 <img src=x onerror="window.__upgradeInjected=true">'})),
  mk(5,'Database',{status:'available',distribution:'debian',from_version:'12',to_version:'13',checked:now-600,message:'Debian 12 can move to Debian 13 (trixie) through a reviewed release plan.'}),
  mk(6,'Unchecked',ubuntu('supported')),
  mk(7,'Toolless',ubuntu('unknown',{reason:'missing_tool',offer_checked:now-90,message:"Ubuntu's offer could not be verified because do-release-upgrade is not installed (install update-manager-core)."})),
  mk(8,'Withheld',ubuntu('not_offered',{offer_checked:now-90})),
  mk(9,'Hat',{status:'supported',distribution:'fedora',from_version:'44',to_version:'45',checked:now-600,message:'Fedora 44 to 45 is a supported dnf system-upgrade path.'}),
  mk(10,'Parked',ubuntu('available',{offered_version:'24.04.3'}),{enabled:false})];
 const handler=async route=>{
  const request=route.request(),p=new URL(request.url()).pathname;
  if(!['GET','HEAD'].includes(request.method()))writes++;
  if(p==='/api/hosts')return route.fulfill({json:rows});
  if(p==='/api/identity'){const response=await route.fetch();return route.fulfill({response,json:{...await response.json(),role}});}
  const summary=p.match(/^\/api\/hosts\/(up-\d+)\/summary$/);
  if(summary){const host=rows.find(row=>row.id===summary[1]);
   const lifecycle=host.id==='up-0'?{state:'unknown',raspberry_pi_inventory:true}:{state:'ended',label:'Old release'};
   return route.fulfill({json:{host,lifecycle,system:{os:'Fixture OS',architecture:'amd64'},collector:{processes:0,managed_files:0},counts:{packages:0,updates:0,held:0,overdue:0,unapproved:0,pending_ai:0},jobs:{},last_patch:null}});}
  if(/^\/api\/hosts\/up-\d+\/releases$/.test(p)){planLists++;return route.fulfill({json:[]});}
  if(p.endsWith('/security/ai-policy'))return route.fulfill({json:{paused:false,state:'eligible',global_enabled:true,revision:'',reason:''}});
  return route.fallback();
 };
 const url=path=>new URL(path,page.url()).href;
 const openServer=async id=>{await page.goto(url('/#servers'));await page.goto(url('/#servers/'+id+'/overview'));await page.reload();await page.locator('.server-overview-page').waitFor();};
 await page.route('**/api/**',handler);
 try{
  await page.setViewportSize({width:1440,height:1000});
  // Fleet overview: both available upgrades are named although neither server is among the first tiles.
  await page.goto(url('/#overview'));await page.reload();
  const card=page.locator('[data-fleet-upgrades]');await card.waitFor();
  assert.equal(await card.getAttribute('data-fleet-upgrades'),'2');
  assert.match(await card.innerText(),/2 servers have a distribution upgrade available\./);
  assert.deepEqual(await card.locator('.attention-preview li span').allTextContents(),['Ubuntu 22.04 → 24.04.3','Debian 12 → 13']);
  assert.equal(await card.locator('.attention-preview a').nth(1).getAttribute('href'),'#servers/up-5/overview');
  assert.match(await card.innerText(),/3 more servers have an upgrade path whose offer is not verified or not offered yet\./);
  assert.equal(await page.locator('.fleet-observation .upgrade-badge').count(),0,'the first tiles carry no upgrade');
  assert.equal(await page.locator('#content img[src=x]').count(),0);
  if(capture)await capture('fleet-distribution-upgrades');
  for(const width of [320,390]){
   await page.setViewportSize({width,height:844});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'fleet overview at '+width+'px');
  }
  await page.setViewportSize({width:1440,height:1000});
  // The card opens the server list on the matching group; disabled servers are never counted.
  await card.getByRole('link',{name:'View all 2 →'}).click();
  await page.locator('#server-list-upgrade').waitFor();
  assert.equal(await page.locator('#server-list-upgrade').inputValue(),'available');
  assert.deepEqual(await page.locator('.server-directory-card .server-card-upgrade .help').allTextContents(),['Ubuntu 22.04 → 24.04.3','Debian 12 → 13']);
  assert.equal(await page.locator('.server-directory-card').count(),2);
  assert.match(await page.locator('.server-card-upgrade .upgrade-badge').first().innerText(),/Upgrade available/);
  await page.locator('#server-list-upgrade').selectOption('unverified');
  assert.deepEqual(await page.locator('.server-directory-card .server-name strong').allTextContents(),['Unchecked','Toolless','Withheld']);
  assert.equal(await page.getByText('Review upgrade path →').count(),3);
  assert.equal(await page.locator('.server-card-upgrade').count(),0,'an unverified path is not labelled as available');
  await page.locator('#server-list-clear').click();
  assert.equal(await page.locator('#server-list-upgrade').inputValue(),'all');
  assert.equal(await page.locator('.server-directory-card').count(),rows.length);
  assert.equal(await page.locator('.server-directory-card').filter({hasText:'Parked'}).locator('.server-card-upgrade').count(),0);
  await page.goto(url('/#overview'));await card.waitFor();
  await card.getByRole('link',{name:'Review them →'}).click();
  await page.locator('#server-list-upgrade').waitFor();
  assert.equal(await page.locator('#server-list-upgrade').inputValue(),'unverified');
  await page.locator('#server-list-clear').click();

  // Server page: the header says it in words and the Overview offers the reviewed planning dialog.
  await openServer('up-4');
  assert.match(await page.locator('.heading .upgrade-badge-labelled').innerText(),/Upgrade available/);
  const notice=page.locator('.upgrade-notice[data-upgrade-state=available]');
  assert.match(await notice.innerText(),/Distribution upgrade available · Ubuntu 22\.04 → 24\.04\.3[\s\S]*Ubuntu has offered 24\.04\.3[\s\S]*Offered release: 24\.04\.3[\s\S]*This report starts no upgrade\./);
  assert.equal(await page.locator('#content img[src=x]').count(),0);
  if(capture)await capture('server-distribution-upgrade');
  for(const width of [320,390]){
   await page.setViewportSize({width,height:844});
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'server overview at '+width+'px');
  }
  await page.setViewportSize({width:1440,height:1000});
  assert.equal(planLists,0);
  await notice.getByRole('button',{name:'Plan distribution upgrade'}).click();
  await page.getByRole('heading',{name:/· Distribution upgrades$/}).waitFor();
  assert.equal(planLists,1,'the action opens the saved plans without starting one');
  await page.locator('#close-modal').click();

  const lifecycle=page.locator('[data-os-lifecycle]');
  assert.match(await lifecycle.innerText(),/Upgrade available[\s\S]*Ubuntu 22\.04 → 24\.04\.3/);
  await lifecycle.getByRole('button',{name:'Review upgrade plan'}).click();
  await page.getByRole('heading',{name:/Distribution upgrades$/}).waitFor();
  assert.equal(planLists,2);
  await page.locator('#close-modal').click();

  // An Ubuntu path with an unchecked or unverifiable offer is explained with its reason and next step.
  await openServer('up-7');
  const offer=page.locator('.upgrade-offer');
  assert.equal(await offer.getAttribute('data-upgrade-state'),'unverified');
  assert.match(await offer.innerText(),/offer not verified[\s\S]*Ubuntu 22\.04 → 24\.04[\s\S]*install update-manager-core[\s\S]*Offer checked/);
  assert.equal(await offer.getByRole('button',{name:'Plan distribution upgrade'}).count(),1);
  assert.equal(await page.locator('.upgrade-notice,.heading .upgrade-badge').count(),0,'availability is not asserted');
  await openServer('up-6');
  assert.equal(await offer.getAttribute('data-upgrade-state'),'unverified');
  assert.match(await lifecycle.innerText(),/offer not verified[\s\S]*Ubuntu 22\.04 → 24\.04/);
  assert.equal(await lifecycle.locator('[data-action=refresh]').getAttribute('data-id'),'up-6');
  await openServer('up-8');
  assert.match(await lifecycle.innerText(),/not offered yet/);
  assert.equal(await lifecycle.locator('[data-plan-upgrade]').count(),0);
  assert.equal(await offer.getAttribute('data-upgrade-state'),'not_offered');
  assert.match(await offer.innerText(),/not offered yet/);
  assert.equal(await offer.getByRole('button').count(),0);
  // Other distributions keep their own report, and a server with no path shows nothing.
  await openServer('up-9');
  assert.equal(await page.locator('.upgrade-offer,.upgrade-notice').count(),0);
  assert.equal(await page.locator('.upgrade-path').count(),1);
  await openServer('up-0');
  assert.equal(await page.locator('.upgrade-offer,.upgrade-notice,.upgrade-path,.heading .upgrade-badge').count(),0);

  assert.equal(await lifecycle.getByText('Inspect OS report →').getAttribute('href'),'#servers/up-0/overview/system');
  assert.match(await lifecycle.innerText(),/Raspberry Pi OS upgrade guide/);
  assert.equal(await lifecycle.locator('button').count(),0);
  assert.equal(await page.getByText('Open Agent health →').getAttribute('href'),'#servers/up-0/agent');

  // Other roles see the status without the administrator action.
  role='viewer';
  await openServer('up-4');
  assert.match(await notice.innerText(),/An administrator can review the upgrade plan\./);
  assert.equal(await page.locator('[data-plan-upgrade]').count(),0);
  await openServer('up-7');
  assert.equal(await page.locator('[data-plan-upgrade]').count(),0);
  assert.equal(await lifecycle.locator('button').count(),0);
  role='admin';
  assert.equal(writes,0,'reporting never writes');
  assert.equal(await page.evaluate(()=>window.__upgradeInjected===true),false);
 }finally{
  role='admin';
  await page.unroute('**/api/**',handler);
  await page.setViewportSize({width:1440,height:1000});
  await page.goto(url('/#overview'));await page.reload();await page.getByRole('heading',{name:'Fleet overview'}).waitFor();
 }
};
