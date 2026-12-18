const assert=require('assert/strict');

module.exports=async(page,capture)=>{
  let unread=2;
  const mutations=[];
  const listRequests=[];
  let holdMutation=false,releaseMutation,mutationStarted;
  const safeId='1'.repeat(64),unsafeId='2'.repeat(64);
  const items=[
    {id:safeId,revision:3,source:'operations',kind:'attention',subject_type:'job',subject_id:'job-7',host_id:'',severity:'critical',reason:'Patch verification needs review.',deep_link:'#activity',lifecycle:'active',created:1700000000,read:false,dismissed:false},
    {id:unsafeId,revision:1,source:'scanner',kind:'finding',subject_type:'scan',subject_id:'scan-9',host_id:'',severity:'high',reason:'<img src=x onerror="window.notificationInjected=true"> Untrusted finding',deep_link:'https://attacker.invalid/',lifecycle:'active',created:1699999000,read:false,dismissed:false},
  ];
  await page.route('**/api/notifications/unread-count',route=>route.fulfill({json:{unread}}));
  await page.route(/\/api\/notifications\?/,route=>{const url=new URL(route.request().url());listRequests.push(url.search);let visible=items.filter(item=>url.searchParams.get('include_dismissed')==='true'||!item.dismissed);if(url.searchParams.get('unread_only')==='true')visible=visible.filter(item=>!item.read);for(const key of ['severity','source']){const value=url.searchParams.get(key);if(value)visible=visible.filter(item=>item[key]===value);}const host=url.searchParams.get('host_id');if(host)visible=visible.filter(item=>item.host_id===host);if(url.searchParams.get('severity'))visible=[...visible].sort((a,b)=>b.created-a.created||(a.id<b.id?-1:1));const offset=Number(url.searchParams.get('offset')||0),limit=Number(url.searchParams.get('limit')||8),total=visible.length;visible=visible.slice(offset,offset+limit);return route.fulfill({json:{items:visible,offset,limit,total,more:offset+visible.length<total}});});
  // Arrival-cursor mock mirroring the server: each newly observed (id, revision) is
  // sequenced once, in commit order, independent of `created`; only current
  // revisions are returned, with live read/dismissed state.
  const arrivalLog=[],arrivalKeys=new Set(),arrivalRequests=[];
  let arrivalReset='';
  const sequenceArrivals=()=>{for(const item of items){const key=item.id+'@'+item.revision;if(!arrivalKeys.has(key)){arrivalKeys.add(key);arrivalLog.push({id:item.id,revision:item.revision});}}};
  await page.route(/\/api\/notifications\/arrivals(\?|$)/,route=>{
    const url=new URL(route.request().url());arrivalRequests.push(url.search);sequenceArrivals();
    const head=arrivalLog.length,raw=url.searchParams.get('after'),limit=Number(url.searchParams.get('limit')||50);
    if(raw!==null&&arrivalReset){const reason=arrivalReset;arrivalReset='';return route.fulfill({json:{items:[],cursor:head,more:false,reset:true,reset_reason:reason}});}
    if(raw===null||Number(raw)>head)return route.fulfill({json:{items:[],cursor:head,more:false,reset:raw!==null,reset_reason:raw!==null?'ahead':null}});
    const found=[];
    for(let seq=Number(raw)+1;seq<=head;seq++){const entry=arrivalLog[seq-1],item=items.find(candidate=>candidate.id===entry.id);if(item&&item.revision===entry.revision)found.push({...item,arrival:seq});if(found.length>limit)break;}
    if(found.length>limit)return route.fulfill({json:{items:found.slice(0,limit),cursor:found[limit-1].arrival,more:true,reset:false}});
    return route.fulfill({json:{items:found,cursor:head,more:false,reset:false}});
  });
  await page.route(/\/api\/notifications\/[0-9a-f]{64}\/(read|dismiss)$/,route=>{
    const url=route.request().url(),body=route.request().postDataJSON(),id=url.split('/').at(-2),item=items.find(candidate=>candidate.id===id);
    mutations.push({url,body});
    if(item&&!item.read)unread=Math.max(0,unread-1);
    if(item){item.read=true;if(url.endsWith('/dismiss'))item.dismissed=true;}
    if(holdMutation){mutationStarted();return new Promise(resolve=>{releaseMutation=()=>resolve(route.fulfill({json:{id,revision:body.revision,read_revision:body.revision,dismissed_revision:0}}));});}
    return route.fulfill({json:{id,revision:body.revision,read_revision:body.revision,dismissed_revision:url.endsWith('/dismiss')?body.revision:0}});
  });

  await page.evaluate(()=>{
   window.NotificationShell.reset();window.notificationStreams=[];
   window.EventSource=class{
    constructor(url){this.url=url;this.listeners={};this.closed=false;window.notificationStreams.push(this);}
    addEventListener(name,listener){(this.listeners[name]??=[]).push(listener);}
    emit(name,lastEventId='a'.repeat(64)){for(const listener of this.listeners[name]||[])listener({lastEventId});}
    close(){this.closed=true;}
   };
   window.NotificationShell.start();
  });
  await page.waitForFunction(()=>window.notificationStreams.length===1);

  await page.evaluate(()=>window.NotificationShell.refresh());
  const bell=page.getByRole('button',{name:/Notifications/});
  await bell.waitFor();
  assert.match(await bell.getAttribute('aria-label'),/2 unread/);
  await bell.click();
  const panel=page.getByRole('region',{name:'Recent notifications'});
  await panel.waitFor();
  await capture('notifications-desktop',false);
  assert.equal(await panel.getByText('Patch verification needs review.',{exact:true}).count(),1);
  assert.equal(await panel.locator('img[src="x"]').count(),0);
  assert.equal(await page.evaluate(()=>window.notificationInjected),undefined);
  assert.equal(await panel.getByRole('link',{name:'Open'}).count(),1,'only the validated same-origin link is actionable');

  await panel.getByRole('button',{name:'Mark read'}).first().click();
  await panel.locator('.notification-item.is-read').waitFor();
  // Put the scanner first so the surviving row has space to move up.
  items.reverse();
  await page.evaluate(()=>window.NotificationShell.refresh());
  items.reverse();
  const rows=panel.locator('.notification-item');
  const before=await rows.nth(1).boundingBox();
  const reduced=await page.evaluate(()=>matchMedia('(prefers-reduced-motion: reduce)').matches);
  await rows.first().getByRole('button',{name:'Dismiss',exact:true}).click();
  if(!reduced){
    const motion=await page.waitForFunction(()=>{
      const [row,next]=document.querySelectorAll('#notification-list .notification-item');
      const animation=row?.getAnimations().find(a=>a.effect.getKeyframes().some(frame=>frame.transform));
      if(!animation||!next)return false;
      animation.pause();
      const duration=animation.effect.getTiming().duration;
      animation.currentTime=duration/4;
      const dx=row.getBoundingClientRect().left-next.getBoundingClientRect().left;
      const early=next.getBoundingClientRect().top;
      animation.currentTime=duration*0.75;
      const late=next.getBoundingClientRect().top;
      animation.finish();
      return {dx,early,late};
    });
    const {dx,early,late}=await motion.jsonValue();
    assert.ok(dx>0&&Math.abs(early-before.y)<1,'first row slides right before closing the gap');
    assert.ok(late<early,'remaining row slides up');
  }
  await panel.locator('.notification-item').nth(1).waitFor({state:'detached'});
  await page.waitForFunction(()=>document.querySelector('#notification-button').getAttribute('aria-label').includes('0 unread'));
  assert.equal(mutations.length,2);
  assert.ok(mutations[0].url.endsWith(`/${safeId}/read`));
  assert.deepEqual(mutations[0].body,{revision:3});
  assert.ok(mutations[1].url.endsWith(`/${unsafeId}/dismiss`));
  assert.deepEqual(mutations[1].body,{revision:1});

  await panel.getByRole('link',{name:'View notification center'}).click();
  await page.getByRole('heading',{name:'Notification history'}).waitFor();
  assert.equal(await page.locator('#notification-center-list .notification-center-item').count(),1);
  await page.locator('#notification-filters [name=include_dismissed]').check();
  await page.locator('#notification-filters [name=source]').fill('scanner');
  await page.getByRole('button',{name:'Apply filters'}).click();
  const filteredReason=page.locator('#notification-center-list .notification-reason',{hasText:'Untrusted finding'});
  await filteredReason.waitFor();
  assert.equal(await filteredReason.count(),1);
  assert.equal(await page.locator('#notification-center-list img[src="x"]').count(),0);
  assert.ok(listRequests.some(query=>query.includes('include_dismissed=true')&&query.includes('source=scanner')&&query.includes('limit=25')));
  assert.equal(await page.getByRole('link',{name:'Open subject'}).count(),0,'unsafe cross-origin center links remain inert');
  const sourceFilter=page.locator('#notification-filters [name=source]');
  await sourceFilter.focus();
  items.push({id:'3'.repeat(64),revision:1,source:'scanner',kind:'finding',subject_type:'scan',subject_id:'scan-live',host_id:'',severity:'critical',reason:'A live durable event needs review.',deep_link:'#activity',lifecycle:'active',created:1700000100,read:false,dismissed:false});
  unread=1;
  await page.evaluate(()=>window.notificationStreams[0].emit('notifications'));
  await page.locator('#notification-center-list').getByText('A live durable event needs review.',{exact:true}).waitFor();
  assert.equal(await sourceFilter.inputValue(),'scanner','live catch-up preserves filter form state');
  assert.equal(await sourceFilter.evaluate(node=>node===document.activeElement),true,'live catch-up does not steal filter focus');
  assert.match(await bell.getAttribute('aria-label'),/1 unread/);
  await capture('notification-center-desktop',false);
  const locationHash=await page.evaluate(()=>location.hash);
  assert.equal(locationHash,'#notifications?source=scanner&dismissed=1','applied filters are kept in the deep link (#1168)');
  await page.evaluate(()=>{location.hash='#overview';});
  await page.getByRole('heading',{name:'Fleet overview'}).waitFor();

  await bell.click();
  await panel.waitFor();
  // An outside click closes the open panel. The compact page header can place
  // page actions under the panel, so close it before using one (#1981).
  await page.getByRole('heading',{name:'Fleet overview'}).click();
  await panel.waitFor({state:'hidden'});
  await page.getByRole('button',{name:'+ Add server',exact:true}).click();
  const name=page.locator('[name=name]');
  await name.fill('Form state survives notification refresh');
  await name.focus();
  unread=5;
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await name.inputValue(),'Form state survives notification refresh');
  assert.equal(await name.evaluate(node=>node===document.activeElement),true);
  assert.match(await bell.getAttribute('aria-label'),/5 unread/);
  await page.locator('#close-modal').click();

  for(const viewport of [{width:768,height:1024},{width:390,height:844}]){
   await page.setViewportSize(viewport);
   await bell.click();
   await panel.waitFor();
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   const box=await panel.boundingBox();
   assert.ok(box.x>=0&&box.x+box.width<=viewport.width&&box.y>=0&&box.y+box.height<=viewport.height);
   await capture(viewport.width===390?'notifications-mobile':'notifications-tablet',false);
   await page.keyboard.press('Escape');
   await panel.waitFor({state:'hidden'});
   assert.equal(await bell.evaluate(node=>node===document.activeElement),true);
  }
  await page.setViewportSize({width:1440,height:1000});

  items[0].read=false;
  unread=1;
  await page.evaluate(()=>window.NotificationShell.refresh());
  await bell.click();
  holdMutation=true;
  const started=new Promise(resolve=>{mutationStarted=resolve;});
  await panel.locator('.notification-item').filter({hasText:'Patch verification needs review.'}).getByRole('button',{name:'Mark read'}).click();
  await started;
  await page.evaluate(()=>window.NotificationShell.reset());
  assert.equal(await page.evaluate(()=>window.notificationStreams[0].closed),true,'logout/reset closes the account stream');
  releaseMutation();
  await page.waitForTimeout(50);
  assert.equal(await page.locator('#notification-list').textContent(),'','a late mutation response cannot restore account-scoped content after reset');
  assert.equal(await page.locator('#notification-status').textContent(),'','a late mutation response cannot restore account-scoped status after reset');
  assert.equal(await page.locator('#notification-badge').isHidden(),true);

  // Live toasts: the initial set never toasts; new or re-revised unread events
  // of every severity do, bounded, without focus theft or read side effects.
  for(const item of items){item.read=false;item.dismissed=false;}
  unread=items.length;
  const toasts=page.locator('.notification-toast');
  await page.evaluate(()=>window.NotificationShell.start());
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.match(await bell.getAttribute('aria-label'),/3 unread/);
  assert.equal(await toasts.count(),0,'events present at sign-in or reload do not toast');

  await page.getByRole('button',{name:'+ Add server',exact:true}).click();
  const toastName=page.locator('[name=name]');
  await toastName.fill('Toast keeps this draft');
  await toastName.focus();
  const mutationCount=mutations.length;
  items.unshift({id:'4'.repeat(64),revision:1,source:'scanner',kind:'finding',subject_type:'scan',subject_id:'scan-new',host_id:'',severity:'critical',reason:'<img src=x onerror="window.toastInjected=true"> New critical finding',deep_link:'#activity',lifecycle:'active',created:1700000200,read:false,dismissed:false});
  unread++;
  await page.evaluate(()=>window.notificationStreams.at(-1).emit('notifications'));
  const newToast=toasts.filter({hasText:'New critical finding'});
  await newToast.waitFor();
  assert.equal(await toasts.count(),1);
  assert.equal(await newToast.locator('img').count(),0);
  assert.equal(await page.evaluate(()=>window.toastInjected),undefined);
  assert.equal(await page.evaluate(()=>document.getElementById('notification-toasts').parentElement.id),'modal','the toast mounts inside the open modal so it is not inert');
  assert.equal(await toastName.inputValue(),'Toast keeps this draft');
  assert.equal(await toastName.evaluate(node=>node===document.activeElement),true,'a toast never steals focus');
  assert.equal(await newToast.getByRole('link',{name:'Open'}).getAttribute('href'),'/#activity');
  assert.equal(await newToast.getAttribute('data-persistent'),'true','critical toasts carry no auto-hide timer');
  await capture('notification-toast-dialog',false);
  const resetNotice=page.locator('#notification-replay-gap');
  arrivalReset='pruned';
  await page.evaluate(()=>window.NotificationShell.refresh());
  await resetNotice.filter({hasText:/outside the retention window/}).waitFor();
  assert.equal(await toasts.count(),1,'a replay notice keeps the existing critical alert');
  assert.equal(await toastName.inputValue(),'Toast keeps this draft');
  assert.equal(await toastName.evaluate(node=>node===document.activeElement),true,'a replay notice leaves dialog focus in place');
  assert.equal(await mutations.length,mutationCount);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:900});
   const box=await resetNotice.boundingBox();
   assert.ok(box&&box.x>=0&&box.x+box.width<=width&&box.y>=0&&box.y+box.height<=900);
   await capture('notification-replay-gap-'+width,false);
  }
  await page.setViewportSize({width:1440,height:1000});
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await resetNotice.count(),1,'refresh does not repeat a reset notice');
  await newToast.getByRole('button',{name:/Hide this toast/}).click();
  await newToast.waitFor({state:'detached'});
  assert.equal(mutations.length,mutationCount,'hiding a toast does not mark the notification read or dismissed');
  assert.equal(items[0].read,false);
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await toasts.count(),0,'an unchanged revision does not toast again');
  await page.locator('#close-modal').click();

  // #1976: a medium arrival toasts once and auto-hides; a re-revised critical
  // toast stays until Hide, read/dismiss elsewhere or reset.
  items.unshift({id:'5'.repeat(64),revision:1,source:'operations',kind:'attention',subject_type:'job',subject_id:'job-medium',host_id:'',severity:'medium',reason:'Medium notice auto-hides.',deep_link:'#activity',lifecycle:'active',created:1700000300,read:false,dismissed:false});
  const revised=items.find(item=>item.id===safeId);revised.revision++;
  await page.evaluate(()=>window.NotificationShell.refresh());
  const mediumToast=toasts.filter({hasText:'Medium notice auto-hides.'}),persistentToast=toasts.filter({hasText:'Patch verification needs review.'});
  await mediumToast.waitFor();await persistentToast.waitFor();
  assert.equal(await page.evaluate(()=>document.getElementById('notification-toasts').parentElement===document.body),true);
  assert.equal(await toasts.count(),2,'a medium arrival and a reopened or escalated revision both toast');
  assert.equal(await mediumToast.getAttribute('data-persistent'),null);
  await capture('notification-toast-desktop',false);
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await mediumToast.count(),1,'an unchanged medium revision does not toast twice');
  await mediumToast.waitFor({state:'detached',timeout:15000});
  assert.equal(await persistentToast.count(),1,'a critical toast outlives the auto-hide delay');
  assert.equal(items.find(item=>item.id==='5'.repeat(64)).read,false,'auto-hide leaves the medium notification unread');
  revised.read=true;
  await page.evaluate(()=>window.NotificationShell.refresh());
  await persistentToast.waitFor({state:'detached'});
  revised.read=false;

  for(let n=0;n<4;n++)items.unshift({id:String(6+n).repeat(64),revision:1,source:'scanner',kind:'finding',subject_type:'scan',subject_id:'burst-'+n,host_id:'',severity:'high',reason:'Burst finding '+n,deep_link:'#activity',lifecycle:'active',created:1700000400+n,read:false,dismissed:false});
  await page.evaluate(()=>window.NotificationShell.refresh());
  const summary=toasts.filter({hasText:'4 new notifications need attention: 4 high.'});
  await summary.waitFor();
  assert.equal(await toasts.count(),1,'a burst collapses into one summary toast');
  assert.equal(await summary.getByRole('link',{name:'Open notification center'}).getAttribute('href'),'#notifications');
  assert.equal(await summary.getAttribute('data-persistent'),'true','an urgent burst summary stays until hidden');
  await page.setViewportSize({width:390,height:844});
  const toastBox=await summary.boundingBox();
  assert.ok(toastBox.x>=0&&toastBox.x+toastBox.width<=390&&toastBox.y+toastBox.height<=844);
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  await page.waitForTimeout(300);
  await capture('notification-toast-mobile',false);
  await page.setViewportSize({width:1440,height:1000});

  // A mixed burst lists every severity, highest first.
  await summary.getByRole('button',{name:/Hide this toast/}).click();
  const mixed=['critical','medium','low','info','medium'];
  mixed.forEach((severity,n)=>items.unshift({id:String.fromCharCode(97+n).repeat(64),revision:1,source:'scanner',kind:'finding',subject_type:'scan',subject_id:'mixed-'+n,host_id:'',severity,reason:'Mixed finding '+n,deep_link:'#activity',lifecycle:'active',created:1700000500+n,read:false,dismissed:false}));
  await page.evaluate(()=>window.NotificationShell.refresh());
  const mixedSummary=toasts.filter({hasText:'5 new notifications need attention: 1 critical, 2 medium, 1 low, 1 info.'});
  await mixedSummary.waitFor();
  assert.equal(await toasts.count(),1,'a mixed burst collapses into one summary toast');
  assert.equal(await mixedSummary.getAttribute('data-severity'),'critical');
  assert.equal(await mixedSummary.getAttribute('data-persistent'),'true');
  assert.equal(await mixedSummary.getByRole('link',{name:'Open notification center'}).getAttribute('href'),'#notifications');
  await mixedSummary.getByRole('button',{name:/Hide this toast/}).click();
  for(let n=0;n<4;n++)items.unshift({id:String.fromCharCode(102+n).repeat(64),revision:1,source:'scanner',kind:'finding',subject_type:'scan',subject_id:'quiet-'+n,host_id:'',severity:n%2?'low':'info',reason:'Quiet finding '+n,deep_link:'#activity',lifecycle:'active',created:1700000600+n,read:false,dismissed:false});
  await page.evaluate(()=>window.NotificationShell.refresh());
  const quietSummary=toasts.filter({hasText:'4 new notifications: 2 low, 2 info.'});
  await quietSummary.waitFor();
  assert.equal(await quietSummary.getAttribute('data-persistent'),null,'a low-severity burst summary auto-hides');

  // A low/info burst never wipes an unread persistent critical toast or its action.
  await quietSummary.getByRole('button',{name:/Hide this toast/}).click();
  const urgentArrival=(ch,created,reason)=>({id:ch.repeat(64),revision:1,source:'scanner',kind:'finding',subject_type:'scan',subject_id:'urgent-'+ch,host_id:'',severity:'critical',reason,deep_link:'#activity',lifecycle:'active',created,read:false,dismissed:false});
  const quietBurst=(prefix,created)=>{for(let n=0;n<4;n++)items.unshift({id:prefix+String(n).repeat(63),revision:1,source:'scanner',kind:'finding',subject_type:'scan',subject_id:prefix+'-quiet-'+n,host_id:'',severity:n%2?'low':'info',reason:'Quiet follow-up '+prefix+n,deep_link:'#activity',lifecycle:'active',created:created+n,read:false,dismissed:false});};
  items.unshift(urgentArrival('j',1700000700,'Critical before a quiet burst'));
  await page.evaluate(()=>window.NotificationShell.refresh());
  const keptCritical=toasts.filter({hasText:'Critical before a quiet burst'});
  await keptCritical.waitFor();
  quietBurst('k',1700000710);
  await page.evaluate(()=>window.NotificationShell.refresh());
  const afterCritical=toasts.filter({hasText:'4 new notifications: 2 low, 2 info.'});
  await afterCritical.waitFor();
  assert.equal(await keptCritical.count(),1,'a quiet burst keeps the persistent critical toast');
  assert.equal(await keptCritical.getAttribute('data-event-id'),'j'.repeat(64));
  assert.equal(await keptCritical.getByRole('link',{name:'Open'}).getAttribute('href'),'/#activity','the critical toast keeps its direct action');
  assert.equal(await afterCritical.getAttribute('data-persistent'),null,'the quiet summary still auto-hides');
  assert.equal(await afterCritical.getAttribute('data-severity'),'low');
  // With no room left, the oldest persistent toast folds into the summary with its severity.
  await afterCritical.getByRole('button',{name:/Hide this toast/}).click();
  items.unshift(urgentArrival('l',1700000720,'Second critical'));
  await page.evaluate(()=>window.NotificationShell.refresh());
  await toasts.filter({hasText:'Second critical'}).waitFor();
  items.unshift(urgentArrival('m',1700000730,'Third critical'));
  await page.evaluate(()=>window.NotificationShell.refresh());
  await toasts.filter({hasText:'Third critical'}).waitFor();
  items.unshift({...urgentArrival('x',1700000735,'Medium arrival with a full stack'),severity:'medium'});
  await page.evaluate(()=>window.NotificationShell.refresh());
  const mediumOverflow=toasts.filter({hasText:'1 new notification: 1 medium. 1 earlier toast still needs attention: 1 critical.'});
  // count() does not wait: let the summary render first, as every other arrival above does (#2135).
  await mediumOverflow.waitFor();
  assert.equal(await mediumOverflow.count(),1,'a new medium arrival at capacity is counted in the summary');
  assert.equal(await mediumOverflow.getByRole('link',{name:'Open notification center'}).getAttribute('href'),'#notifications');
  assert.equal(await mediumOverflow.getAttribute('data-persistent'),'true');
  assert.equal(await toasts.filter({hasText:'Second critical'}).count(),1);
  assert.equal(await toasts.filter({hasText:'Third critical'}).count(),1);
  assert.equal(await toasts.count(),3);
  for(const width of [320,768,1440]){
   await page.setViewportSize({width,height:1000});
   const bounds=await mediumOverflow.boundingBox();
   assert.ok(bounds&&bounds.x>=0&&bounds.x+bounds.width<=width,'the summary fits at '+width+' px');
   assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
   await capture('notification-toast-full-stack-'+width,false);
  }
  quietBurst('n',1700000740);
  await page.evaluate(()=>window.NotificationShell.refresh());
  const foldedSummary=toasts.filter({hasText:'4 new notifications: 2 low, 2 info. 1 earlier toast still needs attention: 1 critical.'});
  await foldedSummary.waitFor();
  assert.equal(await foldedSummary.getAttribute('data-severity'),'critical','a folded critical keeps the summary critical');
  assert.equal(await foldedSummary.getAttribute('data-persistent'),'true','a folded persistent toast keeps the summary persistent');
  assert.equal(await keptCritical.count(),0,'only the oldest persistent toast folds');
  assert.equal(await toasts.filter({hasText:'Second critical'}).count(),1);
  assert.equal(await toasts.filter({hasText:'Third critical'}).count(),1);
  assert.equal(await toasts.count(),3);
  await page.evaluate(()=>window.NotificationShell.reset());
  assert.equal(await toasts.count(),0,'logout/reset clears toasts');

  // Persistent arrivals across several updates (03:49Z review): with every card
  // persistent, the lowest-severity, oldest toasts fold into one persistent
  // summary; an unread critical toast is never evicted silently.
  items.splice(0,items.length);unread=0;
  await page.evaluate(()=>window.NotificationShell.start());
  await page.evaluate(()=>window.NotificationShell.refresh());
  const highArrival=(ch,created,reason)=>({...urgentArrival(ch,created,reason),severity:'high'});
  items.unshift(urgentArrival('p',1700000800,'Saturation critical'));
  await page.evaluate(()=>window.NotificationShell.refresh());
  const saturationCritical=toasts.filter({hasText:'Saturation critical'});
  await saturationCritical.waitFor();
  for(const [ch,offset] of [['q',1],['r',2],['s',3]]){
   items.unshift(highArrival(ch,1700000800+offset,'Saturation high '+ch));
   await page.evaluate(()=>window.NotificationShell.refresh());
   await toasts.filter({hasText:'Saturation high '+ch}).waitFor();
  }
  const saturationSummary=toasts.filter({hasText:'2 more notifications need attention: 2 high.'});
  await saturationSummary.waitFor();
  assert.equal(await toasts.count(),3,'the stack stays at three cards');
  assert.equal(await saturationCritical.count(),1,'the unread critical toast survives separate high arrivals');
  assert.equal(await saturationCritical.getByRole('link',{name:'Open'}).getAttribute('href'),'/#activity','the critical toast keeps its direct action');
  assert.equal(await saturationSummary.getAttribute('data-severity'),'high');
  assert.equal(await saturationSummary.getAttribute('data-persistent'),'true','a summary of folded persistent toasts persists');
  assert.equal(await toasts.filter({hasText:'Saturation high q'}).count(),0);
  assert.equal(await toasts.filter({hasText:'Saturation high r'}).count(),0);
  // A later critical merges the earlier summary instead of stacking a second one.
  items.unshift(urgentArrival('t',1700000810,'Later critical arrival'));
  await page.evaluate(()=>window.NotificationShell.refresh());
  const mergedSummary=toasts.filter({hasText:'3 more notifications need attention: 3 high.'});
  await mergedSummary.waitFor();
  assert.equal(await toasts.count(),3);
  assert.equal(await saturationCritical.count(),1,'both criticals keep their own cards');
  assert.equal(await toasts.filter({hasText:'Later critical arrival'}).count(),1);
  assert.equal(await saturationSummary.count(),0,'the earlier summary is merged, not duplicated');
  await page.evaluate(()=>window.NotificationShell.reset());

  // Toast admission is independent of the bell's eight-item recent window.
  const critical=(n,created,reason)=>({id:n.toString(16).padStart(64,'0'),revision:1,source:'scanner',kind:'finding',subject_type:'scan',subject_id:'window-'+n,host_id:'',severity:'critical',reason,deep_link:'#activity',lifecycle:'active',created,read:false,dismissed:false});
  items.splice(0,items.length);
  for(let n=1;n<=9;n++)items.unshift(critical(0x100+n,1700100000+n,'Pre-existing critical '+n));
  unread=9;
  await page.evaluate(()=>window.NotificationShell.start());
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await toasts.count(),0,'nine pre-existing urgent events stay a silent baseline');
  items[0].dismissed=true;items[0].read=true;unread=8;
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await toasts.count(),0,'an unchanged event sliding into the bell window after another session dismisses one does not toast');
  for(let n=1;n<=8;n++)items.unshift({...critical(0x200+n,1700200000+n,'Informational '+n),severity:'info',read:true});
  items.push(critical(0x300,1690000000,'Lagging producer critical'));unread=9;
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal((await page.evaluate(()=>[...document.querySelectorAll('#notification-list .notification-reason')].map(node=>node.textContent))).includes('Lagging producer critical'),false,'the new critical event is outside the bell window');
  await toasts.filter({hasText:'Lagging producer critical'}).waitFor();
  assert.equal(await toasts.count(),1,'a genuinely new urgent event outside the bell window toasts; already-read events do not');

  // A large urgent backlog: unchanged events never toast, and a new event behind
  // 100 or more newer unread events of its severity still does (formerly the
  // documented coverage limit of the bounded admission window).
  await page.evaluate(()=>window.NotificationShell.reset());
  items.splice(0,items.length);
  for(let n=1;n<=105;n++)items.unshift(critical(0x1000+n,1700300000+n,'Large backlog '+n));
  unread=105;
  await page.evaluate(()=>window.NotificationShell.start());
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await toasts.count(),0);
  assert.ok(arrivalRequests.includes(''),'the first refresh takes an arrival baseline');
  for(let n=0;n<5;n++){items[n].dismissed=true;items[n].read=true;}
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await toasts.count(),0,'dismissing events in another session never toasts unchanged events');
  items.push(critical(0x2001,1600000000,'Lagging critical behind a large backlog'));unread=101;
  await page.evaluate(()=>window.NotificationShell.refresh());
  await toasts.filter({hasText:'Lagging critical behind a large backlog'}).waitFor();
  assert.equal(await toasts.count(),1,'a new urgent event behind 100 newer unread events of its severity toasts');
  items.unshift(critical(0x2000,1700400000,'Newest backlog critical'));
  await page.evaluate(()=>window.NotificationShell.refresh());
  await toasts.filter({hasText:'Newest backlog critical'}).waitFor();
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await toasts.filter({hasText:'Newest backlog critical'}).count(),1,'an arrival toasts once');

  // Catch-up pages through more than one arrival page and summarizes the burst.
  for(let n=1;n<=150;n++)items.unshift(critical(0x5000+n,1700450000+n,'Paged arrival '+n));
  const pagedBefore=arrivalRequests.length;
  await page.evaluate(()=>window.NotificationShell.refresh());
  await toasts.filter({hasText:'150 new notifications need attention: 150 critical.'}).waitFor();
  assert.ok(arrivalRequests.slice(pagedBefore).filter(search=>search.includes('after=')).length>=2,'catch-up follows the more flag');

  // A cursor ahead of the stream announces the reset without replaying old events.
  const cardsBeforeReset=await toasts.allTextContents();
  arrivalLog.splice(0,arrivalLog.length);
  await page.evaluate(()=>window.NotificationShell.refresh());
  await resetNotice.filter({hasText:/delivery cursor changed/}).waitFor();
  assert.equal(await page.locator('#notification-sync .notification-sync-gap').textContent(),await resetNotice.textContent());
  assert.deepEqual(await toasts.allTextContents(),cardsBeforeReset,'re-baselining keeps current cards without replaying old arrivals');
  items.unshift(critical(0x6000,1700500000,'After reset baseline'));
  await page.evaluate(()=>window.NotificationShell.refresh());
  await toasts.filter({hasText:'After reset baseline'}).waitFor();
  await page.evaluate(()=>window.NotificationShell.reset());
  assert.equal(await resetNotice.count(),0,'account reset removes the replay notice');
  assert.equal(await page.locator('#notification-sync .notification-sync-gap').textContent(),'','account reset removes the retained gap explanation');

  // Seen-revision eviction never forgets an event still in a complete urgent window.
  items.splice(0,items.length);
  items.push({...critical(0x3000,1700500000,'Long-lived high notice'),severity:'high'});
  unread=1;
  await page.evaluate(()=>window.NotificationShell.start());
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await toasts.count(),0);
  const longLived=toasts.filter({hasText:'Long-lived high notice'});
  for(let burst=0;burst<5;burst++){
   for(const item of items)if(item.severity==='critical')item.read=true;
   for(let n=1;n<=100;n++)items.unshift(critical(0x4000+burst*0x100+n,1700600000+burst*1000+n,'Burst '+burst+' critical '+n));
   await page.evaluate(()=>window.NotificationShell.refresh());
   assert.equal(await longLived.count(),0);
  }
  for(const item of items)if(item.severity==='critical')item.read=true;
  await page.evaluate(()=>window.NotificationShell.refresh());
  await page.evaluate(()=>window.NotificationShell.refresh());
  assert.equal(await longLived.count(),0,'an unchanged high event that stayed in its complete window does not toast after 500 other revisions were seen');
  await page.evaluate(()=>window.NotificationShell.reset());
};
