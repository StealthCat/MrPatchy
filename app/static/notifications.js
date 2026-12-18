'use strict';
// Compact authenticated-shell notifications. The API remains authoritative for
// permission filtering, unread counts and per-user revision state.
window.NotificationShell=(()=>{
 const POLL_MS=30000, severityRank={info:0,low:1,medium:2,high:3,critical:4};
 // Live toasts: new or higher-revision unread events of every visible severity
 // seen after the first successful refresh. Info, low and medium toasts auto-hide
 // (pausing on hover or focus); high and critical toasts stay until Hide, until
 // the notification is read or dismissed, or until logout/reset. Hiding a toast
 // is local to this tab and never marks the notification read, dismisses it or
 // acknowledges its subject.
 const TOAST_LIMIT=3,TOAST_MS=10000,TOAST_SEEN_LIMIT=500,toastSeverities=new Set(Object.keys(severityRank)),persistentSeverities=new Set(['high','critical']);
 let centerItems=[],generation=0,requestRevision=0,centerRequestRevision=0,timer=0,items=[],open=false,started=false,stream=null,toastSeen=null;
 // Delivery-path state only: a live stream says nothing about collector, agent or AI health.
 let liveState='',lastSync=0,syncDelayed=false,streamRetryAt=0,streamRetryDelay=0,replayGap='';
 const STREAM_RETRY_MIN_MS=POLL_MS,STREAM_RETRY_MAX_MS=600000;
 const liveLabels={connecting:'Connecting',live:'Live',reconnecting:'Reconnecting',unavailable:'Unavailable, polling only',polling:'Polling only'};
 let centerFocus=null,dismissing=false;
 // Keep the newest complete rows. The center always has the full messages.
 function preview(){
  return items.filter((_,i)=>node('notification-list').children[i]?.hidden===false);
 }
 const exits=new Map();
 function fitPreview(){
  if(!open||exits.size)return;
  const box=panel(),rows=node('notification-list').children;
  box.style.setProperty('--preview-height',Math.floor(window.innerHeight-box.getBoundingClientRect().top-12)+'px');
  for(const row of rows)row.hidden=false;
  for(let i=rows.length-1;i>=0&&box.scrollHeight>box.clientHeight;i--)rows[i].hidden=true;
  syncReadShown(node('notification-read-shown'),preview());
 }
 async function dismissAll(){
  if(dismissing||!items.length)return;
  const run=generation,control=node('notification-dismiss-all');
  const cards=Array.from(node('notification-toasts')?.children||[]);
  dismissing=true;control.disabled=true;requestRevision++;
  try{
   const result=await api('/notifications/dismiss-all','POST',{});
   if(run!==generation||!started)return;
   for(const card of cards)if(card.isConnected)removeToast(card);
   status(result.dismissed+' dismissed for your account. Restore from notification history.');
   await refresh({keepStatus:true});
   if(open&&document.activeElement===document.body)node('notification-close').focus();
  }catch(error){if(run===generation)status(error.message);}
  finally{if(run===generation){dismissing=false;control.disabled=!items.length;fitPreview();}}
 }
 const centerContext={offset:0,unreadOnly:false,includeDismissed:false,severity:'',source:'',hostId:'',lifecycle:''};
 let centerDrawnRevision=null,pendingCenterRefresh=null;
 const node=id=>document.getElementById(id);
 const button=()=>node('notification-button'),panel=()=>node('notification-panel');
 const status=message=>{const target=node('notification-status');if(target.textContent!==message)target.textContent=message;};
 function safeLink(value){
  if(typeof value!=='string'||!value||value.includes('\\')||(!value.startsWith('/')&&!value.startsWith('#'))||value.startsWith('//'))return '';
  try{const parsed=new URL(value,location.href);return parsed.origin===location.origin?parsed.pathname+parsed.search+parsed.hash:'';}catch{return '';}
 }
 function countLabel(unread,severity){
  if(!Number.isInteger(unread)||unread<0)return 'Notifications, unread count unavailable';
  const count=unread===1?'1 unread':`${unread} unread`;
  return `Notifications, ${count}${severity?`, highest severity ${severity}`:''}`;
 }
 function setCount(unread,currentItems=items){
  const badge=node('notification-badge'),control=button();
  if(!Number.isInteger(unread)||unread<0){badge.hidden=true;badge.textContent='0';delete control.dataset.severity;control.setAttribute('aria-label',countLabel(null));return;}
  const severity=currentItems.filter(item=>!item.read&&!item.dismissed).map(item=>item.severity).filter(level=>level in severityRank).sort((a,b)=>severityRank[b]-severityRank[a])[0]||'';
  badge.hidden=unread===0;badge.textContent=unread>99?'99+':String(unread);
  if(severity)control.dataset.severity=severity;else delete control.dataset.severity;
  control.setAttribute('aria-label',countLabel(unread,severity));
 }
 function element(tag,className,text){const result=document.createElement(tag);if(className)result.className=className;if(text!==undefined)result.textContent=String(text);return result;}
 function readableSource(value){return String(value||'notification').replace(/[._-]+/g,' ');}
 function syncNode(){
  let target=node('notification-sync');if(target)return target;
  target=element('p','notification-sync help');target.id='notification-sync';
  target.append(element('span','notification-sync-state'),element('span','notification-sync-time'),element('span','notification-sync-note','Shows notification delivery only, not collector, agent or AI health.'),element('span','notification-sync-gap'));
  panel().append(target);return target;
 }
 function renderSync(){
  const target=syncNode();if(!target)return;
  const state=syncDelayed?'delayed':(liveState||'');
  target.dataset.state=state||'idle';
  const label=syncDelayed?`Delayed${liveState?` (${(liveLabels[liveState]||liveState).toLowerCase()})`:''}`:(liveLabels[liveState]||'Not started');
  const [stateText,timeText,,gapText]=target.children;
  gapText.textContent=replayGap;
  stateText.textContent=`Live updates: ${label}. `;
  if(lastSync){const when=new Date(lastSync);timeText.textContent=`Last synchronized ${when.toLocaleTimeString()}. `;timeText.title=when.toISOString();}
  else{timeText.textContent='Not yet synchronized. ';timeText.removeAttribute('title');}
 }
 function setLive(state){if(liveState!==state){liveState=state;renderSync();}}
 function render(){
  const list=node('notification-list');list.replaceChildren();
  node('notification-dismiss-all').disabled=dismissing||!items.length;
  if(!items.length){const empty=element('div','notification-empty');empty.append(element('strong','', 'All caught up.'),element('p','help','No current notifications are available for your account.'));list.append(empty);return;}
  for(const item of items){
   const article=element('article','notification-item'+(item.read?' is-read':''));article.dataset.severity=item.severity||'info';
   const meta=element('div','notification-meta');meta.append(element('span','notification-severity',item.severity||'info'),element('span','',readableSource(item.source)));
   if(item.host_id){
    const host=typeof hosts!=='undefined'&&Array.isArray(hosts)&&hosts.find(h=>h.id===item.host_id);
    const label=element('span','notification-host','Server '+(host?.name||item.host_id));
    label.title=item.host_id;meta.append(label);
   }
   if(item.lifecycle==='resolved')meta.append(element('span','notification-resolved','resolved'));
   const stamp=element('time','',Number.isFinite(item.created)?new Date(item.created*1000).toLocaleString():'Time unavailable');if(Number.isFinite(item.created))stamp.dateTime=new Date(item.created*1000).toISOString();meta.append(stamp);
   const reason=element('p','notification-reason',item.reason||'Reason unavailable');
   const actions=element('div','notification-actions'),link=safeLink(item.deep_link);
   if(link){const anchor=element('a','button','Open');anchor.href=link;anchor.addEventListener('click',()=>close());actions.append(anchor);}
   if(!item.read){const read=element('button','quiet','Mark read');read.type='button';read.addEventListener('click',()=>mutate(item,'read',read));actions.append(read);}
   const dismiss=element('button','quiet','Dismiss');dismiss.type='button';dismiss.addEventListener('click',()=>mutate(item,'dismiss',dismiss));actions.append(dismiss);
   article.append(meta,reason,actions);list.append(article);
  }
 }
 // Mark exactly the shown revisions read. A revision published after the
 // page loaded stays unread on the server; read state is per-account only.
 function shownUnread(list){return list.filter(item=>item&&!item.read&&!item.dismissed&&typeof item.id==='string'&&Number.isInteger(item.revision)).slice(0,100);}
 function syncReadShown(control,list){if(control)control.disabled=!shownUnread(list).length;}
 async function readShown(list,control){
  const run=generation,pending=shownUnread(list);
  if(!pending.length||!control)return;
  requestRevision++;control.disabled=true;
  try{
   const result=await api('/notifications/read-batch','POST',{items:pending.map(item=>({id:item.id,revision:item.revision}))});
   if(run!==generation||!started)return;
   const marked=Number.isInteger(result?.marked)?result.marked:0,unavailable=Number.isInteger(result?.unavailable)?result.unavailable:0;
   const message=`${marked} shown notification${marked===1?'':'s'} marked read for your account.${unavailable?` ${unavailable} no longer available.`:''}`;
   status(message);if(control.id==='notification-center-read-shown'&&typeof toast==='function')toast(message);
   await refresh({keepStatus:true});
  }catch(error){if(run===generation&&started){status(error.message);if(control.id==='notification-center-read-shown'&&typeof toast==='function')toast(error.message);if(control.isConnected)syncReadShown(control,list);}}
 }
 function toastStack(){
  let stack=node('notification-toasts');
  if(!stack){
   stack=element('div','notification-toasts');stack.id='notification-toasts';
   stack.setAttribute('role','status');stack.setAttribute('aria-live','polite');stack.setAttribute('aria-label','New notifications');
   if(typeof stack.showPopover==='function')stack.popover='manual';
  }
  // A modal dialog makes everything outside it inert, so mount inside the open
  // dialog. The top-layer popover keeps the stack above the dialog without
  // moving focus.
  const dialog=node('modal'),host=dialog?.open?dialog:document.body;
  if(stack.parentNode!==host)host.append(stack);
  return stack;
 }
 function showStack(stack){
  if(!stack.children.length){if(stack.popover&&stack.matches(':popover-open'))stack.hidePopover();stack.hidden=true;return;}
  stack.hidden=false;
  if(stack.popover){try{if(stack.matches(':popover-open'))stack.hidePopover();stack.showPopover();}catch{}}
 }
 function removeToast(card){clearTimeout(card._timer);card.remove();const stack=node('notification-toasts');if(stack)showStack(stack);}
 function armToast(card){
  if(card.dataset.persistent==='true')return;
  const arm=()=>{clearTimeout(card._timer);card._timer=setTimeout(()=>removeToast(card),TOAST_MS);};
  card.addEventListener('mouseenter',()=>clearTimeout(card._timer));card.addEventListener('mouseleave',()=>{if(!card.contains(document.activeElement))arm();});
  card.addEventListener('focusin',()=>clearTimeout(card._timer));card.addEventListener('focusout',event=>{if(!card.contains(event.relatedTarget)&&!card.matches(':hover'))arm();});
  arm();
 }
 function toastCard({severity,title,reason,link,linkLabel,eventId,persistent=persistentSeverities.has(severity)}){
  const card=element('article','notification-toast');card.dataset.severity=severity;if(eventId)card.dataset.eventId=eventId;if(persistent)card.dataset.persistent='true';
  const head=element('div','notification-meta');head.append(element('span','notification-severity',severity),element('span','',title));
  const actions=element('div','notification-actions');
  if(link){const anchor=element('a','button',linkLabel);anchor.href=link;anchor.addEventListener('click',()=>removeToast(card));actions.append(anchor);}
  const hide=element('button','quiet','Hide');hide.type='button';hide.setAttribute('aria-label','Hide this toast. The notification stays unread.');hide.addEventListener('click',()=>removeToast(card));actions.append(hide);
  card.append(head,element('p','notification-reason',reason),actions);return card;
 }
 function clearToasts(){const stack=node('notification-toasts');if(!stack)return;for(const card of [...stack.children])clearTimeout(card._timer);stack.replaceChildren();showStack(stack);}
 // Toast admission reads the durable arrival cursor (GET /notifications/arrivals),
 // not the bell's recent list or any bounded unread window. The first successful
 // refresh takes a baseline cursor, so events present at sign-in, reload or
 // reconnect never toast. Later refreshes receive, in commit order, each visible
 // current revision committed after the cursor, independent of producer
 // timestamps and of how many older unread events exist. Items are filtered by
 // the server to the caller's current role.
 const TOAST_ARRIVAL_PAGE=100,TOAST_ARRIVAL_PAGES=5;
 async function toastArrivals(){
  const from=toastSeen?toastSeen.cursor:null;
  if(from===null){const page=await api('/notifications/arrivals');return {from,cursor:arrivalCursor(page),items:[],baseline:true};}
  let cursor=from;const found=[];
  // Bounded catch-up per refresh; anything beyond it is picked up on the next one.
  for(let pageNo=0;pageNo<TOAST_ARRIVAL_PAGES;pageNo++){
   const page=await api(`/notifications/arrivals?after=${cursor}&limit=${TOAST_ARRIVAL_PAGE}`);
   // A cursor beyond the retained sequence is reset to a fresh baseline.
   if(page.reset)return {from,cursor:arrivalCursor(page),items:[],baseline:true,reset:page.reset_reason==='pruned'?'pruned':'cursor'};
   found.push(...(Array.isArray(page.items)?page.items:[]));cursor=arrivalCursor(page);
   if(!page.more)break;
  }
  return {from,cursor,items:found,baseline:false};
 }
 function arrivalCursor(page){if(!Number.isInteger(page?.cursor)||page.cursor<0)throw new Error('Notification arrival cursor unavailable');return page.cursor;}
 // Cross-tab deduplication: every tab keeps its own arrival cursor, so tabs of the
 // same account claim each (event, revision) in shared same-origin storage before
 // showing it. Web Locks make the check-and-claim atomic; without them a
 // best-effort read-modify-write still dedupes non-concurrent tabs. Claims hold
 // only event IDs and revisions, are bounded, belong to one account and are
 // cleared on reset. Unusable storage fails open to this tab's own toasts.
 const TOAST_CLAIM_KEY='mrpatchy-notification-toasts',TOAST_CLAIM_LIMIT=500,TOAST_CLAIM_MS=86400000;
 function toastAccount(){return typeof currentUser!=='undefined'&&currentUser&&typeof currentUser.username==='string'?currentUser.username:'';}
 function claimStored(account,candidates){
  const now=Date.now(),raw=localStorage.getItem(TOAST_CLAIM_KEY);
  let stored=null;try{stored=JSON.parse(raw||'null');}catch{stored=null;}
  let entries=stored&&stored.v===1&&stored.account===account&&Array.isArray(stored.entries)?stored.entries.filter(entry=>Array.isArray(entry)&&typeof entry[0]==='string'&&Number.isFinite(entry[1])&&Number.isFinite(entry[2])&&now-entry[2]<TOAST_CLAIM_MS&&entry[2]<=now+60000):[];
  const claimed=new Map(entries.map(entry=>[entry[0],entry[1]])),mine=[];
  for(const item of candidates){
   const revision=Number(item.revision)||0,known=claimed.get(item.id);
   if(known!==undefined&&known>=revision)continue;
   claimed.set(item.id,revision);mine.push(item);
   entries=entries.filter(entry=>entry[0]!==item.id);entries.push([item.id,revision,now]);
  }
  if(mine.length)localStorage.setItem(TOAST_CLAIM_KEY,JSON.stringify({v:1,account,entries:entries.slice(-TOAST_CLAIM_LIMIT)}));
  return mine;
 }
 async function claimToasts(candidates){
  const account=toastAccount();
  if(!candidates.length||!account)return candidates;
  const attempt=()=>{try{return claimStored(account,candidates);}catch{return candidates;}};
  try{if(navigator.locks&&typeof navigator.locks.request==='function')return await navigator.locks.request(TOAST_CLAIM_KEY,attempt);}catch{return candidates;}
  return attempt();
 }
 function clearToastClaims(){try{localStorage.removeItem(TOAST_CLAIM_KEY);}catch{}}
 async function noteToasts(current,arrivals,run=generation){
  // Without a fresh arrival result the bell still updates; existing toasts are
  // pruned but nothing new is admitted and the cursor is kept for a retry.
  const fresh=[],settled=new Set();
  if(arrivals&&(toastSeen?toastSeen.cursor:null)===arrivals.from){
   const first=toastSeen===null;
   toastSeen={cursor:arrivals.cursor,revisions:toastSeen?.revisions||new Map()};
   if(!first&&arrivals.reset){
    replayGap=arrivals.reset==='pruned'
     ? 'Some notification updates were outside the retention window and could not be replayed. Check notification history for current items.'
     : 'The notification delivery cursor changed. Some toasts could not be replayed. Check notification history for current items.';
    const stack=toastStack();
    let notice=node('notification-replay-gap');
    if(!notice){
     notice=element('p','notification-replay-gap');notice.id='notification-replay-gap';stack.prepend(notice);
    }
    notice.textContent=replayGap;clearTimeout(notice._timer);notice._timer=setTimeout(()=>removeToast(notice),TOAST_MS);
   }
   if(!first&&!arrivals.baseline)for(const item of arrivals.items){
    // Arrivals are delivered once per revision; the bounded memory only guards
    // against duplicate items inside one catch-up.
    const revision=Number(item.revision)||0,known=toastSeen.revisions.get(item.id);
    if(item.read||item.dismissed||item.lifecycle==='resolved')settled.add(item.id);
    if(known!==undefined&&known>=revision)continue;
    toastSeen.revisions.delete(item.id);toastSeen.revisions.set(item.id,revision);
    if(!item.read&&!item.dismissed&&item.lifecycle!=='resolved'&&toastSeverities.has(item.severity))fresh.push(item);
   }
   while(toastSeen.revisions.size>TOAST_SEEN_LIMIT)toastSeen.revisions.delete(toastSeen.revisions.keys().next().value);
  }
  if(!toastSeen)return;
  let stack=toastStack();
  // Persistent toasts leave once the notification is read, dismissed or resolved,
  // as seen in the bell's recent page or in a newer arrival revision.
  for(const card of [...stack.querySelectorAll('[data-event-id]')]){const item=current.find(candidate=>candidate.id===card.dataset.eventId);if(settled.has(card.dataset.eventId)||item&&(item.read||item.dismissed||item.lifecycle==='resolved'))removeToast(card);}
  if(!fresh.length){showStack(stack);return;}
  // Another open tab of this account may already have shown these revisions.
  // claimToasts never rejects; it falls back to this tab's own candidates.
  const claimed=await claimToasts(fresh);
  if(run!==generation||!started)return;
  fresh.splice(0,fresh.length,...claimed);
  stack=toastStack();
  if(!fresh.length){showStack(stack);return;}
  fresh.sort((a,b)=>(Number(b.created)||0)-(Number(a.created)||0)||(String(a.id)<String(b.id)?-1:1));
  if(fresh.length>TOAST_LIMIT){
   // A burst replaces only auto-hiding toasts. Persistent (high/critical) toasts
   // keep their card and direct action; only when they would leave no room for the
   // summary are the lowest-severity, oldest ones folded into it, with their severity.
   for(const old of [...stack.querySelectorAll(':scope>.notification-toast:not([data-persistent="true"])')])removeToast(old);
   const folded=foldPersistent(stack,TOAST_LIMIT-1);
   const card=summaryCard(overflowSummary(fresh,folded),[...fresh.filter(item=>persistentSeverities.has(item.severity)).map(item=>item.severity),...folded]);
   stack.append(card);armToast(card);showStack(stack);return;
  }
  const arrivalsByCard=new Map(),omitted=[];
  for(const item of fresh.reverse()){
   for(const old of [...stack.querySelectorAll('[data-event-id]')])if(old.dataset.eventId===item.id)removeToast(old);
   const card=toastCard({severity:item.severity,title:readableSource(item.source)+(item.host_id?' · '+(typeof hostName==='function'?hostName(item.host_id):'server '+item.host_id):''),reason:item.reason||'Reason unavailable',link:safeLink(item.deep_link),linkLabel:'Open',eventId:item.id});
   arrivalsByCard.set(card,item);
   stack.append(card);armToast(card);
  }
  // Remove older auto-hiding cards first. If the current refresh would lose a
  // new arrival, reserve space for a summary and count every displaced arrival.
  const cardCount=()=>stack.querySelectorAll(':scope>.notification-toast').length;
  for(let old;cardCount()+Number(omitted.length>0)>TOAST_LIMIT&&(old=stack.querySelector(':scope>.notification-toast:not([data-persistent="true"])'));){
   const arrival=arrivalsByCard.get(old);
   if(arrival)omitted.push(arrival);
   removeToast(old);
  }
  if(omitted.length||cardCount()>TOAST_LIMIT){
   // Preserve the most urgent direct actions and carry earlier urgent counts
   // forward so there is a single summary even across multiple refreshes.
   const folded=foldPersistent(stack,TOAST_LIMIT-1);
   const card=summaryCard(overflowSummary(omitted,folded),folded);
   stack.prepend(card);armToast(card);
  }
  showStack(stack);
 }
 // Fold persistent toasts until at most `room` remain: any earlier summary first
 // (its counts carry over), then the lowest severity, oldest first. Returns the
 // severities of every notification folded.
 function foldPersistent(stack,room){
  const folded=[];
  let cards=[...stack.querySelectorAll(':scope>[data-persistent="true"]')];
  for(const card of cards.filter(card=>card.dataset.summary==='true')){folded.push(...(card._attention||[card.dataset.severity]));removeToast(card);}
  cards=cards.filter(card=>card.dataset.summary!=='true');
  while(cards.length>room){
   const victim=cards.reduce((pick,card)=>(severityRank[card.dataset.severity]??0)<(severityRank[pick.dataset.severity]??0)?card:pick);
   folded.push(victim.dataset.severity||'high');cards=cards.filter(card=>card!==victim);removeToast(victim);
  }
  return folded;
 }
 function summaryCard(summary,attention){const card=toastCard(summary);card.dataset.summary='true';card._attention=attention;return card;}
 // One summary for a burst: counts per severity, highest first, so mixed bursts
 // read correctly. It persists when any member (or a folded toast) would have.
 function overflowSummary(fresh,folded=[]){
  const tally=severities=>{const counts=new Map();for(const severity of severities)counts.set(severity,(counts.get(severity)||0)+1);const order=Object.keys(severityRank).filter(key=>counts.has(key)).sort((a,b)=>severityRank[b]-severityRank[a]);return {order,breakdown:order.map(key=>`${counts.get(key)} ${key}`).join(', ')};};
  const now=tally(fresh.map(item=>item.severity)),earlier=tally(folded);
  const all=[...now.order,...earlier.order].sort((a,b)=>severityRank[b]-severityRank[a]);
  const severity=all[0]||'info',urgent=now.order.some(key=>persistentSeverities.has(key));
  // Folded persistent toasts keep their severity in the summary, which then
  // persists like the toasts it replaced.
  const extra=folded.length?` ${folded.length} earlier ${folded.length===1?'toast still needs':'toasts still need'} attention: ${earlier.breakdown}.`:'';
  // Without a burst (persistent arrivals across several updates) the summary
  // only counts the folded toasts.
  const newLabel=fresh.length===1?'new notification':'new notifications';
  const attention=urgent?(fresh.length===1?' needs attention':' need attention'):'';
  const reason=fresh.length?`${fresh.length} ${newLabel}${attention}: ${now.breakdown}.${extra}`:`${folded.length} more ${folded.length===1?'notification needs':'notifications need'} attention: ${earlier.breakdown}.`;
  return {severity,title:'notifications',reason,link:'#notifications',linkLabel:'Open notification center',persistent:urgent||folded.length>0};
 }
 node('modal')?.addEventListener('close',()=>{const stack=node('notification-toasts');if(stack&&stack.parentNode!==document.body){document.body.append(stack);showStack(stack);}});
 function schedule(run=generation){clearTimeout(timer);if(!started||document.hidden)return;timer=setTimeout(()=>{if(run===generation)refresh();},POLL_MS);}
 function connect(run){
  if(typeof EventSource!=='function'){setLive('polling');return;}
  setLive('connecting');
  if(stream)stream.close();
  const current=new EventSource('/api/notifications/stream');stream=current;
  current.onopen=()=>{if(stream===current&&run===generation&&started){streamRetryDelay=0;streamRetryAt=0;setLive('live');}};
  current.addEventListener('notifications',()=>{if(stream===current&&run===generation&&started){setLive('live');refresh();}});
  current.addEventListener('close',()=>{if(stream!==current||run!==generation)return;current.close();stream=null;if(typeof showLogin==='function')showLogin();else reset();});
  current.onerror=()=>{
   if(stream!==current||run!==generation||!started)return;
   // A non-200 stream response (for example 429 at stream capacity, or a proxy 502/503) fails the
   // EventSource permanently: the browser will not reconnect, so do not claim it is reconnecting.
   if(current.readyState===2){
    current.close();stream=null;
    streamRetryDelay=Math.min(STREAM_RETRY_MAX_MS,Math.max(STREAM_RETRY_MIN_MS,streamRetryDelay*2));streamRetryAt=Date.now()+streamRetryDelay;
    setLive('unavailable');if(open)status('Live updates are unavailable. The 30-second catch-up remains active.');return;
   }
   setLive('reconnecting');if(open)status('Live updates are reconnecting. The 30-second catch-up remains active.');
  };
 }
 async function refresh({keepStatus=false}={}){
  if(!started||document.hidden)return;
  const run=generation,request=++requestRevision;
  try{
   const [count,page,arrivals]=await Promise.all([api('/notifications/unread-count'),api('/notifications?limit=8'),toastArrivals().catch(()=>null)]);
   await finishExits();
   if(run!==generation||request!==requestRevision)return;
   items=Array.isArray(page.items)?page.items.slice(0,8):[];setCount(count.unread,items);render();noteToasts(items,arrivals);
   lastSync=Date.now();syncDelayed=false;renderSync();
   // Bounded retry of a refused stream, only after an authoritative refresh succeeds.
   if(!stream&&liveState==='unavailable'&&Date.now()>=streamRetryAt)connect(run);
   if(!keepStatus)status(page.total?`Dismiss all applies to ${page.total} notification${page.total===1?'':'s'} for your account.`:'');
   fitPreview();
   if(isCenterHash())await refreshCenterList(renderRevision);
  }catch(error){
   if(run!==generation||request!==requestRevision)return;
   setCount(null);syncDelayed=true;renderSync();status('Notification updates are temporarily delayed. '+error.message);
  }finally{if(run===generation)schedule(run);}
 }
 // Keep live refreshes and read actions from replacing rows mid-dismissal.
 async function finishExits(){
  while(exits.size)await Promise.allSettled(exits.values());
 }
 async function slideOut(row){
  if(!open||!row?.offsetHeight||!row.animate||matchMedia('(prefers-reduced-motion: reduce)').matches)return;
  const list=row.parentElement;
  // Keep the grid track full size until the whole row has cleared the list.
  const away='translateX(100%)';
  const animation=row.animate([
   {transform:'translateX(0)',marginBottom:'0px',easing:'ease-in'},
   {transform:away,marginBottom:'0px',offset:0.5,easing:'ease-out'},
   {transform:away,marginBottom:-row.getBoundingClientRect().height+'px'}
  ],{duration:340,fill:'forwards'});
  row.inert=true;
  list.style.overflow='clip';
  exits.set(animation,animation.finished);
  try{await animation.finished;}catch{/* Closing the preview cancels motion only. */}
  finally{
   exits.delete(animation);
   if(!exits.size)list.style.removeProperty('overflow');
  }
 }
 function cancelExits(){for(const animation of exits.keys())animation.cancel();}
 async function mutate(item,action,control){
  const run=generation;
  requestRevision++;
  control.disabled=true;
  try{
   await api(`/notifications/${encodeURIComponent(item.id)}/${action}`,'POST',{revision:item.revision});
   if(run!==generation||!started)return;
   // A poll may have replaced the object and its button during the POST.
   const index=items.findIndex(entry=>entry.id===item.id&&entry.revision===item.revision);
   if(index<0)return;
   requestRevision++;
   const current=items[index],row=node('notification-list').children[index];
   if(action==='dismiss'){
    await slideOut(row);
    if(run!==generation||!started)return;
    items=items.filter(entry=>entry!==current);
    row.remove();
    if(!items.length)render();
   }else{
    await finishExits();
    if(run!==generation||!started)return;
    current.read=true;
    render();
   }
   fitPreview();
   status(action==='dismiss'?'Notification dismissed for your account.':'Notification marked read for your account.');
   const count=await api('/notifications/unread-count');
   if(run!==generation||!started)return;
   setCount(count.unread,items);
   if(isCenterHash())await refreshCenterList(renderRevision);
  }catch(error){if(run===generation&&started){status(error.message);if(control.isConnected)control.disabled=false;}}
 }
 function close({focus=false}={}){open=false;cancelExits();panel().hidden=true;button().setAttribute('aria-expanded','false');if(focus)button().focus();}
 function toggle(){
  if(open){close();return;}
  open=true;panel().hidden=false;button().setAttribute('aria-expanded','true');fitPreview();refresh();
 }
 function reset(){
  cancelExits();
  generation++;requestRevision++;centerRequestRevision++;centerDrawnRevision=null;pendingCenterRefresh=null;started=false;clearTimeout(timer);timer=0;items=[];open=false;toastSeen=null;clearToasts();clearToastClaims();
  if(stream){stream.close();stream=null;}
  panel().hidden=true;button().setAttribute('aria-expanded','false');setCount(null,[]);
  liveState='';lastSync=0;syncDelayed=false;streamRetryAt=0;streamRetryDelay=0;replayGap='';renderSync();
  dismissing=false;node('notification-dismiss-all').disabled=true;status('');node('notification-list').replaceChildren();node('notification-read-shown').disabled=true;centerItems=[];Object.assign(centerContext,{offset:0,unreadOnly:false,includeDismissed:false,severity:'',source:'',hostId:'',lifecycle:''});
 }
 function start(){generation++;requestRevision++;started=true;clearTimeout(timer);connect(generation);refresh();}
 button().addEventListener('click',toggle);node('notification-close').addEventListener('click',()=>close({focus:true}));node('notification-panel').querySelector('.notification-center-link').addEventListener('click',()=>close());node('notification-read-shown').addEventListener('click',event=>readShown(preview(),event.currentTarget));
 node('notification-dismiss-all').addEventListener('click',dismissAll);
 window.addEventListener('resize',fitPreview);
 const observer=new ResizeObserver(fitPreview);
 observer.observe(panel());
 observer.observe(node('notification-status'));
 observer.observe(syncNode());
 document.addEventListener('click',event=>{if(open&&!event.target.closest('.notification-shell'))close();});
 document.addEventListener('keydown',event=>{if(open&&event.key==='Escape'){close({focus:true});event.preventDefault();}});
 document.addEventListener('visibilitychange',()=>{if(document.hidden)clearTimeout(timer);else if(started)refresh();});
 function query(){
  const params=new URLSearchParams({limit:String(CENTER_PAGE),offset:String(centerContext.offset)});
  if(centerContext.unreadOnly)params.set('unread_only','true');
  if(centerContext.includeDismissed)params.set('include_dismissed','true');
  for(const [key,value] of [['severity',centerContext.severity],['source',centerContext.source],['host_id',centerContext.hostId],['lifecycle',centerContext.lifecycle]])if(value)params.set(key,value);
  return params;
 }
 function centerItem(item){
  const article=element('article','card notification-center-item'+(item.read?' is-read':''));article.dataset.severity=item.severity||'info';
  article.dataset.eventId=item.id;
  const meta=element('div','notification-meta');meta.append(element('span','notification-severity',item.severity||'info'),element('span','',readableSource(item.source)));
  if(item.host_id){
   const host=element('span','',hostName(item.host_id));
   if(typeof hostUpgradeBadge==='function')host.insertAdjacentHTML('beforeend',hostUpgradeBadge(item.host_id));
   meta.append(host);
  }
  if(item.lifecycle==='resolved')meta.append(element('span','notification-resolved','resolved'));
  if(item.dismissed)meta.append(element('span','notification-dismissed','dismissed'));
  const stamp=element('time','',Number.isFinite(item.created)?new Date(item.created*1000).toLocaleString():'Time unavailable');if(Number.isFinite(item.created))stamp.dateTime=new Date(item.created*1000).toISOString();meta.append(stamp);
  const reason=element('p','notification-reason',item.reason||'Reason unavailable'),actions=element('div','notification-actions'),link=safeLink(item.deep_link);
  if(link){const anchor=element('a','button','Open subject');anchor.href=link;anchor.dataset.notificationAction='open';actions.append(anchor);}
  if(!item.read&&!item.dismissed){const read=element('button','quiet','Mark read');read.type='button';read.dataset.notificationAction='read';read.addEventListener('click',()=>centerMutate(item,'read',read));actions.append(read);}
  if(!item.dismissed){const dismiss=element('button','quiet','Dismiss');dismiss.type='button';dismiss.dataset.notificationAction='dismiss';dismiss.addEventListener('click',()=>centerMutate(item,'dismiss',dismiss));actions.append(dismiss);}
  else{const restore=element('button','quiet','Restore');restore.type='button';restore.dataset.notificationAction='restore';restore.setAttribute('aria-label','Restore this notification to your default history. It stays read.');restore.addEventListener('click',()=>centerMutate(item,'restore',restore));actions.append(restore);}
  article.append(meta,reason,actions);return article;
 }
 async function centerMutate(item,action,control){
  // Disabling the button drops focus to the body, so remember the keyboard context for the re-render.
  const focused=document.activeElement===control;control.disabled=true;
  if(focused)centerFocus={id:item.id,action};
  try{await api(`/notifications/${encodeURIComponent(item.id)}/${action}`,'POST',{revision:item.revision});await refresh();}
  catch(error){if(control.isConnected){control.disabled=false;if(focused)control.focus();}toast(error.message);}
  finally{if(centerFocus?.id===item.id)centerFocus=null;}
 }
 function applyCenterPage(page,preserveFocus=true){
  const list=node('notification-center-list');if(!list)return;
  const active=document.activeElement,activeCard=active?.closest?.('[data-event-id]');
  const focus=preserveFocus&&activeCard&&list.contains(active)?{id:activeCard.dataset.eventId,action:active.dataset.notificationAction||''}:(preserveFocus&&centerFocus);
  list.replaceChildren();centerItems=page.items.slice();syncReadShown(node('notification-center-read-shown'),centerItems);
  if(page.items.length)for(const item of page.items)list.append(centerItem(item));else{const empty=element('div','card notification-empty');empty.append(element('strong','','No matching notifications.'),element('p','help','Adjust the filters or wait for a new event visible to your account.'));list.append(empty);}
  const range=node('notification-center-range'),previous=node('notification-center-prev'),next=node('notification-center-next');
  if(range)range.textContent=page.items.length?`${page.offset+1}–${Math.min(page.offset+page.items.length,page.total)} of ${page.total}`:`${page.total||0} notifications`;
  if(previous)previous.disabled=!page.offset;if(next)next.disabled=!page.more;
  if(focus){const card=[...list.querySelectorAll('[data-event-id]')].find(candidate=>candidate.dataset.eventId===focus.id);const controls=card?[...card.querySelectorAll('[data-notification-action]')]:[],counterpart={dismiss:'restore',restore:'dismiss'}[focus.action];const target=controls.find(candidate=>candidate.dataset.notificationAction===focus.action)||controls.find(candidate=>candidate.dataset.notificationAction===counterpart);if(target)target.focus();}
 }
 // Status filters on each event's current revision lifecycle (issue #835).
 const STATUS_FILTERS=[['active','Active'],['resolved','Resolved']];
 function lifecycleFilter(value){return STATUS_FILTERS.some(([key])=>key===value)?value:'';}
 function statusFilterField(){return `<label>Status<select name="lifecycle"><option value="">All statuses</option>${STATUS_FILTERS.map(([value,label])=>`<option value="${value}" ${centerContext.lifecycle===value?'selected':''}>${label}</option>`).join('')}</select></label>`;}
 // The center's filters and page live in its hash, so a reload, a copied link
 // and Back/Forward reopen the same view (issue #1168). Every value read from the
 // hash is checked before use and the hash is then rewritten in canonical form.
 const CENTER_PAGE=25,MAX_CENTER_PAGE=10000,SEVERITIES=['critical','high','medium','low','info'],SOURCE_PATTERN=/^[a-z0-9][a-z0-9_.-]{0,39}$/;
 function isCenterHash(hash=location.hash){return hash==='#notifications'||hash.startsWith('#notifications?');}
 function centerAddress(context=centerContext){
  const params=new URLSearchParams();
  for(const [key,value] of [['severity',context.severity],['source',context.source],['host',context.hostId],['status',context.lifecycle]])if(value)params.set(key,value);
  if(context.unreadOnly)params.set('unread','1');
  if(context.includeDismissed)params.set('dismissed','1');
  if(context.offset>0)params.set('page',String(Math.floor(context.offset/CENTER_PAGE)+1));
  const text=params.toString();
  return '#notifications'+(text?'?'+text:'');
 }
 function readCenterHash(){
  const params=new URLSearchParams(isCenterHash()?location.hash.slice('#notifications?'.length):'');
  const severity=params.get('severity')||'',source=params.get('source')||'',host=params.get('host')||'',number=params.get('page')||'';
  const visibleHosts=typeof hosts!=='undefined'&&Array.isArray(hosts)?hosts:[];
  const pageNumber=/^[1-9]\d{0,4}$/.test(number)?Math.min(Number(number),MAX_CENTER_PAGE):1;
  Object.assign(centerContext,{severity:SEVERITIES.includes(severity)?severity:'',source:SOURCE_PATTERN.test(source)?source:'',hostId:visibleHosts.some(item=>item.id===host)?host:'',lifecycle:lifecycleFilter(params.get('status')||''),unreadOnly:params.get('unread')==='1',includeDismissed:params.get('dismissed')==='1',offset:(pageNumber-1)*CENTER_PAGE});
  canonicalCenterHash();
 }
 function canonicalCenterHash(){const address=centerAddress();if(isCenterHash()&&location.hash!==address)history.replaceState(null,'',address);}
 // A changed view becomes a history entry and renders quietly through hashchange,
 // keeping the current list until the new page arrives; an unchanged one (Apply
 // with the same filters) simply queries again.
 function navigateCenter(changes,revision){
  const address=centerAddress({...centerContext,...changes});
  if(location.hash===address){Object.assign(centerContext,changes);center(revision).catch(error=>toast(error.message));}
  else{if(typeof quietRender!=='undefined')quietRender=true;location.hash=address;}
 }
 async function fetchCenterPage(revision,request){
  const active=()=>request===centerRequestRevision&&currentView(revision,'notifications')&&location.hash===centerAddress();
  if(!active())return null;
  let page=await api('/notifications?'+query());
  if(!active())return null;
  // Apply the same fallback after a live update or account action empties the final page.
  if(!page.items.length&&centerContext.offset>0&&Number.isInteger(page.total)&&page.total>=0){
   centerContext.offset=page.total?Math.min(Math.floor((page.total-1)/CENTER_PAGE),MAX_CENTER_PAGE-1)*CENTER_PAGE:0;
   canonicalCenterHash();
   page=await api('/notifications?'+query());
  }
  return active()?page:null;
 }
 async function refreshCenterList(revision=renderRevision){
  if(!currentView(revision,'notifications'))return;
  // Quiet navigation keeps the old list until the new view is drawn.
  if(centerDrawnRevision!==revision){
   pendingCenterRefresh=revision;
   return;
  }
  const request=++centerRequestRevision,page=await fetchCenterPage(revision,request);
  if(page)applyCenterPage(page);
 }
 async function center(revision=renderRevision){
  if(!currentView(revision,'notifications'))return;
  centerDrawnRevision=null;
  readCenterHash();
  const request=++centerRequestRevision,root=node('content'),page=await fetchCenterPage(revision,request);
  if(!page||!root.isConnected)return;
  const hostOptions=hosts.map(host=>`<option value="${esc(host.id)}" ${centerContext.hostId===host.id?'selected':''}>${esc(PatchyUI.upgradeOption(host))}</option>`).join('');
  root.innerHTML=PatchyUI.heading('notifications','Notification history','Permission-filtered attention and recovery notes, kept separate from operational acknowledgement.')+`<section class="card notification-center-controls"><form id="notification-filters"><div class="form-grid"><label>Severity<select name="severity"><option value="">All severities</option>${['critical','high','medium','low','info'].map(value=>`<option value="${value}" ${centerContext.severity===value?'selected':''}>${value}</option>`).join('')}</select></label><label>Source<input name="source" value="${esc(centerContext.source)}" maxlength="40" pattern="[a-z0-9][a-z0-9_.\\-]*" placeholder="All sources"></label><label>Server<select name="host_id"><option value="">All servers</option>${hostOptions}</select></label></div><div class="actions"><label class="check"><input name="unread_only" type="checkbox" ${centerContext.unreadOnly?'checked':''}>Unread only</label><label class="check"><input name="include_dismissed" type="checkbox" ${centerContext.includeDismissed?'checked':''}>Include dismissed</label><button type="submit">Apply filters</button><button type="button" class="quiet" id="notification-filters-clear">Clear</button><button type="button" class="quiet" id="notification-center-read-shown" disabled>Mark shown read</button></div></form><p class="help">Read, Mark shown read, Dismiss, Dismiss all and Restore affect only your account. Include dismissed shows what you dismissed; Restore returns it to your default history without marking it unread. Mark shown read covers only this page; anything that changes after it loaded stays unread. They never acknowledge an alert, resolve an incident, approve AI work or run remediation.</p></section><section id="notification-center-list" aria-label="Notification history"></section><div class="actions notification-center-pages"><button id="notification-center-prev">Previous</button><span class="help" id="notification-center-range"></span><button id="notification-center-next">Next</button></div><p class="help notification-center-coverage">Authenticated server push refreshes this page from durable, permission-filtered history. A 30-second polling fallback remains active. New notifications also appear as toasts: info, low and medium toasts hide after a few seconds (pausing while you hover or focus them), and high and critical toasts stay until you hide them, read or dismiss the notification, or sign out. Hiding a toast leaves the notification unread. Complete failover acceptance remains planned.</p>`;
  applyCenterPage(page,false);
  node('notification-filters').querySelector('.form-grid').insertAdjacentHTML('beforeend',statusFilterField());
  node('notification-filters').onsubmit=event=>{event.preventDefault();const form=new FormData(event.currentTarget);navigateCenter({offset:0,severity:String(form.get('severity')||''),source:String(form.get('source')||'').trim(),hostId:String(form.get('host_id')||''),lifecycle:lifecycleFilter(form.get('lifecycle')),unreadOnly:form.has('unread_only'),includeDismissed:form.has('include_dismissed')},revision);};
  node('notification-center-read-shown').onclick=event=>readShown(centerItems,event.currentTarget);
  node('notification-filters-clear').onclick=()=>navigateCenter({offset:0,unreadOnly:false,includeDismissed:false,severity:'',source:'',hostId:'',lifecycle:''},revision);
  node('notification-center-prev').onclick=()=>navigateCenter({offset:Math.max(0,centerContext.offset-CENTER_PAGE)},revision);
  node('notification-center-next').onclick=()=>navigateCenter({offset:Math.min(centerContext.offset+CENTER_PAGE,(MAX_CENTER_PAGE-1)*CENTER_PAGE)},revision);
  centerDrawnRevision=revision;
  if(pendingCenterRefresh===revision){
   pendingCenterRefresh=null;
   refreshCenterList(revision).catch(error=>{
    if(currentView(revision,'notifications'))status('Notification updates are temporarily delayed. '+error.message);
   });
  }
 }
 return {start,reset,refresh,center};
})();
