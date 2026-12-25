'use strict';
const $=s=>document.querySelector(s), esc=PatchyUI.esc;
const packageViewContext=new Map();
const aiListContext=new Map();
const startupViewContext=new Map();
const historyViewContext=new Map();
const activityViewContext=new Map();const investigationListAddress=new Map();let investigationFilterFocus=null;
const fleetReviewContext={q:'',filter:'attention',offset:0};
const directoryDefaults={q:'',state:'all',ai:'all',upgrade:'all',sort:'default',offset:0};
const serverListContext={...directoryDefaults};
let csrf='',hosts=[],selected='',page='overview',toastTimer,modalRevision=0,releaseRequest=0,renderRevision=0,sessionRevision=0,currentUser=null;
const date=t=>t?new Date(t*1000).toLocaleString():'Not yet';
const badge=s=>`<span class="badge ${esc(s)}">${esc(s)}</span>`;
function apiErrorMessage(detail){
 // Never echo rejected input: arrays/objects (FastAPI validation shapes from proxies or older servers) reduce to "field: message".
 if(typeof detail==='string')return detail.slice(0,300);
 const label=loc=>Array.isArray(loc)?loc.filter(x=>typeof x==='string'&&x!=='body'&&x!=='query').slice(-1)[0]||'':'';
 if(Array.isArray(detail)){const parts=detail.slice(0,3).map(x=>{if(!x||typeof x!=='object'||typeof x.msg!=='string')return '';const f=label(x.loc);return (f?f+': ':'')+x.msg.slice(0,120);}).filter(Boolean);return parts.join('; ');}
 if(detail&&typeof detail==='object'&&typeof detail.msg==='string')return detail.msg.slice(0,200);
 return '';
}
async function api(path,method='GET',body,signal){const session=sessionRevision;const r=await fetch('/api'+path,{method,signal,headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body===undefined?undefined:JSON.stringify(body)});const text=await r.text();let data={},parsed=true;if(text){try{data=JSON.parse(text);}catch{parsed=false;}}if(session!==sessionRevision&&path!=='/sso')throw Error('Session changed; previous response discarded');if(!r.ok){if(r.status===401)showLogin(csrf?'Session expired. Sign in again.':'');throw Object.assign(Error(apiErrorMessage(parsed&&data?data.detail:undefined)||`Request failed (HTTP ${r.status}${r.statusText?' '+r.statusText:''})`),{status:r.status});}if(!parsed)throw Error(`Unexpected non-JSON response (HTTP ${r.status})`);return data;}
function toast(message,global=false){
 const target=global?$('#toast'):$('#modal').open?$('#modal-message'):$('#toast');
 target.textContent=message;target.classList.remove('hidden');target.style.display='block';
 clearTimeout(toastTimer);toastTimer=setTimeout(()=>{target.style.display='none';},6000);
}
// Success feedback for a navigation is shown once the matching hashchange render has finished.
let pendingNavToast=null;
async function navigateWithToast(hash,message){
 pendingNavToast={hash,message,session:sessionRevision};
 if(location.hash===hash){await render();return;}
 location.hash=hash;
}
function flushNavToast(revision){
 const pending=pendingNavToast;if(!pending||revision!==renderRevision)return;
 pendingNavToast=null;
 if(pending.session===sessionRevision&&location.hash===pending.hash&&!$('#shell').classList.contains('hidden'))toast(pending.message);
}
function loginError(message){$('#login-error').textContent=message;$('#login-error-mascot').hidden=!message;}
function showLogin(reason=''){
 NotificationShell.reset();
 pendingNavToast=null;sessionRevision++;renderRevision++;modalRevision++;releaseRequest++;
 packageViewContext.clear();aiListContext.clear();assessmentOffsets.clear();startupViewContext.clear();historyViewContext.clear();activityViewContext.clear();investigationListAddress.clear();Object.assign(fleetReviewContext,{q:'',filter:'attention',offset:0});Object.assign(serverListContext,directoryDefaults);csrf='';hosts=[];selected='';currentUser=null;document.body.dataset.role='viewer';document.title='Sign in · Mr Patchy';
 $('#modal').close();$('#modal-body').replaceChildren();$('#content').replaceChildren();
 $('#toast').style.display='none';clearTimeout(toastTimer);
 loginError(reason);
 $('#login').classList.remove('hidden');$('#shell').classList.add('hidden');
}
function isAdmin(){return currentUser?.role==='admin';}
function currentView(revision,name){return revision===renderRevision&&page===name&&!$('#shell').classList.contains('hidden');}
function showShell(){$('#login').classList.add('hidden');$('#shell').classList.remove('hidden');NotificationShell.start();}
function heading(title,sub,button=''){return PatchyUI.heading(page,title,sub,button);}
function empty(title,text,action=''){return PatchyUI.empty(title,text,action);}
function serverSelect(){return `<select id="server-select" aria-label="Select server">${hosts.map(h=>`<option value="${esc(h.id)}" ${h.id===selected?'selected':''}>${esc(PatchyUI.upgradeOption(h))}</option>`).join('')}</select>`;}
// Index each loaded host list once. Refresh and sign-out replace the array.
const hostIndexes=new WeakMap();
function listedHost(id){
 if(!hostIndexes.has(hosts))hostIndexes.set(hosts,new Map(hosts.map(host=>[host.id,host])));
 return hostIndexes.get(hosts).get(id);
}
function hostName(id){return listedHost(id)?.name||id;}
function hostUpgradeBadge(id){return PatchyUI.upgradeBadge(listedHost(id));}
function alertHostLabel(id){
 const host=listedHost(id);
 return esc(host?.name||id)+PatchyUI.upgradeBadge(host);
}
function bindSelect(fn){$('#server-select')?.addEventListener('change',e=>{selected=e.target.value;fn().catch(error=>toast(error.message));});}
function modal(title,html){modalRevision++;$('#modal-message').classList.add('hidden');$('#modal-message').textContent='';$('#modal-title').textContent=title;$('#modal-body').innerHTML=html;$('#modal').showModal();}
function modalRequest(){
 const revision=modalRevision,session=sessionRevision;
 const active=()=>revision===modalRevision&&session===sessionRevision;
 const sameSession=()=>session===sessionRevision;
 return {active,sameSession,close(message){if(!sameSession())return false;if(active())$('#modal').close();toast(message,true);return true;},error(error){if(!sameSession())return false;toast(error.message,!active());return true;}};
}
let quietRender=false, activeRender=0;
async function render(){
 const quiet=quietRender;quietRender=false;
 const revision=++renderRevision;
 activeRender=revision;
 const startHash=location.hash;
 let requested=location.hash.slice(1)||'overview';
 requested=requested.split('?')[0];
 if(requested.startsWith('overview/'))requested='overview';
 if(requested.startsWith('ai-logs/'))requested='ai-logs';
 if(requested.startsWith('investigations/'))requested='investigations';
 if(requested.startsWith('activity/'))requested='activity';
 if(requested.startsWith('settings/'))requested='settings';
 if(requested.startsWith('servers/'))requested='servers';
 if(!['files','security','overview','servers','packages','updates','repositories','investigations','triage-queue','activity','schedules','settings','history','users','ai-logs','notifications'].includes(requested))requested='overview';
 try{
  const [me,list,patching]=await Promise.all([api('/identity'),api('/hosts'),['overview','servers'].includes(requested)?loadPatchAttention(revision).catch(()=>null):null]);
  if(revision!==renderRevision)return;
  setPatchAttention(patching);
  currentUser=me;document.body.dataset.role=me.role;hosts=list;
  $('#application-version').textContent=me.version?'v'+me.version:'SELF-HOSTED';
  if(!isAdmin()&&['files','security','settings','repositories','schedules','users','ai-logs'].includes(requested)){
   requested='overview';if(location.hash===startHash)history.replaceState(null,'','#overview');
  }
  page=requested;
  document.querySelectorAll('[data-nav]').forEach(a=>{a.classList.toggle('active',a.dataset.nav===page);if(a.dataset.nav===page)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');});
  const currentLink = document.querySelector('#workspace-navigation [aria-current="page"]');
  const rail = currentLink?.parentElement;
  if (rail && !rail.classList.contains('expanded') && rail.scrollWidth > rail.clientWidth) {
   const item = currentLink.getBoundingClientRect(), viewport = rail.getBoundingClientRect();
   if (item.left < viewport.left || item.right > viewport.right) {
    rail.scrollLeft += item.left - viewport.left - (rail.clientWidth - item.width) / 2;
   }
  }
  $('#breadcrumb').textContent='Workspace / '+PatchyUI.pages[page];
  document.title=PatchyUI.pages[page]+' · Mr Patchy';
  if(!hosts.some(h=>h.id===selected))selected=hosts[0]?.id||'';
  if(!quiet)$('#content').innerHTML=PatchyUI.loading();
  await ({files:fleetFileStatus,security:fleetSecurityCoverage,overview,servers:rev=>servers(rev,quiet),packages,updates:fleetUpdates,repositories,investigations,'triage-queue':triageQueue,activity,schedules,settings,history:packageHistory,users,'ai-logs':aiDiagnostics,notifications:revision=>NotificationShell.center(revision)}[page])(revision);
  flushNavToast(revision);
 }catch(error){if(revision===renderRevision)pendingNavToast=null;if(revision===renderRevision&&!$('#shell').classList.contains('hidden')){$('#content').innerHTML='<h1 id="page-title" tabindex="-1">Unable to load this view.</h1>'+PatchyUI.error('Let’s try that again.',esc(error.message),'<button id="retry-view" class="primary">Retry loading</button>');$('#retry-view').onclick=render;}}
 finally{if(activeRender===revision)activeRender=0;}
}
// Background refresh: keep the old view while fetching, then restore scroll and focus.
function focusKey(el){
 const root=$('#content');if(!el||el===document.body||!root||!root.contains(el))return null;
 const keys=['id','href','data-action','data-id','data-nav','name'];
 return {tag:el.tagName,attrs:keys.map(k=>[k,el.getAttribute(k)]).filter(pair=>pair[1]!==null),text:(el.textContent||'').trim().slice(0,80)};
}
function restoreFocus(key){
 if(!key)return;
 const matches=[...$('#content').querySelectorAll(key.tag.toLowerCase())].filter(el=>key.attrs.every(([k,v])=>el.getAttribute(k)===v));
 const target=matches.find(el=>(el.textContent||'').trim().slice(0,80)===key.text)||matches[0];
 if(target)target.focus({preventScroll:true});
}
async function refreshInBackground(){
 const root=$('#content');
 if(activeRender===renderRevision || root.querySelector('details[open], [data-overview-panel][aria-busy=true]'))return;
 const y=window.scrollY,active=document.activeElement,key=focusKey(active),before=renderRevision,nodes=[...root.childNodes],html=root.innerHTML;
 quietRender=true;
 await render();
 if(renderRevision!==before+1)return;
 // Unchanged data: put the original nodes back so DOM, focus and assistive-technology context survive.
 if(!root.querySelector('[data-overview-panel]')&&root.innerHTML===html){root.replaceChildren(...nodes);if(key&&active&&root.contains(active))active.focus({preventScroll:true});window.scrollTo(0,y);return;}
 window.scrollTo(0,y);restoreFocus(key);
}
// Fleet application inventory coverage (#2697): renders the stored-evidence rollups of
// /api/workload-coverage and /api/python-dependency-coverage. A server is shown as having
// none only when the API lists it as complete and empty; anything malformed reads as unknown.
const APP_COVERAGE_LIST_LIMIT=6;
function appCoverageCount(value){return Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'Unknown';}
function appCoverageSection(kind,title,data,names,spec){
 const failed=`<section class="app-coverage" data-app-coverage="${kind}" data-state="unavailable"><h3>${title}</h3><p class="notice" role="status">${spec.failed}</p></section>`;
 if(!data||typeof data!=='object'||Array.isArray(data)||!data.counts||typeof data.counts!=='object')return failed;
 const c=data.counts,list=value=>Array.isArray(value)?value:null;
 const unknown=list(data.unknown),none=list(data.servers_without),gaps=(list(data.gaps)||[]).filter(g=>typeof g==='string');
 const statuses=[['complete','Complete'],['partial','Partial'],['stale','Stale'],['unavailable','Unavailable'],['not_collected','Not collected']];
 const total=statuses.reduce((sum,[key])=>Number.isSafeInteger(c[key])&&c[key]>=0&&sum!==null?sum+c[key]:null,0);
 const known=unknown!==null&&none!==null&&total!==null&&none.every(id=>typeof id==='string');
 // Any doubt about the summary withholds the "confirmed none" count as well as the list.
 const facts=[...statuses.map(([key,label])=>[label,c[key]]),[spec.noneLabel,known?none.length:null],...spec.facts(data)];
 const state=!known||unknown.length?'review':total===0?'empty':'ok';
 const server=id=>typeof id==='string'&&id?`<a href="${serverLink(id)}">${esc(names.get(id)||id)}${hostUpgradeBadge(id)}</a>`:'<span class="help">Unidentified server</span>';
 const rows=(unknown||[]).slice(0,APP_COVERAGE_LIST_LIMIT).map(row=>{
  const item=row&&typeof row==='object'?row:{},messages=(list(item.messages)||[]).filter(m=>typeof m==='string');
  const status=statuses.find(([key])=>key===item.status);
  return `<li>${server(item[spec.idKey])} · ${esc(status?status[1]:'Unknown')}${messages.length?`<ul>${messages.map(m=>`<li>${esc(m)}</li>`).join('')}</ul>`:''}</li>`;
 }).join('');
 const more=unknown&&unknown.length>APP_COVERAGE_LIST_LIMIT?`<p class="help">${(unknown.length-APP_COVERAGE_LIST_LIMIT).toLocaleString()} more server(s) with unknown or incomplete coverage are not listed.</p>`:'';
 const summary=!known?`<p class="notice" role="status">The coverage summary was incomplete, so no server is shown as having ${spec.noun}.</p>`
  :total===0?'<p class="help">No enabled server you can read has stored coverage yet.</p>'
  :unknown.length?`<h4>Unknown or incomplete coverage</h4><ul class="app-coverage-list">${rows}</ul>${more}`
  :`<p class="help">Every listed server has complete, fresh coverage.</p>`;
 return `<section class="app-coverage" data-app-coverage="${kind}" data-state="${state}"><h3>${title}</h3><dl class="fleet-review-facts app-coverage-facts">${facts.map(([label,value])=>`<div><dt>${esc(label)}</dt><dd>${appCoverageCount(value)}</dd></div>`).join('')}</dl>${summary}${gaps.length?`<details><summary>Coverage gaps (${gaps.length})</summary><ul class="app-coverage-gaps">${gaps.map(g=>`<li>${esc(g)}</li>`).join('')}</ul></details>`:''}</section>`;
}
function fleetPostureCard(data){
 const labels={ssh:'SSH',mac:'SELinux and AppArmor',accounts:'Accounts and keys',sudo:'Sudo',firewall:'Firewall',audit:'Audit and logging'};
 const keys=Object.keys(labels),states=['fail','unknown','pass','not_applicable'];
 const count=n=>Number.isSafeInteger(n)&&n>=0;
 const valid=count(data?.total)&&count(data.affected)&&data.affected<=data.total&&Array.isArray(data.servers)&&data.servers.length===Math.min(50,data.affected)&&
  keys.every(k=>states.every(s=>count(data.families?.[k]?.[s]))&&states.reduce((n,s)=>n+data.families[k][s],0)===data.total)&&
  data.servers.every(r=>typeof r?.host_id==='string'&&[r.failed,r.unknown].every(a=>Array.isArray(a)&&a.every(k=>keys.includes(k))));
 const title='<section class="card fleet-reading" data-fleet-posture><h2>Security posture</h2>';
 if(!valid)return title+'<p role="status">Posture coverage unavailable. Reload Monitoring to retry.</p></section>';
 const names=a=>a.map(k=>labels[k]).join(', ');
 const link=r=>`<li><a class="mint" href="#servers/${esc(encodeURIComponent(r.host_id))}/overview/system">${esc(r.name||r.host_id)}${hostUpgradeBadge(r.host_id)}</a>${r.failed.length?` · Failed · ${esc(names(r.failed))}`:''}${r.unknown.length?` · Unknown · ${esc(names(r.unknown))}`:''}</li>`;
 const family=k=>`<li><strong>${esc(labels[k])}</strong><span>${data.families[k].fail} failed · ${data.families[k].unknown} unknown</span><span class="help">${data.families[k].pass} passed · ${data.families[k].not_applicable} not applicable</span></li>`;
 return title+`<p>Enabled servers with failed or unknown checks · ${data.affected} of ${data.total}</p><ul class="posture-totals">${keys.map(family).join('')}</ul>
 <p class="help">Each server counts once per category. Failures take priority over unknowns. Reviewed exceptions still count as failures.</p>
 ${data.affected?`<details><summary>Review servers (${data.servers.length} of ${data.affected})</summary><ul class="posture-servers">${data.servers.map(link).join('')}</ul></details>`:''}</section>`;
}

function appCoverageSummary(workloads,python,hostRows){
 const names=new Map((Array.isArray(hostRows)?hostRows:[]).filter(h=>h&&typeof h.id==='string').map(h=>[h.id,String(h.name||h.id)]));
 const pick=(obj,key)=>obj&&typeof obj==='object'?obj[key]:undefined;
 const w=workloads&&typeof workloads==='object'?{...workloads,servers_without:workloads.servers_without_workloads}:workloads;
 const p=python&&typeof python==='object'?{...python,servers_without:python.servers_without_dependencies}:python;
 return `<section class="card fleet-reading" data-fleet-app-coverage><h2>Application inventory coverage</h2><p class="help">From stored collection results for the enabled servers you can read; not a live probe. A server counts as having none only when its latest report is complete and fresh. Every other server is unknown, not empty.</p><div class="fleet-summary-grid app-coverage-grid">${
  appCoverageSection('containers','Container workloads',w,names,{idKey:'server_id',noun:'no containers',noneLabel:'Confirmed no containers',
   failed:'Container coverage could not be loaded. Absence of data is not evidence that a server runs no containers.',
   facts:d=>[['Running containers',pick(d.workloads,'running')],['Stopped containers',pick(d.workloads,'stopped')],['Image IDs (not scanned)',Array.isArray(d.images)?d.images.length:null]]})
 }${
  appCoverageSection('python','Python dependencies',p,names,{idKey:'server',noun:'no Python dependencies',noneLabel:'Confirmed no Python packages',
   failed:'Python dependency coverage could not be loaded. Absence of data is not evidence that a server has no Python packages.',
   facts:d=>[['Readable environments',pick(d.environments,'accessible')],['Unreadable environments',Number.isSafeInteger(pick(d.environments,'inaccessible'))&&Number.isSafeInteger(pick(d.environments,'unreadable'))?d.environments.inaccessible+d.environments.unreadable:null],['Package records',d.components]]})
 }</div><p class="help">Container images are listed by immutable ID only; their contents are not scanned. Open a server's System section for its collected details.</p></section>`;
}
// Fleet contact is an observation, never a component readiness or protection claim.
// Newest finished patch outcome per server that needs attention (#3283). Read-only; null when it could not be loaded.
let patchAttention=new Map(),patchAttentionState=null;
async function loadPatchAttention(revision){
 const first=await api('/patch-attention');
 if(!first.more)return first;
 const items=[...first.items];
 // Bound follow-up requests by the original count. A moving fleet can
 // otherwise duplicate or omit a server while the pages load.
 while(items.length<first.total){
  if(revision!==renderRevision||!items.length)return null;
  const next=await api('/patch-attention?offset='+items.length);
  if(next.total!==first.total||!next.items.length)return null;
  items.push(...next.items);
 }
 if(items.length!==first.total||new Set(items.map(item=>item.host_id)).size!==first.total)return null;
 return {items,total:first.total,more:0};
}
function setPatchAttention(data){
 const valid=data&&Array.isArray(data.items);
 patchAttentionState=valid?{total:Number.isSafeInteger(data.total)?data.total:data.items.length,more:Number.isSafeInteger(data.more)?data.more:0}:null;
 patchAttention=new Map(valid?data.items.filter(item=>item&&typeof item.host_id==='string').map(item=>[item.host_id,item]):[]);
}
function patchAttentionSource(item){return item.source==='schedule'?'Schedule'+(item.schedule_name?' “'+item.schedule_name+'”':''):'Manual patch';}
function hostErrorNotice(h,card=false){
 if(!h.error)return '';
 const agent=isAdmin()&&h.enabled!==false&&!h.deleted_at&&/^Agent verification .*telemetry ingestion paused/.test(h.error);
 return `<p class="notice${card?' server-card-error':''}">${esc(agent?h.error.replace(/ Review Agent health\.$/,''):h.error)}${agent?` <a href="${serverLink(h.id,'agent')}">Open Agent health →</a>`:''}</p>`;
}
function patchAttentionLinks(id){
 return `<a href="${serverLink(id,'patching')}">Review patching timeline →</a> <a href="${serverLink(id,'packages')}">Review packages →</a>`;
}
// A failed read is stated wherever a notice would have been; an absent notice alone would read as a clean server (#3421).
function patchAttentionUnavailable(){return patchAttentionState?'':'<p class="notice" role="status" data-patch-outcomes="unavailable">Patch outcomes could not be loaded. Absence of a notice is not evidence that patching succeeded.</p>';}
function patchAttentionNotice(item,id){
 return `<div class="notice patch-attention" role="status" data-patch-attention="${esc(item.state)}"><strong>${esc(item.label)}</strong> · ${esc(patchAttentionSource(item))} · ${date(item.at)}<br>${esc(item.summary)}${item.units?.length?`<br>Failed units named: ${item.units.map(unit=>'<code>'+esc(unit)+'</code>').join(', ')}`:''}<details open><summary>Recorded reason</summary><pre>${esc(item.detail)}</pre></details><span class="help">Shown until a later patch attempt on this server completes. This notice starts and retries nothing.</span><div class="actions">${patchAttentionLinks(id)}</div></div>`;
}
function fleetContactObservation(host,now){
 if(host.enabled===false)return {kind:'disabled',label:'Management disabled',reason:'Automatic management is paused; retained observations may be old.'};
 const seen=host.last_seen,age=now-seen;
 if(typeof seen!=='number'||!Number.isFinite(seen)||seen<=0)return {kind:'unknown',label:'No contact recorded',reason:'Enrollment or collection has not produced a usable contact timestamp.'};
 if(age<0)return {kind:'unknown',label:'Future contact timestamp',reason:'Clock disagreement prevents a freshness assessment.'};
 if(age>=120)return {kind:'stale',label:'Contact expired',reason:'No contact in the last two minutes. Current outcomes are unknown.'};
 if((host.integrity||[]).length||host.error||host.state!=='online')return {kind:'attention',label:'Review stored findings',reason:host.error||'Recent contact includes findings or a reported state that needs review.'};
 return {kind:'recent',label:'Recent contact',reason:'Contact within two minutes and no stored integrity findings. Individual collectors may still be stale.'};
}
function fleetObservation(host,now){
 const base=fleetContactObservation(host,now),patching=patchAttention.get(host.id);
 if(!patching||base.kind==='disabled')return base;
 // A contact gap stays the headline; the patch outcome is added so it is never hidden behind it.
 if(base.kind==='recent')return {kind:'attention',label:patching.label,reason:patching.summary};
 return {...base,reason:base.reason+' Latest patch outcome: '+patching.summary};
}
function patchAttentionCard(snapshot){
 if(!patchAttentionState)return '<section class="card fleet-reading" data-fleet-patching="unavailable"><h2>Patching attention</h2><p class="help">Patch outcomes could not be loaded. Absence of a notice is not evidence that patching succeeded.</p></section>';
 const known=new Map(snapshot.map(host=>[host.id,host])),rows=[...patchAttention.values()].filter(item=>known.has(item.host_id));
 if(!rows.length)return '<section class="card fleet-reading" data-fleet-patching="ok"><h2>Patching attention</h2><p class="help">No enabled server has a failed, blocked or missed patch attempt as its latest recorded outcome.</p></section>';
 const total=Math.max(patchAttentionState.total,rows.length);
 return `<section class="card fleet-reading" data-fleet-patching="review"><div class="card-head"><h2>Patching attention</h2><span class="badge warning">${esc(total)} server${total===1?'':'s'}</span></div><p class="help">Servers whose latest recorded patch attempt failed, was blocked or was missed. Review the recorded reason before retrying.</p><ul class="fleet-patching-list">${rows.slice(0,8).map(item=>`<li><a href="${serverLink(item.host_id)}">${esc(known.get(item.host_id).name)}</a> ${badge(item.state)} <span>${esc(item.summary)}</span> <span class="help">${esc(patchAttentionSource(item))} · ${date(item.at)}</span><div class="actions">${patchAttentionLinks(item.host_id)}</div></li>`).join('')}</ul>${total>8?`<p class="help">${esc(total-8)} more server(s) not listed. <a class="mint" href="#overview/review">Review all →</a></p>`:''}</section>`;
}
async function overview(revision=renderRevision){
 let requested=location.hash.slice(1)||'overview';
 // Summary links select a group once. The ordinary tab and background refresh retain manual filters.
 const group=new Map([['overview/review','attention'],['overview/recent','recent'],['overview/disabled','disabled']]).get(requested);
 if(group){
  Object.assign(fleetReviewContext,{q:'',filter:group,offset:0});
  requested='overview/attention';
  history.replaceState(history.state,'','#'+requested);
 }
 if(requested==='overview/files'&&isAdmin()){
  $('#breadcrumb').textContent='Workspace / Overview / File status';
  document.title='File status · Fleet Overview · Mr Patchy';
  await fleetFileStatus(revision,$('#content'),'overview');return;
 }
 const snapshot=[...hosts];
 const monitoring=requested==='overview/monitoring';
 const [d,spool,workloadCoverage,pythonCoverage,postureCoverage]=['overview/findings','overview/lifecycle'].includes(requested)?[]:await Promise.all([api('/dashboard'),api('/spool-health').catch(()=>null),monitoring?api('/workload-coverage').catch(()=>null):null,monitoring?api('/python-dependency-coverage').catch(()=>null):null,monitoring?api('/posture/coverage').catch(()=>null):null]);
 if(!currentView(revision,'overview'))return;
 // A navigation that landed while the dashboard loaded owns the address; never rewrite it to #overview.
 const addressUnchanged=(location.hash.slice(1)||'overview')===requested;
 const root=$('#content'),now=Date.now()/1000,observations=snapshot.map(host=>({host,...fleetObservation(host,now)}));
 const section=requested==='overview/attention'?'attention':requested==='overview/monitoring'?'monitoring':requested==='overview/findings'?'findings':requested==='overview/lifecycle'?'lifecycle':'summary';
 if(addressUnchanged&&!['overview','overview/attention','overview/monitoring','overview/findings','overview/lifecycle'].includes(requested))history.replaceState(null,'','#overview');
 const entries=[['summary','Summary'],['attention','Server attention'],['monitoring','Monitoring'],['findings','Integrity findings'],['lifecycle','OS support'],...(isAdmin()?[['files','File status']]:[])];
 const labels=Object.fromEntries(entries),link=key=>key==='summary'?'#overview':'#overview/'+key;
 $('#breadcrumb').textContent='Workspace / Overview / '+labels[section];document.title=labels[section]+' · Fleet Overview · Mr Patchy';
 const navigation='<nav class="overview-sections" aria-label="Fleet overview pages">'+PatchyUI.sectionNavigation(entries,section,link,entries.map(item=>item[0]),[])+'</nav>';
 const recent=observations.filter(row=>row.kind==='recent').length,attention=observations.filter(row=>!['recent','disabled'].includes(row.kind)).length;
 const disabled=observations.filter(row=>row.kind==='disabled').length;
 const num=value=>Number(value).toLocaleString();
 const spoolSummary=()=>{
  if(!spool?.counts)return '<section class="card fleet-reading" data-fleet-spool="unavailable"><h2>Agent event spool</h2><p class="help">Spool health could not be loaded. Absence of data is not evidence that no events were lost.</p></section>';
  const c=spool.counts,l=spool.loss,rows=spool.servers.map(row=>`<li>${badge(row.status==='stale'?'stale':row.pressure)} <a href="${serverLink(row.host_id)}">${esc(row.name||row.host_id)}${hostUpgradeBadge(row.host_id)}</a> ${row.invalid_batches?'· malformed batches found': ''} ${row.reserve_exhausted?'· at or below disk reserve ':''}· ${esc(row.utilization_percent)}% used · ${num(row.dropped_batches)} dropped batch(es), ${num(row.lost_observations)} lost observation(s)${row.status==='stale'?' · stale telemetry':''}</li>`).join('');
  const quiet=!rows&&!c.unavailable;
  const {warning_percent:warning,critical_percent:critical}=spool.thresholds??{};
  const validLimits=Number.isInteger(warning)&&Number.isInteger(critical)&&1<=warning&&warning<critical&&critical<=100;
  const criticalLabel=validLimits?`Critical (≥${critical}%)`:'Critical';
  const warningLabel=validLimits?`Warning (≥${warning}%)`:'Warning';
  const coverage=spool.delivery_coverage;
  const deliveryCounts=[
   [coverage?.available,'fresh reports'],
   [coverage?.no_receipt,'with no acknowledgment'],
   [coverage?.stale,'stale'],
   [coverage?.unavailable,'unavailable'],
  ];
  const validCoverage=deliveryCounts.every(([value])=>Number.isSafeInteger(value)&&value>=0)
   &&deliveryCounts.reduce((total,[value])=>total+value,0)===c.total;
  const deliverySummary=validCoverage
   ? '<strong>Delivery acknowledgments</strong> · '+deliveryCounts.map(([value,label])=>num(value)+' '+label).join(' · ')
   : 'Delivery acknowledgment coverage is unavailable.';
  const f=spool.flow;
  const measurement=(value,unit)=>Number.isFinite(value)&&value>=0?esc(value)+' '+unit:'unavailable';
  const timing=`<p class="help">Oldest backlog · ${measurement(spool.oldest_age_seconds,'s')} · Longest latest delivery · ${measurement(f?.max_delay_ms,'ms')}</p>`;
  const disk=spool.storage;
  const allocation=disk?.reporting?num(disk.allocated_bytes)+' bytes allocated across '+num(disk.reporting)+' fresh reports':'No fresh disk measurements';
  const reserve=disk?.reserve_measured?num(disk.reserve_exhausted)+' of '+num(disk.reserve_measured)+' measured servers at or below disk reserve':'No fresh reserve measurements';
  const activity=f?.reporting?`<p class="help">${num(f.pending_observations)} pending observations across ${num(f.pending_servers)} fresh reports. Across ${num(f.reporting)} reporting servers · ${num(f.retry_batches)} retried batches · ${num(f.failed_drains)} failed drains · ${num(f.observed_lost_observations)} lost observations across tracked spools.</p>`:'';
  return `<section class="card fleet-reading" data-fleet-spool="${quiet?'ok':'review'}"><h2>Agent event spool</h2><dl class="fleet-review-facts"><div><dt>${criticalLabel}</dt><dd>${num(c.critical)}</dd></div><div><dt>${warningLabel}</dt><dd>${num(c.warning)}</dd></div><div><dt>Stale telemetry</dt><dd>${num(c.stale)}</dd></div><div><dt>No counters reported</dt><dd>${num(c.unavailable)}</dd></div><div><dt>Cumulative lost observations</dt><dd>${num(l.lost_observations)}</dd></div></dl><p class="help">${deliverySummary}</p>${timing}${activity}<p class="help">Spool files · ${allocation}. ${reserve}.</p>${rows?`<ul class="fleet-spool-list">${rows}</ul>${spool.more?`<p class="help">${num(spool.more)} more server(s) not listed.</p>`:''}`:`<p class="help">${quiet?'No enabled server reports spool pressure or recorded loss.':'No listed pressure or loss.'}</p>`}<p class="help">From the latest stored telemetry of ${num(c.total)} enabled server(s); not a live probe. Servers without counters are not treated as healthy, and cumulative loss stays visible after recovery. Open a server for queue details.</p></section>`;
 };
 const integrityRows=()=>snapshot.filter(host=>host.enabled!==false&&!host.deleted_at)
  .flatMap(host=>(host.integrity||[]).map(item=>({host,item})));
 const stat=(label,value,detail,icon,style='',href='')=>`<${href?'a href="'+href+'"':'div'} class="stat ${style}">${PatchyUI.icon(icon)}<label>${label}</label><strong>${esc(value)}</strong><small>${detail}</small></${href?'a':'div'}>`;
 const intro=section==='findings'
  ?heading('Fleet integrity findings','Latest stored findings for enabled servers. Open a server to review its available records.')
  :section==='lifecycle'
  ?heading('OS support and migration','Servers whose verified release has ended, has passed standard support, or is inside the configured warning window. This report starts or schedules nothing.')
  :heading(section==='summary'?'Fleet overview':section==='attention'?'Server attention':'Monitoring coverage',section==='summary'?'Server contact, pending updates and patch deadlines.':section==='attention'?'Review contact gaps and stored findings before deciding what to do.':'Expected timing does not prove that a check succeeded.','<button class="primary" data-admin data-action="add">+ Add server</button>');
 const notice='<p class="help fleet-snapshot-note">This page combines stored snapshots, not a live health probe. Disabled servers are excluded from package totals. Contact freshness does not verify individual collectors, Docker readiness or malware protection.</p>';
 const tile=row=>`<article class="fleet-observation"><div class="fleet-observation-title">${PatchyUI.icon('servers')}<h3><a href="${serverLink(row.host.id)}">${esc(row.host.name)}${PatchyUI.upgradeBadge(row.host)}</a></h3>${badge(row.kind)}</div><p class="help">${esc(row.host.address)} · ${esc(row.host.architecture||'Architecture not reported')}</p><strong>${esc(row.label)}</strong><p>${esc(row.reason)}</p><p class="help">Last contact: ${date(row.host.last_seen)}</p><a class="button" href="${serverLink(row.host.id)}">Open server →</a></article>`;
 let content='';
 if(section==='summary'){
  const integrityCount=integrityRows().length;
  content=`<div class="stats">${stat('Recent contact',recent,'No stored integrity findings; not readiness','servers','accent','#overview/recent')}${stat('Servers to review',attention,'Contact gaps or stored findings','investigations',attention?'warn':'','#overview/review')}${stat('Updates available',d.updates,esc(d.packages.toLocaleString())+' installed package records','packages','','#updates')}${stat('Past patch deadline',d.overdue,'Based on configured priority deadlines','schedules',d.overdue?'warn':'')}</div>
   ${notice}
   <div class="quick-links" aria-label="Fleet shortcuts"><a href="#overview/review">${PatchyUI.icon('servers')} Review server attention ${PatchyUI.icon('arrow')}</a><a href="#updates">${PatchyUI.icon('packages')} Review updates</a><a href="#investigations">${PatchyUI.icon('investigations')} Investigate behaviors</a><a href="#schedules" data-admin>${PatchyUI.icon('schedules')} Plan patching</a></div>
   ${fleetUpgradeCard(snapshot)}
   ${patchAttentionCard(snapshot)}
   <div class="fleet-summary-grid"><section class="card fleet-reading"><div class="card-head"><h2>Review queue</h2><a class="mint" href="#overview/review">Review servers →</a></div><dl class="fleet-review-facts"><div><dt>Stored integrity findings</dt><dd><a class="mint" href="#overview/findings" aria-label="${integrityCount} stored integrity findings across enabled servers">${integrityCount}</a></dd></div><div><dt>Behaviors awaiting trust</dt><dd>${esc(d.investigations)}</dd></div><div><dt>Disabled servers</dt><dd><a class="mint" href="#overview/disabled" aria-label="${disabled} disabled servers">${disabled}</a></dd></div></dl><p class="help">Counts are observations, not confirmed attacks. A vulnerable version or AI opinion alone does not authorize containment.</p><a href="#overview/monitoring" class="mint">Understand collection & coverage →</a></section>
   <section class="card fleet-reading"><div class="card-head"><h2>Servers needing review</h2></div>
    ${attention ? `<ul class="attention-preview">${observations.filter(row=>!['recent','disabled'].includes(row.kind)).slice(0,3).map(row=>`<li><a href="${serverLink(row.host.id)}">${esc(row.host.name)}${PatchyUI.upgradeBadge(row.host)}</a><span>${esc(row.label)}</span></li>`).join('')}</ul><a class="mint" href="#overview/review">Review all ${attention} →</a>` : '<p class="help">No current contact gaps or stored findings among enabled servers.</p><a class="mint" href="#overview/monitoring">Review monitoring coverage →</a>'}
   </section></div>
   ${spoolSummary()}
   <section class="card fleet-reading"><div class="card-head"><h2>Your servers</h2><a class="mint" href="#servers">View all ${snapshot.length} →</a></div>${snapshot.length?`<div class="fleet-observation-grid">${observations.slice(0,3).map(tile).join('')}</div>`:empty('Make room for your first server','Enroll a supported Linux machine, verify installation, then review its collection results.','<button data-admin data-action="add">Enroll a server →</button>')}</section>`;
 }else if(section==='attention'){
  content=`<section class="card fleet-reading"><div class="toolbar" id="fleet-review-controls"><label>Find a server<input type="search" id="fleet-review-search" value="${esc(fleetReviewContext.q)}" placeholder="Name or address"></label><label>Review group<select id="fleet-review-filter"><option value="attention">Needs review</option><option value="all">All servers</option><option value="stale">Expired contact</option><option value="unknown">Unknown freshness</option><option value="disabled">Management disabled</option><option value="recent">Recent contact</option></select></label><button id="fleet-review-reset">Reset filters</button></div><p class="help" id="fleet-review-count" tabindex="-1" aria-describedby="fleet-review-page" role="status"></p><div id="fleet-review-cards"></div><div class="actions"><button id="fleet-review-prev">Previous</button><span class="help" id="fleet-review-page"></span><button id="fleet-review-next">Next</button></div></section>`;
 }else if(section==='findings'){
  content='<section class="card" id="fleet-integrity-findings"></section>';
 }else if(section==='lifecycle'){
  content='<section class="card fleet-reading" id="fleet-os-migration" aria-live="polite"><p class="help">Loading the migration queue…</p></section>';
 }else{
  content=`<div class="fleet-summary-grid"><section class="card fleet-reading"><h2>Collection & timing</h2><dl class="fleet-coverage-list"><div><dt>Repository checks</dt><dd>Configured every ${esc(d.repo_minutes)} minutes; package candidates come from central signed metadata.</dd></div><div><dt>Process observations</dt><dd>Normally sampled every 30 seconds. Short-lived activity can be missed.</dd></div><div><dt>Integrity observations</dt><dd>Managed files are normally checked every five minutes. This is bounded coverage, not a full filesystem scan.</dd></div><div><dt>Contact freshness</dt><dd>This view uses a two-minute window. Missing, expired or future timestamps cannot certify availability. Check each server's System & collector page for independent collection times.</dd></div></dl></section><section class="hero fleet-guide"><div><h2>AI and collection coverage</h2><p>AI triage is optional. Per-server pause and global policy govern provider calls; deterministic collection continues. Historical findings remain available.</p><a class="button" href="#servers">Choose a server →</a></div>${PatchyUI.mascot('inspect')}</section></div>
   ${fleetPostureCard(postureCoverage)}
   ${appCoverageSummary(workloadCoverage,pythonCoverage,snapshot)}
   <section class="card fleet-reading"><h2>Coverage has boundaries</h2><p>Recent contact is not proof that patching succeeded, a reboot took effect, an endpoint is clean, or every collector is current. Package totals describe retained inventory for enabled servers; held packages may still have candidates.</p><p>Review target errors, individual collection timestamps and operation outcomes. The deployment-health dashboard, remote readiness and expanded automatic protection remain unfinished.</p><div class="quick-links"><a href="#activity">${PatchyUI.icon('activity')} Review operation outcomes</a><a href="#servers">${PatchyUI.icon('servers')} Open server details</a>${isAdmin()?'<a href="#security">'+PatchyUI.icon('shield')+' Review security coverage</a><a href="#activity/workers">'+PatchyUI.icon('activity')+' Inspect worker reports</a>':''}</div></section>`;
 }
 root.innerHTML=intro+navigation+(['summary','findings'].includes(section)?'':notice)+`<div data-fleet-section="${section}">${content}</div>`;
 if(section==='findings'){
  root.querySelector('.heading').classList.add('fleet-integrity-heading');
  renderFleetIntegrityFindings(root.querySelector('#fleet-integrity-findings'),integrityRows());
  return;
 }
 if(section==='lifecycle'){renderOsMigrationQueue(root.querySelector('#fleet-os-migration'),revision);return;}
 if(section!=='attention')return;
 const state=fleetReviewContext,search=$('#fleet-review-search'),filter=$('#fleet-review-filter');filter.value=state.filter;
 const draw=()=>{
  const q=state.q.trim().toLocaleLowerCase(),rows=observations.filter(row=>(state.filter==='all'||(state.filter==='attention'?!['recent','disabled'].includes(row.kind):row.kind===state.filter))&&matchesServer(row.host,q));
  const visible=pagedRows(state,rows,12,'#fleet-review');
  $('#fleet-review-count').textContent=rows.length+' matching of '+snapshot.length+' servers. Reasons describe stored observations at page load.';
  $('#fleet-review-cards').innerHTML=rows.length?'<div class="fleet-observation-grid">'+visible.map(tile).join('')+'</div>':empty(snapshot.length?'No servers in this view':'No servers enrolled yet',snapshot.length?'Change the filters to inspect other groups. No matches does not certify full protection.':'Add and verify a server to begin collecting observations.');
 };
 search.oninput=()=>{state.q=search.value;state.offset=0;draw();};filter.onchange=()=>{state.filter=filter.value;state.offset=0;draw();};
 $('#fleet-review-reset').onclick=()=>{Object.assign(state,{q:'',filter:'attention',offset:0});search.value='';filter.value='attention';draw();search.focus();};
 bindPager(state,12,'#fleet-review',draw);
 draw();
}
const osMigrationContext={offset:0,evidence:0,group:'release'};
const OS_MIGRATION_GROUPS={release:'Release',owner:'Owner',site:'Site',criticality:'Criticality'};
const migrationChecks={
 target_coverage:'Verify conditional support for the destination release.',
 contact:'Restore server contact and refresh inventory.',
 entitlement:'Verify Ubuntu Pro coverage before relying on an extended date.',
 architecture:'Verify this architecture is covered by Debian LTS.',
 no_path:'No reviewed in-place path. Plan a supported migration separately.',
 offer:'Confirm target availability for this server.',
 review:'Review package changes, backups and recovery before upgrading.'
};
function bindLifecycleCatalog(root){
 const disclosure=root.querySelector('#lifecycle-catalog'),body=disclosure.querySelector('div');
 let loaded=false;
 const load=async()=>{
  if(loaded||!disclosure.open)return;
  loaded=true;
  body.innerHTML='<p role="status">Loading catalog…</p>';
  try{
   const data=await api('/os-lifecycle/catalog');
   if(!body.isConnected)return;
   const rows=data.entries.map(entry=>`<tr><td>${esc(entry.label)}</td><td>${esc(entry.channel||'standard')} · ${esc(entry.standard_until)}</td>
    <td>${entry.extended_until?esc(entry.extended_until)+' · '+(entry.extended_coverage==='ubuntu_pro_entitlement'?'Ubuntu Pro required':'Debian LTS, check architecture'):'—'}</td>
    <td>${esc((entry.lts_architectures||entry.architectures||[]).join(', ')||'See vendor scope')}</td></tr>`).join('');
   const history=data.history.map(h=>`<li>Revision ${esc(h.revision)} · ${esc(h.reviewed)} — ${esc(h.summary)}
    <ul>${h.sources.filter(url=>/^https:\/\//.test(url)).map(url=>`<li><a href="${esc(url)}" target="_blank" rel="noopener noreferrer">${esc(url)}</a></li>`).join('')}</ul></li>`).join('');
   body.innerHTML=`<p class="help">Dates are inclusive for default and server editions. Conditional support depends on entitlement or architecture. A catalog entry cannot verify an upgrade offer.</p>
    <div class="table-wrap" tabindex="0" role="region" aria-label="Release coverage"><table><thead><tr><th>Release</th><th>Coverage through</th><th>Conditional coverage</th><th>Maintenance or LTS architectures</th></tr></thead><tbody>${rows}</tbody></table></div>
    <h3>Review history</h3><ol class="catalog-history">${history}</ol>`;
  }catch(error){
   if(!body.isConnected)return;
   loaded=false;
   body.innerHTML=PatchyUI.error('Catalog unavailable',esc(error.message),'<button>Retry catalog</button>');
   body.querySelector('button').onclick=load;
  }
 };
 disclosure.ontoggle=load;
}
async function renderOsMigrationQueue(root,revision){
 const size=50,state=osMigrationContext;
 let result;
 try{result=await api('/os-lifecycle/migration-queue?'+new URLSearchParams({limit:size,offset:state.offset,evidence_limit:size,evidence_offset:state.evidence,group_by:state.group}));}
 catch(error){if(currentView(revision,'overview')&&root.isConnected){root.innerHTML=empty('Migration queue could not be loaded',esc(error.message),'<button id="os-migration-retry">Retry</button>');root.querySelector('#os-migration-retry').onclick=()=>renderOsMigrationQueue(root,revision);}return;}
 if(!currentView(revision,'overview')||!root.isConnected)return;
 const days=n=>n<0?Math.abs(n).toLocaleString()+' day'+(n===-1?'':'s')+' ago':n===0?'today':'in '+n.toLocaleString()+' day'+(n===1?'':'s');
 const path=c=>c?esc(c.label)+' <span class="help">('+esc(c.method)+')</span>':'<span class="help">None known</span>';
 const windowNote=result.warning_days?'Warning window: '+esc(result.warning_days)+' days.':'The advance warning window is off; only ended or past-standard releases are listed.';
 const byRelease=result.group_by!=='owner'&&result.group_by!=='site'&&result.group_by!=='criticality';
 const asset=r=>r.asset_valid===false?'<br><span class="help">Asset details are invalid; edit them on the server page.</span>':'';
 const checks=r=>(r.prerequisites||[]).map(code=>migrationChecks[code]).filter(Boolean).map(esc).join(' ');
 const row=r=>`<tr><td><a href="${serverLink(r.host_id)}">${esc(r.name)}${hostUpgradeBadge(r.host_id)}</a>${asset(r)}</td>${byRelease?'':`<td>${esc(r.label)}</td>`}<td>${esc(r.phase_label)}${r.coverage_gaps.length?'<br><span class="help">'+r.coverage_gaps.map(esc).join(' ')+'</span>':''}</td><td>${esc(r.deadline)}</td><td>${esc(days(r.days_remaining))}</td>${byRelease?'':`<td>${path(r.candidate)}</td>`}<td>${esc(r.state_seen)} · ${date(r.last_seen)}</td><td>${checks(r)}</td></tr>`;
 const head=`<thead><tr><th>Server</th>${byRelease?'':'<th>Release</th>'}<th>Phase</th><th>Deadline</th><th>Days remaining</th>${byRelease?'':'<th>Candidate path</th>'}<th>Last contact</th><th>Prerequisites</th></tr></thead>`;
 const summary=g=>byRelease?`Earliest deadline ${esc(g.deadline)} · Candidate path: ${path(g.candidate)}`:`${esc(OS_MIGRATION_GROUPS[result.group_by])} · ${g.servers.length.toLocaleString()} server${g.servers.length===1?'':'s'} on this page · Earliest deadline ${esc(g.deadline)} · Releases: ${g.releases.map(esc).join(', ')}`;
 const groups=result.groups.map(g=>`<section class="os-migration-group" aria-label="${esc(g.label)}"><h3>${esc(g.label)}</h3><p class="help">${summary(g)}</p><div class="table-wrap"><table>${head}<tbody>${g.servers.map(row).join('')}</tbody></table></div></section>`).join('');
 const picker=`<label class="os-migration-group-by">Group by <select id="os-migration-group-by">${Object.entries(OS_MIGRATION_GROUPS).map(([value,label])=>`<option value="${value}"${value===state.group?' selected':''}>${label}</option>`).join('')}</select></label>`;
 const ev=result.needs_evidence,evidence=ev.items.map(r=>`<tr><td><a href="${serverLink(r.host_id)}">${esc(r.name)}${hostUpgradeBadge(r.host_id)}</a></td><td>${esc([r.vendor,r.release].filter(Boolean).join(' ')||'Not identified')}</td><td>${esc(r.reason)}</td></tr>`).join('');
 const pager=(prefix,offset,total)=>total>size?`<div class="actions"><button id="${prefix}-prev"${offset?'':' disabled'}>Previous</button><span class="help">Page ${offset/size+1} of ${Math.ceil(total/size)}</span><button id="${prefix}-next"${offset+size>=total?' disabled':''}>Next</button></div>`:'';
 root.innerHTML=`<div class="card-head os-migration-head"><div><h2>Migration queue</h2><p class="help" role="status">${result.total.toLocaleString()} server${result.total===1?'':'s'} to plan, sorted by deadline. ${windowNote} Lifecycle catalog reviewed ${esc(result.catalog_reviewed)}.</p></div>${picker}</div>
  <details id="lifecycle-catalog"><summary>Coverage dates and catalog history · revision ${esc(result.catalog_revision)}</summary><div></div></details>
  ${groups||empty('No verified release needs migrating','No enabled server with verified lifecycle evidence is past standard support or inside the warning window. Servers listed under Needs evidence are not included.')}
  ${pager('os-migration',state.offset,result.total)}
  <h2>Needs evidence (${ev.total.toLocaleString()})</h2><p class="help">Missing, stale, unmatched or unsupported releases. These are not verified as supported and are never counted as safe.</p>
  ${evidence?`<div class="table-wrap"><table><thead><tr><th>Server</th><th>Reported release</th><th>Why</th></tr></thead><tbody>${evidence}</tbody></table></div>`:'<p class="help">Every enabled server has current, matched lifecycle evidence.</p>'}
  ${pager('os-evidence',state.evidence,ev.total)}
  <p class="help">This page is a report. It never starts, schedules or approves an upgrade; open a server to prepare a reviewed release plan.</p>`;
 bindLifecycleCatalog(root);
 const move=(id,key,delta)=>{const button=root.querySelector('#'+id);if(button)button.onclick=()=>{state[key]=Math.max(0,state[key]+delta);renderOsMigrationQueue(root,revision);};};
 root.querySelector('#os-migration-group-by').onchange=e=>{state.group=OS_MIGRATION_GROUPS[e.target.value]?e.target.value:'release';state.offset=0;renderOsMigrationQueue(root,revision);};
 move('os-migration-prev','offset',-size);move('os-migration-next','offset',size);move('os-evidence-prev','evidence',-size);move('os-evidence-next','evidence',size);
}
const fleetIntegrityContext={offset:0};
function renderFleetIntegrityFindings(root,rows){
 if(!rows.length){
  root.innerHTML=empty('No stored integrity findings','Enabled servers have no findings in their latest stored snapshots. Missing or stale observations cannot verify integrity.');
  return;
 }
 root.innerHTML='<p id="fleet-integrity-count" tabindex="-1" aria-describedby="fleet-integrity-page" class="help" role="status"></p><div class="table-wrap"><table class="integrity-findings-table"><thead><tr><th>Server</th><th>Path or source</th><th>Finding</th></tr></thead><tbody id="fleet-integrity-rows"></tbody></table></div><div class="actions"><button id="fleet-integrity-prev">Previous</button><span id="fleet-integrity-page" class="help"></span><button id="fleet-integrity-next">Next</button></div>';
 const state=fleetIntegrityContext,size=50,prefix='#fleet-integrity';
 const draw=()=>{
  const visible=pagedRows(state,rows,size,prefix);
  root.querySelector('#fleet-integrity-count').textContent=rows.length+' stored findings across enabled servers.';
  root.querySelector('#fleet-integrity-rows').innerHTML=visible.map(({host,item})=>
   '<tr><td><a href="'+serverLink(host.id,'findings')+'">'+esc(host.name)+hostUpgradeBadge(host.id)+'</a></td><td>'+esc(item.path||'Collector')+'</td><td>'+esc(item.issue||'No detail recorded')+'</td></tr>').join('');
 };
 bindPager(state,size,prefix,draw);
 draw();
}
const fleetUpdateContext={q:'',host:'',priority:'',status:'',scope:'',offset:0};
const FLEET_UPDATE_STATUS={available:'Available',held:'Held by target policy',queued:'Queued for installation',ineligible:'Not installable (package state)'};
const FLEET_REPO_STATE={current:'Repository check current',stale:'Repository check stale',failed:'Repository check failed',unknown:'Repository never checked'};
async function fleetUpdates(revision=renderRevision){
 const root=$('#content'),size=50,state=fleetUpdateContext;
 const params=new URLSearchParams(location.hash.split('?')[1]||'');
 state.q=params.get('q')||'';state.host=params.get('host')||'';state.priority=params.get('priority')||'';state.status=params.get('status')||'';state.scope=params.get('scope')==='inactive'?'inactive':'';state.offset=Math.max(0,parseInt(params.get('offset')||'0',10)||0);
 const options=(list,current)=>list.map(([v,l])=>`<option value="${esc(v)}" ${v===current?'selected':''}>${esc(l)}</option>`).join('');
 root.innerHTML=heading('Available patches','Every available package update across all active servers. Viewing and filtering never changes a server.')+`<section class="card"><div class="toolbar"><label>Find a package<input type="search" id="fleet-updates-search" value="${esc(state.q)}" placeholder="Package name"></label><label>Server<select id="fleet-updates-host"><option value="">All servers</option>${options(hosts.map(h=>[h.id,PatchyUI.upgradeOption(h)]),state.host)}</select></label><label>Priority<select id="fleet-updates-priority">${options([['','Any priority'],['critical','Critical'],['high','High'],['normal','Normal'],['low','Low']],state.priority)}</select></label><label>Status<select id="fleet-updates-status">${options([['','Any status'],['available','Available'],['queued','Queued'],['held','Held'],['ineligible','Not installable'],['installable','Installable (not held)']],state.status)}</select></label><label>Servers<select id="fleet-updates-scope">${options([['','Active servers'],['inactive','Disabled servers (inactive records)']],state.scope)}</select></label><button id="fleet-updates-reset">Reset filters</button></div><p class="help" id="fleet-updates-count" role="status"></p><div id="fleet-updates-table"></div><div class="actions"><button id="fleet-updates-prev">Previous</button><span class="help" id="fleet-updates-page"></span><button id="fleet-updates-next">Next</button></div><p class="help">Counts are stored candidates from the latest central repository checks and can change after a new scan. Open a server to review and approve installation.</p></section>`;
 let timer,requestNumber=0;
 const sync=()=>{const q=new URLSearchParams();for(const [k,v] of [['q',state.q],['host',state.host],['priority',state.priority],['status',state.status],['scope',state.scope],['offset',state.offset||'']])if(v)q.set(k,v);history.replaceState(null,'','#updates'+(q.toString()?'?'+q:''));};
 const load=async()=>{
  // A newer navigation owns the address; the previous page stays in the document until it is drawn.
  const request=++requestNumber,table=$('#fleet-updates-table');if(!table||request!==requestNumber||revision!==renderRevision)return;
  sync();
  const query=new URLSearchParams({limit:size,offset:state.offset});for(const [k,v] of [['q',state.q],['host_id',state.host],['priority',state.priority],['status',state.status],['scope',state.scope]])if(v)query.set(k,v);
  let result;try{result=await api('/fleet/updates?'+query);}catch(error){if(request===requestNumber&&table.isConnected)table.innerHTML=empty('Updates could not be loaded',esc(error.message),'<button id="fleet-updates-retry">Retry</button>'),$('#fleet-updates-retry').onclick=()=>load().catch(e=>toast(e.message));return;}
  if(request!==requestNumber||!table.isConnected||page!=='updates')return;
  if(result.total&&!result.items.length&&state.offset){state.offset=Math.max(0,(Math.ceil(result.total/size)-1)*size);return load();}
  $('#fleet-updates-count').textContent=result.total.toLocaleString()+' matching update'+(result.total===1?'':'s')+(state.scope==='inactive'?' retained on disabled servers; not included in active fleet totals.':'.');
  $('#fleet-updates-page').textContent=result.total?'Page '+(state.offset/size+1)+' of '+Math.ceil(result.total/size):'No results';
  $('#fleet-updates-prev').disabled=state.offset===0;$('#fleet-updates-next').disabled=state.offset+size>=result.total;
  table.innerHTML=result.items.length?`<div class="table-wrap"><table class="package-table"><thead><tr><th>Server</th><th>Package</th><th>Installed</th><th>Candidate</th><th>Priority</th><th>Policy deadline</th><th>State</th></tr></thead><tbody>${result.items.map(r=>`<tr><td><a href="${serverLink(r.host_id,'packages')}">${esc(r.host_name)}${hostUpgradeBadge(r.host_id)}</a></td><td>${esc(r.name)}</td><td>${esc(r.installed)}<small>${esc(r.dpkg_state||'')}</small></td><td>${esc(r.candidate)}</td><td>${badge(r.priority)}</td><td>${r.due?date(r.due):'—'}</td><td>${esc(FLEET_UPDATE_STATUS[r.status]||r.status)}${r.priority_deferred?'<small>AI priority scoring deferred</small>':''}${r.host_active?'':'<small>Disabled server · inactive record</small>'}<small>${esc(FLEET_REPO_STATE[r.repo_state]||r.repo_state)}${r.repo_checked?' · checked '+date(r.repo_checked):''}</small>${r.repo_error?'<small>'+esc(r.repo_error)+'</small>':''}${r.contact_stale?'<small>Server contact is stale</small>':''}</td></tr>`).join('')}</tbody></table></div>`:empty('No matching updates',state.q||state.host||state.priority||state.status?'No available update matches these filters.':state.scope==='inactive'?'No disabled server retains an available package update.':'No active server has an available package update.');
 };
 const refilter=()=>{state.offset=0;load().catch(e=>toast(e.message));};
 $('#fleet-updates-search').oninput=e=>{state.q=e.target.value;clearTimeout(timer);timer=setTimeout(refilter,250);};
 for(const [id,key] of [['host','host'],['priority','priority'],['status','status'],['scope','scope']])$('#fleet-updates-'+id).onchange=e=>{state[key]=e.target.value;refilter();};
 $('#fleet-updates-reset').onclick=()=>{Object.assign(state,{q:'',host:'',priority:'',status:'',scope:''});for(const id of ['search','host','priority','status','scope'])$('#fleet-updates-'+id).value='';refilter();};
 $('#fleet-updates-prev').onclick=()=>{state.offset=Math.max(0,state.offset-size);load().catch(e=>toast(e.message));};
 $('#fleet-updates-next').onclick=()=>{state.offset+=size;load().catch(e=>toast(e.message));};
 await load();
}
function matchesServer(host,q,inventory=false){
 if(!q)return true;
 const fields=[host.name,host.address];
 // A bare number should not match every server using the default port.
 if(q.includes(':'))fields.push(PatchyUI.endpoint(host.address,host.port));
 if(inventory)fields.push(host.architecture,host.package_manager);
 return fields.some(value=>String(value??'').toLocaleLowerCase().includes(q));
}
function sortServers(rows,order){
 if(order==='default')return;
 const collator=new Intl.Collator(undefined,{numeric:true,sensitivity:'base'});
 const byName=(a,b)=>collator.compare(a.name,b.name);
 if(order==='name'){rows.sort(byName);return;}
 const hasContact=h=>Number.isFinite(h.last_seen)&&h.last_seen>0;
 rows.sort((a,b)=>{
  const left=hasContact(a),right=hasContact(b);
  if(left!==right)return left?-1:1;
  if(!left||a.last_seen===b.last_seen)return byName(a,b);
  return order==='oldest'?a.last_seen-b.last_seen:b.last_seen-a.last_seen;
 });
}
function pagedRows(state,rows,size,prefix){
 state.offset=Math.min(state.offset,Math.max(0,Math.ceil(rows.length/size)-1)*size);
 $(prefix+'-page').textContent=rows.length?'Page '+(state.offset/size+1)+' of '+Math.ceil(rows.length/size):'No results';
 $(prefix+'-prev').disabled=state.offset===0;$(prefix+'-next').disabled=state.offset+size>=rows.length;
 return rows.slice(state.offset,state.offset+size);
}
function bindPager(state,size,prefix,draw){
 for(const [suffix,step] of [['prev',-size],['next',size]])$(prefix+'-'+suffix).onclick=()=>{
  state.offset+=step;draw();
  const count=$(prefix+'-count');
  count.focus({preventScroll:true});
  count.scrollIntoView({block:'start'});
 };
}
async function servers(revision=renderRevision,quiet=false){
 if(location.hash==='#servers/deleted')return deletedServers(revision);
 if(location.hash.startsWith('#servers/'))return serverWorkspace(revision,quiet);
 const root=$('#content'),state=serverListContext;
 root.innerHTML=heading('Server inventory','Search by name, address, architecture or package manager.','<button class="primary" data-admin data-action="add">+ Add server</button>'+(isAdmin()?'<button id="fleet-firmware">Firmware</button><button id="manage-asset-groups">Asset groups</button><a class="button" href="#servers/deleted">Deleted servers</a>':''))+`
 <section class="card server-directory" aria-label="Managed servers">
  <div class="toolbar" id="server-list-controls">
  <label>Find a server<input id="server-list-search" type="search" placeholder="Name or address and port" value="${esc(state.q)}"></label>
  <label>Management<select id="server-list-state"><option value="all">All servers</option><option value="enabled">Enabled</option><option value="disabled">Disabled</option></select></label>
  ${isAdmin()?'<label>Server AI<select id="server-list-ai"><option value="all">All servers</option><option value="paused">AI paused</option><option value="active">AI not paused</option></select></label>':''}
  <label>Distribution upgrade<select id="server-list-upgrade"><option value="all">All servers</option><option value="available">Upgrade available</option><option value="unverified">Path not verified</option></select></label>
  <label>Sort by<select id="server-list-sort"><option value="default">Default order</option><option value="name">Name A–Z</option><option value="oldest">Oldest contact</option><option value="newest">Latest contact</option></select></label>
  <button id="server-list-clear">Reset filters</button></div>
  ${isAdmin()?'<p class="help">Server AI shows the saved pause setting. Global AI must also be enabled and configured.</p>':''}
  <p class="help" id="server-list-count" tabindex="-1" aria-describedby="server-list-page" role="status"></p>${patchAttentionUnavailable()}
  <div id="server-list-cards"></div>
  <div class="actions server-list-pagination"><button id="server-list-prev">Previous</button><span id="server-list-page" class="help"></span><button id="server-list-next">Next</button></div></section>
  <section class="card" id="fleet-patch-compliance" aria-label="Patch compliance"></section>
  <section class="card" id="saved-fleet-queries"></section>`;
 if(isAdmin())$('#manage-asset-groups').onclick=assetGroupManager;
 if(isAdmin())$('#fleet-firmware').onclick=()=>fleetFirmware();
 const sort=$('#server-list-sort');sort.value=state.sort;
 const search=$('#server-list-search'),filter=$('#server-list-state'),aiFilter=$('#server-list-ai'),upgradeFilter=$('#server-list-upgrade');filter.value=state.state;upgradeFilter.value=state.upgrade;
 // Only administrators receive ai_paused; never let a stale AI filter hide servers from other roles.
 if(!aiFilter)state.ai='all';else aiFilter.value=state.ai;
 const draw=()=>{
  const q=state.q.trim().toLocaleLowerCase(),rows=hosts.filter(h=>(state.state==='all'||(state.state==='enabled'?h.enabled!==false:h.enabled===false))&&(state.ai==='all'||(state.ai==='paused')===(h.ai_paused===true))&&(state.upgrade==='all'||serverUpgradeGroup(h)===state.upgrade)&&matchesServer(h,q,true));
  sortServers(rows,state.sort);
  const visible=pagedRows(state,rows,24,'#server-list');
  $('#server-list-count').textContent=rows.length+' matching of '+hosts.length+' managed servers. Status is the latest stored observation.';
  $('#server-list-cards').innerHTML=rows.length?`<div class="server-directory-grid">${visible.map(serverDirectoryCard).join('')}</div>`:empty(hosts.length?'No matching servers':'No servers enrolled yet',hosts.length?'Change or reset the filters to see your fleet.':'Add a server, prepare its target and verify installation before monitoring begins.');
  $('#server-list-clear').disabled=!state.q&&state.state==='all'&&state.ai==='all'&&state.upgrade==='all'&&state.sort==='default'&&state.offset===0;
 };
 search.oninput=()=>{state.q=search.value;state.offset=0;draw();};filter.onchange=()=>{state.state=filter.value;state.offset=0;draw();};
 sort.onchange=()=>{state.sort=sort.value;state.offset=0;draw();};
 if(aiFilter)aiFilter.onchange=()=>{state.ai=aiFilter.value;state.offset=0;draw();};
 upgradeFilter.onchange=()=>{state.upgrade=upgradeFilter.value;state.offset=0;draw();};
 $('#server-list-clear').onclick=()=>{Object.assign(state,directoryDefaults);search.value='';filter.value='all';if(aiFilter)aiFilter.value='all';upgradeFilter.value='all';sort.value=state.sort;draw();search.focus();};
 bindPager(state,24,'#server-list',draw);
 draw();
 AdminTools.patchCompliance($('#fleet-patch-compliance'));
 AdminTools.savedFleetQueries($('#saved-fleet-queries'));
}
// Enabled servers only: 'available', or 'unverified' for an Ubuntu path whose offer is unchecked,
// unverifiable or not offered yet (#3196). Report-only; the status comes from stored inventory.
function serverUpgradeGroup(h){
 if(!h||h.enabled===false||h.deleted_at)return '';
 const state=PatchyUI.upgradeState(h);
 return state==='available'?'available':state?'unverified':'';
}
function fleetUpgradeCard(rows){
 const available=rows.filter(h=>serverUpgradeGroup(h)==='available'),unverified=rows.filter(h=>serverUpgradeGroup(h)==='unverified').length;
 if(!available.length&&!unverified)return '';
 const shown=available.slice(0,5);
 const open=(group,label)=>`<a class="mint" href="#servers" data-server-upgrade-filter="${group}">${label}</a>`;
 return `<section class="card fleet-reading fleet-upgrades" data-fleet-upgrades="${available.length}"><div class="card-head"><h2>Distribution upgrades</h2>${available.length?open('available','View all '+available.length+' →'):''}</div>
  ${available.length?`<p><strong>${available.length} ${available.length===1?'server has':'servers have'} a distribution upgrade available.</strong></p><ul class="attention-preview">${shown.map(h=>`<li><a href="${serverLink(h.id)}">${esc(h.name)}</a><span>${esc(PatchyUI.upgradeRoute(h))}</span></li>`).join('')}</ul>${available.length>shown.length?`<p class="help">${available.length-shown.length} more not shown here.</p>`:''}`:'<p class="help">No server currently reports a distribution upgrade as available.</p>'}
  ${unverified?`<p class="help">${unverified} more ${unverified===1?'server has':'servers have'} an upgrade path whose offer is not verified or not offered yet. ${open('unverified','Review '+(unverified===1?'it':'them')+' →')}</p>`:''}
  <p class="help">Reported from stored inventory. Nothing is started or scheduled; an administrator prepares a reviewed plan from the server page.</p></section>`;
}
function serverDirectoryCard(h){
 const link=serverLink(h.id),id=esc(h.id);
 const upgradeGroup=serverUpgradeGroup(h);
 const path=upgradeGroup==='unverified'
  ?`<p class="help"><strong>${esc(PatchyUI.upgradeRoute(h))}</strong> · ${PatchyUI.upgradeState(h)==='not_offered'?'Not offered yet':'Offer not verified'} <a href="${link}">Review upgrade path →</a></p>`:'';
 return `<article class="server-directory-card"><div class="server-card-title">${PatchyUI.icon('servers')}<div><a class="server-name" href="${link}"><strong>${esc(h.name)}</strong></a><small>${esc(PatchyUI.endpoint(h.address,h.port))}</small></div>${badge(h.enabled===false?'disabled':h.state)}</div>${path}${upgradeGroup==='available'?`<p class="server-card-upgrade" data-server-upgrade="available">${PatchyUI.upgradeBadge(h,true)} <span class="help">${esc(PatchyUI.upgradeRoute(h))}</span> <a href="${link}">Review upgrade →</a></p>`:''}${patchAttention.has(h.id)&&h.enabled!==false?`<p class="server-card-patch" data-server-patch="${esc(patchAttention.get(h.id).state)}"><span class="badge warning">${esc(patchAttention.get(h.id).label)}</span> <span class="help">${esc(patchAttention.get(h.id).summary)}</span>${patchAttentionLinks(h.id)}</p>`:''}${h.ai_paused===true?'<p class="server-card-ai" data-server-ai="paused"><span class="badge warning">AI paused</span> <span class="help">No new provider calls for this server.</span></p>':''}<dl class="server-card-facts"><div><dt>Architecture</dt><dd>${esc(h.architecture||'Awaiting enrollment')}</dd></div><div><dt>Last contact</dt><dd>${date(h.last_seen)}</dd></div></dl>${hostErrorNotice(h,true)}<div class="actions"><a class="button primary" href="${link}">Open server →</a><button data-action="inspect" data-id="${id}" ${h.enabled===false?'disabled':''}>${isAdmin()?'Manage':'Inspect'} ↗</button></div>${isAdmin()?`<details class="lifecycle-actions"><summary>Server actions</summary><div class="actions server-card-management"><button class="quiet" data-host-lifecycle="${id}">${h.enabled===false?'Enable':'Disable'} server</button><button class="quiet" data-host-delete="${id}">Delete server</button></div></details>`:''}</article>`;
}
async function addServer(){
 modal('Enroll server · Step 1 of 3',`${PatchyUI.enrollment(1)}<p class="help">Enter the endpoint Mr Patchy will reach over SSH.</p><form id="host-form"><div class="form-grid"><label>Display name<input name="name" placeholder="Living-room Pi" required maxlength="120"></label><label>IP address or hostname<input name="address" placeholder="192.168.1.50" required pattern="[A-Za-z0-9:.\\-]+" title="Letters, digits, dots, hyphens and colons only (no underscores or spaces)"></label><label>SSH port<input type="number" name="port" value="22" min="1" max="65535"></label></div><button class="primary">Continue to preparation →</button></form>`);
 $('#host-form').onsubmit=async e=>{e.preventDefault();const button=e.target.querySelector('button');if(button.disabled)return;button.disabled=true;let rejected=false;try{const b=Object.fromEntries(new FormData(e.target));b.port=+b.port;const r=await api('/hosts','POST',b);hosts=await api('/hosts');await prepareServer(r.id);}catch(e){rejected=e.status>=400&&e.status<500&&e.status!==408&&e.status!==429;toast(rejected?e.message+' Correct the details and continue.':e.message+' Close this dialog and review Servers before trying again; the server may already have been created.');}finally{if(rejected&&button.isConnected)button.disabled=false;}};
}
async function prepareServer(id){
 const h=hosts.find(x=>x.id===id);
 modal('Prepare '+h.name+' · Step 2 of 3',`${PatchyUI.enrollment(2)}<p class="help">Run the script as root on <strong>${esc(h.address)}</strong>. Python 3, OpenSSH server, sudo and OpenSSL must already be installed. RPM targets also need python3-dnf and python3-rpm; SELinux systems need policycoreutils-python-utils. It creates /opt/drpatch, the drpatch user, a dedicated SSH public key and restricted sudo permissions. No network access is needed by the bootstrap.</p><label>Installation mode<select id="install-mode"><option value="curl">1 · Fetch from Mr Patchy with curl</option><option value="download">2 · Download and run on the target</option><option value="offline" selected>3 · Offline preparation, then finish over SSH</option></select></label><div id="install-delivery"><a class="button" href="/api/hosts/${id}/installer" download>↓ Download Bash installer</a><pre>sudo bash mrpatchy-enroll.sh</pre></div><p class="help">Keep the ED25519 SHA256 host fingerprint printed by the script. You will verify it in the next step.</p><button class="primary" id="prepare-next">I ran the script · Proceed to step 3 →</button>`);
 const delivery=$('#install-delivery'),mode=$('#install-mode'),revision=modalRevision;
 let requestNumber=0,selectedEndpoint='default';
 const current=number=>number===requestNumber&&revision===modalRevision&&delivery.isConnected&&mode.value==='curl';
 mode.onchange=async()=>{
  const number=++requestNumber;
  if(mode.value!=='curl'){
   delivery.innerHTML=`<a class="button" href="/api/hosts/${id}/installer" download>↓ Download Bash installer</a><pre>sudo bash mrpatchy-enroll.sh</pre>`;
   return;
  }
  delivery.innerHTML='<p class="help" role="status">Loading HTTPS endpoints…</p>';
  try{
   const {endpoints}=await api(`/hosts/${id}/enrollment-endpoints`);
   if(!current(number))return;
   delivery.innerHTML=`<label>Fetch from HTTPS endpoint<select id="install-endpoint">${endpoints.map(item=>`<option value="${esc(item.id)}">${esc(item.label)} · ${esc(item.url)}</option>`).join('')}</select></label><p class="help">Choose an address reachable from the target. Configure internal and external profiles in Settings → HTTPS.</p><div id="install-command"></div><p class="help">Link expires in one hour. If the target does not trust this endpoint's certificate, add --cacert /path/to/ca.pem to curl using a trusted CA bundle. The ACME directory URL is for certificate issuance, not installer downloads.</p>`;
   const endpoint=$('#install-endpoint'),command=$('#install-command');
   endpoint.value=endpoints.some(item=>item.id===selectedEndpoint)?selectedEndpoint:'default';
   endpoint.onchange=async()=>{
    const number=++requestNumber;
    selectedEndpoint=endpoint.value;
    command.innerHTML='<p class="help" role="status">Generating download link…</p>';
    try{
     const result=await api(`/hosts/${id}/enrollment-link`,'POST',{endpoint:selectedEndpoint});
     if(current(number)&&command.isConnected)command.innerHTML=`<pre>${esc(result.command)}</pre>`;
    }catch(error){if(current(number)){command.textContent='Unable to generate a link. Select an endpoint to retry.';toast(error.message);}}
   };
   await endpoint.onchange();
  }catch(error){if(current(number)){delivery.textContent='Unable to load HTTPS endpoints. Select the curl mode again to retry.';toast(error.message);}}
 };
 $('#prepare-next').onclick=()=>finishServer(id);
}
function resumeEnrollment(){
 if(!isAdmin())return;
 const saved=enrollmentProgress();
 if(saved&&hosts.some(h=>h.id===saved.hostId))finishServer(saved.hostId);
}
// Tab-local progress contains only host/job IDs; never credentials or target output.
function enrollmentProgress(value){
 const key='mrpatchy-enrollment:'+currentUser.username;
 if(value===undefined){try{return JSON.parse(sessionStorage.getItem(key)||'null');}catch{return null;}}
 if(value===null)sessionStorage.removeItem(key);else sessionStorage.setItem(key,JSON.stringify(value));
}
function finishServer(id){
 const h=hosts.find(x=>x.id===id);if(!h||!isAdmin())return;
 const saved=enrollmentProgress();
 if(saved&&saved.hostId!==id){toast('Finish the pending installation from Activity before starting another.');return;}
 modal('Connect and verify · Step 3 of 3',`${PatchyUI.enrollment(3)}<p>Mr Patchy will connect to <strong>${esc(PatchyUI.endpoint(h.address,h.port))}</strong>, install its collector and service, then verify SHA-256 hashes, ownership, permissions and service state.</p><form id="finish-form"><label>ED25519 host fingerprint printed on the target<input name="fingerprint" value="${esc(h.fingerprint)}" placeholder="SHA256:…" required pattern="SHA256:[A-Za-z0-9+\\/]{43}"></label><p class="help">Verify this against the target console. SSH identity verification is required before connecting.</p><button class="primary">Finish and verify installation</button></form><div id="enrollment-result" class="notice" role="status" aria-live="polite">${saved?'Restoring installation status…':'After verification, your server Overview will open automatically.'}</div><div class="actions"><button id="enrollment-check" hidden>Check installation status</button><button id="enrollment-stop" hidden>Stop tracking (job continues)</button><a href="#activity" class="button">Review Activity</a></div><p class="help">Closing this dialog does not cancel installation. Reopen Finish / verify installation to resume. Reloading this tab restores saved progress.</p>`);
 const revision=modalRevision,session=sessionRevision,result=$('#enrollment-result'),form=$('#finish-form'),button=form.querySelector('button'),check=$('#enrollment-check');
 const current=()=>revision===modalRevision&&session===sessionRevision&&result.isConnected&&$('#modal').open;
 let progress=saved,busy=false;
 const stopTracking=$('#enrollment-stop');stopTracking.hidden=!saved;
 stopTracking.onclick=()=>{enrollmentProgress(null);modalRevision++;$('#modal').close();toast('Tracking stopped. Installation was not cancelled; review Activity before starting more work.');};
 const observe=async()=>{
  if(busy||!current())return;busy=true;button.disabled=true;check.hidden=true;
  try{
   if(!progress.jobId){
    const rows=await api('/jobs?host_id='+encodeURIComponent(id)+'&limit=100');if(!current())return;
    const matches=rows.filter(j=>j.host_id===id&&j.action==='deploy'&&!progress.previous.includes(j.id));
    if(matches.length!==1)throw Error('Installation submission is unconfirmed. Review Activity before retrying; no installation has been replayed.');
    progress.jobId=matches[0].id;enrollmentProgress(progress);
   }
   while(current()){
    const state=await api('/jobs/'+encodeURIComponent(progress.jobId));if(!current())return;
    if(state.host_id!==id||state.action!=='deploy')throw Error('Operation identity does not match this installation. Review Activity.');
    result.textContent='Installation '+state.state+(state.output?' · '+state.output:'');
    if(state.state==='complete'){
     const list=await api('/hosts');if(!current())return;
     const host=list.find(item=>item.id===id);if(!host||host.enabled===false||host.deleted_at)throw Error('Server is unavailable or management is disabled. Review Activity.');
     hosts=list;selected=id;enrollmentProgress(null);
     // Keep the verified confirmation on the destination, including after refresh.
     sessionStorage.setItem('mrpatchy-enrollment-success:'+currentUser.username,id);
     modalRevision++;$('#modal').close();await navigateWithToast(serverLink(id),'Installation verified for '+host.name+'. Monitoring data will arrive shortly.');return;
    }
    if(['failed','interrupted','cancelled'].includes(state.state)){
     stopTracking.hidden=true;enrollmentProgress(null);progress=null;button.disabled=false;button.textContent='Retry installation after reviewing Activity';
     result.textContent+=' · Review the error and recovery status before explicitly retrying.';return;
    }
    if(!['queued','running'].includes(state.state))throw Error('Unrecognized installation state. Review Activity.');
    await new Promise(resolve=>setTimeout(resolve,2000));
   }
  }catch(error){if(current()){result.textContent=error.message;check.hidden=false;}}
  finally{busy=false;}
 };
 check.onclick=observe;
 form.onsubmit=async e=>{
  e.preventDefault();if(busy||progress||!current())return;busy=true;button.disabled=true;
  try{
   const rows=await api('/jobs?host_id='+encodeURIComponent(id)+'&limit=100');if(!current())return;
   const active=rows.filter(j=>j.action==='deploy'&&['queued','running'].includes(j.state));
   if(active.length>1)throw Error('Multiple active installations. Review Activity before proceeding.');
   if(!active.length){await api(`/hosts/${id}/fingerprint`,'PUT',{fingerprint:new FormData(form).get('fingerprint')});if(!current())return;}
   progress={hostId:id,jobId:active[0]?.id||'',previous:rows.map(j=>j.id),requestId:crypto.randomUUID()};
   // Persist before the POST: a lost response must never cause a blind replay.
   enrollmentProgress(progress);stopTracking.hidden=false;
   sessionStorage.removeItem('mrpatchy-enrollment-success:'+currentUser.username);
   if(!progress.jobId){const job=await api(`/hosts/${id}/actions/deploy`,'POST');if(enrollmentProgress()?.requestId!==progress.requestId)return;progress.jobId=job.job_id;enrollmentProgress(progress);}
   if(!current())return;
   result.textContent='Installation queued. Waiting for backend verification…';
  }catch(error){if(current()){result.textContent=error.message;if(progress)check.hidden=false;else button.disabled=false;}}
  finally{busy=false;}
  if(progress&&current())observe();
 };
 if(saved){button.disabled=true;observe();}
}
async function inspect(id){
 selected=id;const h=hosts.find(x=>x.id===id);
 modal(h.name,`<div class="toolbar">${badge(h.state)}<span class="muted">${esc(PatchyUI.endpoint(h.address,h.port))}</span></div>${h.error?`<div class="notice">${esc(h.error)}</div>`:''}<div data-admin><h3>Installation &amp; recovery</h3><p class="help">The personalized bootstrap is always available. Re-running it restores this server’s assigned public key and restricted helper.</p><div class="actions"><a class="button" href="/api/hosts/${id}/installer" download>↓ Download Bash installer</a><button id="resume-enrollment">Prepare / re-enroll</button><button id="finish-enrollment">Finish / verify installation</button></div></div><h3>Monitoring &amp; maintenance</h3><div class="actions"><button data-operator data-action="refresh" data-id="${id}">Check repositories</button><button data-admin id="host-history">Observation &amp; inventory history</button><button data-admin id="repair-packages">Repair broken package state</button><button data-admin id="release-upgrade">Plan distribution upgrade</button></div>${h.integrity.length?`<h3>Integrity findings</h3><pre>${esc(JSON.stringify(h.integrity,null,2))}</pre>`:''}${serverManagementPanel(h)}`);
 $('#resume-enrollment').onclick=()=>prepareServer(id);$('#finish-enrollment').onclick=()=>finishServer(id);
 $('#host-history').onclick=()=>historyModal(id);
 $('#release-upgrade').onclick=()=>releasePanel(id);
 $('#repair-packages').onclick=async event=>{const button=event.currentTarget,revision=modalRevision,session=sessionRevision;button.disabled=true;let preflight=null;try{preflight=await advisoryWithin(api(`/hosts/${id}/patch-preflight`),PREFLIGHT_DEADLINE_MS);}finally{button.disabled=false;}if(revision!==modalRevision||session!==sessionRevision||!button.isConnected||!$('#modal').open)return;modal('Review package recovery',`<p>${h.package_manager==='rpm'?'Rebuild and verify the RPM database':'Run dpkg configuration and APT dependency repair'} on <strong>${esc(h.name)}${PatchyUI.upgradeBadge(h)}</strong>?</p><p class="help">${h.package_manager==='rpm'?'This verifies database structure only. Review dependency problems separately; no packages will be installed or removed.':'This can install dependencies and run maintainer scripts that restart services. Package removal is prohibited.'} Review the result in Activity before retrying a failed repair.</p>${preflightSummary(preflight)}<button class="primary" id="confirm-repair">Run recovery</button>`);$('#confirm-repair').onclick=async event=>{const confirm=event.currentTarget;confirm.disabled=true;try{await api(`/hosts/${id}/actions/repair`,'POST');$('#modal').close();toast('Package recovery queued');}catch(e){toast(e.message);confirm.disabled=false;}};};
}
// Advisory reads get a bounded wait: an unsettled request falls back to the unavailable note instead of holding a required review open.
const PREFLIGHT_DEADLINE_MS=2000;
function advisoryWithin(promise,ms){let timer;return Promise.race([Promise.resolve(promise).catch(()=>null),new Promise(resolve=>{timer=setTimeout(()=>resolve(null),ms);})]).finally(()=>clearTimeout(timer));}
// Staged rollout review (#2499): one advisory count line, never an all-clear when any server's health is unknown.
function rolloutPreflightCount(list){const known=['attention','clear','partial','unknown'];let warned=0,unknown=0;for(const pre of list){const valid=pre&&typeof pre==='object'&&known.includes(pre.state);if(valid&&Array.isArray(pre.warnings)&&pre.warnings.length)warned++;if(!valid||pre.state==='unknown'||pre.state==='partial')unknown++;}const total=list.length,parts=[];parts.push(warned?`${warned} of ${total} servers ${warned===1?'has':'have'} preflight warnings`:`No preflight warnings from the reported signals on ${total} servers`);if(unknown)parts.push(`${unknown} with unknown, partial or unavailable health`);return `<p class="notice preflight-count" data-preflight-warned="${warned}" data-preflight-unknown="${unknown}" ${warned?'role="alert"':''}><strong>Server health before patching:</strong> ${esc(parts.join('; '))}. Warnings are advisory and do not block approval; each server is revalidated at execution.</p>`;}
function preflightSummary(pre,options={}){if(!pre||typeof pre!=='object')return '<div class="notice preflight-summary" data-preflight-state="unavailable"><strong>Server health before patching</strong><p>Preflight health could not be loaded. Installation review continues; the target is revalidated at execution.</p></div>';const warnings=Array.isArray(pre.warnings)?pre.warnings:[],gaps=Array.isArray(pre.gaps)?pre.gaps:[];const state=['attention','clear','partial','unknown'].includes(pre.state)?pre.state:'unknown';const heading={attention:'Preflight warnings for this server',clear:'No preflight warnings from the last telemetry',partial:warnings.length?'Preflight warnings from the reported signals':'No preflight warnings from the reported signals',unknown:'Server health before patching is unknown'}[state];const list=warnings.length?`<ul>${warnings.map(w=>`<li data-preflight-warning="${esc(w.code)}"><strong>${esc(w.title)}</strong>${typeof w.available_percent==='number'?` · ${esc(w.available_percent)}% available`:''}<br>${esc(w.guidance)}</li>`).join('')}</ul>`:'';const when=typeof pre.collected==='number'?`<p class="help">Telemetry collected ${esc(date(pre.collected))}. Threshold: ${esc(pre.threshold_percent)}% available or less.</p>`:'';return `<div class="notice preflight-summary" data-preflight-state="${state}" ${options.alert!==false&&warnings.length&&['attention','partial'].includes(state)?'role="alert"':''}>${pre.gate?.enabled?`<p><strong>${pre.gate.reasons.length?'Package patches blocked':'Package patch health requirements met'}</strong></p>${pre.gate.reasons.map(r=>`<p>${esc(r)}</p>`).join('')}`:''}<strong>${esc(heading)}</strong>${list}${when}${gaps.map(g=>`<small>${esc(g)}</small>`).join('<br>')}</div>`;}
function recoverySummary(policy){return `<div class="notice"><strong>Approved recovery policy</strong><p>Automatic reboot: <strong>${policy.reboot?'enabled — services may be interrupted':'disabled'}</strong><br>Snapshot rollback: <strong>${policy.rollback?'enabled after a failed patch or post-reboot health check':'disabled'}</strong></p><small>Changing this policy before execution requires a new patch approval.</small></div>`;}
function historyModal(id,kind='inventory'){
 modalRevision++;$('#modal').close();const link=serverLink(id,'history/'+kind);
 if(location.hash===link)render();else location.hash=link;
}

function firmwarePackageType(name){
 if(typeof name!=='string')return '';
 const match=/^([a-z0-9_-]+)(?::[a-z0-9_-]+)?$/.exec(name);
 if(!match)return '';
 switch(match[1]){
  case 'linux-firmware':return 'Linux device firmware';
  case 'firmware-amd-graphics':case 'amd-gpu-firmware':return 'AMD graphics firmware';
  case 'firmware-iwlwifi':return 'Intel wireless firmware';
  case 'intel-microcode':return 'Intel CPU microcode';
  case 'amd64-microcode':return 'AMD CPU microcode';
  case 'microcode_ctl':return 'CPU microcode';
  default:return '';
 }
}

async function packages(revision=renderRevision,context=null){const root=context?.root||$('#content'),hostId=context?.hostId||selected;if(!selected){root.innerHTML=heading('Package inventory','Installed versions and centrally discovered updates.')+empty('Enroll a server first','Package inventory appears after the collector is installed.');return;}root.innerHTML=(context?'':heading('Package inventory','Candidates come from central APT / DNF repository checks. Held and version-locked packages stay protected.'))+`<div class="toolbar">${context?'':serverSelect()}<input id="package-search" aria-label="Find a package" placeholder="Find a package…"><label class="check"><input id="updates-only" type="checkbox"> Updates only</label><label class="check"><input id="firmware-only" type="checkbox"> Firmware &amp; microcode</label><button class="primary" data-operator id="patch-selected">Install selected updates</button></div><div class="selection-bar"><div class="actions" data-operator><button id="select-all-updates">Select all eligible updates</button><button id="clear-updates">Clear selection</button></div><span id="selection-summary" role="status">0 selected</span><a href="${context?serverLink(hostId,'history'):'#history'}" class="mint">Package history →</a></div><p class="help">Select all applies to the current filter, up to 500 updates per reviewed batch. Held, broken and already queued packages are excluded. Expected installation shows an estimated start, separate from the policy deadline.</p><p id="firmware-package-help" class="help" hidden>This filter covers known firmware and CPU microcode package names. Package versions do not confirm device compatibility, files on disk or the version running on a device. See Overview → System &amp; collector for the CPU microcode reported at inventory.</p><div class="card" id="package-table"></div>`;if(!context)bindSelect(packages);const contextKey=(context?'server:':'fleet:')+hostId,savedFilters=packageViewContext.get(contextKey);if(savedFilters){$('#package-search').value=savedFilters.search;$('#updates-only').checked=savedFilters.updates;$('#firmware-only').checked=!!savedFilters.firmware;}const rememberFilters=()=>packageViewContext.set(contextKey,{search:$('#package-search').value,updates:$('#updates-only').checked,firmware:$('#firmware-only').checked});let timer,requestNumber=0;const picked=new Map();const table=$('#package-table');const updateSelection=()=>{if(!table.isConnected)return;const eligible=table.querySelectorAll('.pkg-check:not(:disabled)').length;const visible=table.querySelectorAll('.pkg-check:checked').length,hidden=Math.max(0,picked.size-visible);$('#selection-summary').textContent=picked.size+' selected · '+eligible+' eligible in this view'+(hidden?' ('+hidden+' hidden by filter)':'');};$('#select-all-updates').onclick=()=>{const boxes=[...table.querySelectorAll('.pkg-check:not(:disabled)')];picked.clear();boxes.forEach((box,i)=>{box.checked=i<500;if(box.checked)picked.set(box.value,box.dataset.version);});updateSelection();if(boxes.length>500)toast('Selected the first 500 eligible updates. Install in reviewed batches.');};$('#clear-updates').onclick=()=>{picked.clear();table.querySelectorAll('.pkg-check').forEach(box=>box.checked=false);updateSelection();};const load=async()=>{if(selected!==hostId||!table.isConnected)return;const request=++requestNumber;const inventory=await api(`/hosts/${hostId}/packages?q=${encodeURIComponent($('#package-search').value)}&updates=${$('#updates-only').checked}`);if(request!==requestNumber||selected!==hostId||!table.isConnected)return;
 renderPackages(inventory);
};
let latest=[];
const renderPackages=inventory=>{
 latest=inventory;
 const firmwareOnly=$('#firmware-only').checked;
 $('#firmware-package-help').hidden=!firmwareOnly;
 const disabled=p=>currentUser?.role==='viewer'||!p.candidate||p.held||p.installation?.job_id||['queued','installing'].includes(p.installation?.state)||(p.dpkg_state&&!p.dpkg_state.endsWith(' installed'));
 const rows=firmwareOnly?inventory.filter(p=>firmwarePackageType(p.name)):inventory;
 table.innerHTML=rows.length?`<div class="table-wrap"><table class="package-table"><thead><tr><th></th><th>Package</th><th>Installed / state</th><th>Candidate</th><th>Priority</th><th>Policy deadline</th><th>AI importance</th><th>Expected installation</th></tr></thead><tbody>${rows.map(p=>`<tr><td><input type="checkbox" class="pkg-check" aria-label="Select ${esc(p.name)}" data-version="${esc(p.candidate)}" value="${esc(p.name)}" ${disabled(p)?'disabled':''}></td><td>${esc(p.name)}${firmwareOnly?'<small>'+firmwarePackageType(p.name)+'</small>':''}${p.held?'<small>Held by target policy</small>':''}</td><td>${esc((p.installed_versions||[p.installed]).join(', '))}<small>${esc(p.dpkg_state||'install ok installed')}</small></td><td>${esc(p.candidate||'—')}</td><td>${p.candidate?`<select ${isAdmin()?'':'disabled'} class="priority-select" data-name="${esc(p.name)}" aria-label="Patch priority for ${esc(p.name)}">${['auto','critical','high','normal','low'].map(v=>`<option value="${v}" ${v===(p.priority_manual?p.priority:'auto')?'selected':''}>${v==='auto'?'Auto ('+p.priority+')':v}</option>`).join('')}</select>`:'—'}</td><td>${p.due?date(p.due):'—'}</td><td>${assessmentCell(p.assessment)}${p.installed_assessment?assessmentCell(p.installed_assessment):''}</td><td class="installation-cell">${installationCell(p.installation)}</td></tr>`).join('')}</tbody></table></div>`:firmwareOnly?empty('No matching firmware packages','Clear other filters or review the full inventory for vendor-specific packages.'):empty('No matching packages','Finish enrollment and check repositories to populate the inventory.');
 const byName=new Map(inventory.map(p=>[p.name,p]));
 const fullView=!$('#package-search').value&&!$('#updates-only').checked;
 for(const [name,version] of picked){
  const p=byName.get(name);
  if(p?(disabled(p)||p.candidate!==version):fullView)picked.delete(name);
 }
 table.querySelectorAll('.pkg-check:not(:disabled)').forEach(box=>{box.checked=picked.has(box.value);});updateSelection();};$('#package-table').addEventListener('change',async e=>{if(e.target.matches('.pkg-check')){if(e.target.checked)picked.set(e.target.value,e.target.dataset.version);else picked.delete(e.target.value);if(picked.size>500){e.target.checked=false;picked.delete(e.target.value);toast('A reviewed batch may include at most 500 updates.');}updateSelection();return;}if(!e.target.matches('.priority-select'))return;try{await api(`/hosts/${hostId}/priority`,'PUT',{name:e.target.dataset.name,priority:e.target.value});toast('Patch priority saved');await load();}catch(error){toast(error.message);}});$('#package-search').oninput=()=>{rememberFilters();clearTimeout(timer);timer=setTimeout(()=>load().catch(e=>toast(e.message)),250);};$('#firmware-only').onchange=()=>{rememberFilters();renderPackages(latest);};$('#updates-only').onchange=()=>{rememberFilters();load().catch(e=>toast(e.message));};$('#patch-selected').onclick=async()=>{const names=[...picked.keys()];const expected_versions=Object.fromEntries(picked);if(!names.length)return toast('Select at least one available update');if(names.length>500)return toast('Select at most 500 updates per reviewed batch');let policy,preflight=null;try{[policy,preflight]=await Promise.all([api(`/hosts/${hostId}/patch-policy`),advisoryWithin(api(`/hosts/${hostId}/patch-preflight`),PREFLIGHT_DEADLINE_MS)]);}catch(error){return toast(error.message);}if(selected!==hostId||!table.isConnected)return;modal('Review patch installation',`<p>Install the selected updates on <strong>${esc(hostName(hostId))}</strong>?</p><p class="help">Package scripts may restart services. Package removal and held-package upgrades are prohibited.</p>${recoverySummary(policy)}${preflightSummary(preflight)}<pre>${esc(names.join('\n'))}</pre><button class="primary" id="confirm-patch">Install ${names.length} selected updates</button>`);const request=modalRequest();$('#confirm-patch').onclick=async event=>{const button=event.target;button.disabled=true;try{await api(`/hosts/${hostId}/patch`,'POST',{packages:names,expected_versions,expected_recovery_policy:policy});picked.clear();if(!request.close('Installation queued. Follow progress in Activity.'))return;if(table.isConnected)await load();}catch(e){if(request.error(e)&&request.active())button.disabled=false;}};};await load();}
async function repositories(revision=renderRevision,context=null){const root=context?.root||$('#content'),hostId=context?.hostId||selected;if(!selected){root.innerHTML=heading('Repository sources','Every configured source, with its original format preserved.')+empty('No repository inventory yet','Enroll a server to view and manage its sources.');return;}const r=await api(`/hosts/${hostId}/repositories`),rpm=r.package_manager==='rpm',editable=path=>r.editable_paths?r.editable_paths.includes(path):!path.includes('preferences');if(selected!==hostId||!currentView(revision,context?'servers':'repositories')||!root.isConnected)return;root.innerHTML=(context?'':heading('Repository sources','Edit sources, repair URLs, manage suites and signing keys.'))+`<div class="toolbar">${context?'':serverSelect()}<div class="actions"><button data-operator data-action="refresh" data-id="${hostId}">↻ Check now</button><button id="new-source">+ Add source</button><button id="upload-key">Upload signing key</button><button id="repository-access">Repository access</button><button id="restore-backup">Restore backup</button></div></div><div class="card"><div class="card-head"><h2>Source configuration</h2><small>Last successful check: ${date(r.last_checked)}</small></div>${r.error?`<div class="notice">${esc(r.error)}</div>`:''}<p class="help">Changes are backed up on the target. Disable a Deb822 stanza with Enabled: no, a .repo section with enabled=0, comment a .list line, or save an empty file to remove its repositories. A failed refresh never marks stale metadata as current.</p><div class="toolbar">${(r.health||[]).map(x=>`<span title="${esc(x.detail)}">${esc(x.path.split('/').pop())} ${badge(x.state)}</span>`).join('')}</div><div id="source-files">${Object.entries(r.files).map(([path,content])=>`<details class="source"><summary>${esc(path)}</summary><textarea data-path="${esc(path)}" aria-label="Contents of ${esc(path)}" ${!editable(path)?'readonly':''}>${esc(content)}</textarea>${editable(path)?'<button class="save-source">Review &amp; save</button>':'<p class="help">Package-manager policy is mirrored centrally. Edit this policy on the target.</p>'}</details>`).join('')||'<p class="muted">Awaiting inventory.</p>'}</div></div><div class="card"><h2>Discovered signing keys</h2><pre>${esc(r.keys.join('\n')||'No keys discovered')}</pre><p class="help">${rpm?'RPM keys are imported into the target RPM trust database. Set gpgkey=file:///etc/pki/rpm-gpg/your-key.asc in the .repo file.':'For rotated keys, upload a replacement and point the repository’s Signed-By setting at /etc/apt/keyrings/your-key.asc.'}</p></div>`;if(!context)bindSelect(repositories);$('#repository-access').onclick=()=>repositoryAccessModal(hostId);$('#restore-backup').onclick=()=>backupModal(hostId);document.querySelectorAll('.save-source').forEach(btn=>btn.onclick=()=>{const ta=btn.previousElementSibling;saveSource(ta.dataset.path,ta.value,hostId);});$('#new-source').onclick=()=>{modal('Add repository source',`<form id="new-source-form"><label>Path<input name="path" value="${rpm?'/etc/yum.repos.d/custom.repo':'/etc/apt/sources.list.d/custom.sources'}" required></label><label>Source configuration<textarea name="content" placeholder="${rpm?'[vendor]&#10;name=Vendor&#10;baseurl=https://example.org/rpm/$releasever/$basearch&#10;enabled=1&#10;gpgcheck=1&#10;gpgkey=file:///etc/pki/rpm-gpg/vendor.asc':'Types: deb&#10;URIs: https://example.org/debian&#10;Suites: stable&#10;Components: main&#10;Signed-By: /etc/apt/keyrings/vendor.asc'}" required></textarea></label><button class="primary">Review source</button></form>`);$('#new-source-form').onsubmit=e=>{e.preventDefault();const b=Object.fromEntries(new FormData(e.target));$('#modal').close();saveSource(b.path,b.content,hostId);};};$('#upload-key').onclick=()=>{modal('Upload repository signing key',`<p class="help">Verify the key fingerprint with the repository publisher before uploading. ${rpm?'RPM keys are imported into the system RPM trust database and can validate packages from any configured RPM repository.':'It will only be trusted by repositories referencing it through Signed-By.'}</p><form id="key-form"><label>Key file (.asc or .gpg)<input name="key" type="file" accept=".asc,.gpg" required></label><button class="primary">Upload key to target</button></form>`);const request=modalRequest();$('#key-form').onsubmit=async e=>{e.preventDefault();const button=e.target.querySelector('button');if(button.disabled)return;button.disabled=true;try{const f=e.target.key.files[0];const bytes=new Uint8Array(await f.arrayBuffer());let raw='';for(const b of bytes)raw+=String.fromCharCode(b);await api(`/hosts/${hostId}/keys`,'PUT',{name:f.name,data:btoa(raw)});request.close('Key upload queued');}catch(error){request.error(error);if(request.active())button.disabled=false;}};};}
function saveSource(path,content,hostId){modal('Review repository change',`<p class="help">Write this configuration to ${esc(hostName(hostId))}. Existing content is backed up under /opt/drpatch/backups.</p><h3>${esc(path)}</h3><pre>${esc(content||'(empty file — repositories disabled)')}</pre><button class="primary" id="confirm-source">Save to target</button>`);const request=modalRequest();$('#confirm-source').onclick=async event=>{const button=event.currentTarget;if(button.disabled)return;button.disabled=true;try{await api(`/hosts/${hostId}/repositories`,'PUT',{path,content});request.close('Repository change queued');}catch(error){request.error(error);if(request.active())button.disabled=false;}};}
function cachedKnownGood(r,base){const reuse=r.known_good_reuse;if(!reuse||reuse.cached!==true)return '';const links=isAdmin()&&typeof reuse.assessment_id==='string'?`<span class="actions"><a class="button" href="${base}/item/${encodeURIComponent(r.id)}/history/${encodeURIComponent(reuse.assessment_id)}">Reuse record</a>${typeof reuse.source_subject==='string'&&typeof reuse.source_assessment_id==='string'?`<a class="button" href="#investigations/item/${encodeURIComponent(reuse.source_subject)}/history/${encodeURIComponent(reuse.source_assessment_id)}">Source assessment</a>`:''}</span>`:'';return ` <span class="badge cached-known-good">Cached known good</span><p class="help">This verdict reuses an exact-match fleet assessment; no provider call was made. Reuse grants no approval.${isAdmin()?' The source assessment opens only while its server and behavior are retained.':''}</p>${links}`;}
// Shows only rows whose current verdict is an exact fleet known-good reuse (#924),
// so administrators can review or bulk Re-triage cached results. The address carries the choice (#958).
function investigationFilter(cachedOnly){return `<div class="toolbar investigation-filter"><label>Show<select id="investigation-filter"><option value="all"${cachedOnly?'':' selected'}>All investigations</option><option value="cached"${cachedOnly?' selected':''}>Cached known good</option></select></label></div>${cachedOnly?'<p class="help" role="status">Showing only verdicts reused from an exact fleet known-good match. No provider call was made for them, and reuse grants no approval.</p>':''}`;}
// The filter has its own address (base or base/cached), so Back/Forward and shared links reproduce it.
// Navigation scrolls to the top, so the refocus after a change scrolls the control back into view,
// and again once the start-gates card above it has loaded and moved it.
function bindInvestigationFilter(root,base){const select=root.querySelector('#investigation-filter');if(!select)return;const target=investigationFilterFocus;investigationFilterFocus=null;const refocused=target===location.hash;if(refocused)select.focus();select.onchange=()=>{const next=base+(select.value==='cached'?'/cached':'');investigationFilterFocus=next;location.hash=next;};return refocused?select:null;}
// Name only the saved AI control mode's usage controls (#2789), in the same words
// as the server's retry confirmation (app/ai_retry_wording.py, #2787). Unknown modes stay generic.
const AI_RETRY_MODE_CONTROLS={rate:'the shared rate throttle',daily_cap:'the daily spend cap',rate_and_daily:'the shared rate throttle and daily spend cap'};
function aiRetryStillApplies(mode){
 if(mode==='unthrottled')return 'Mr Patchy rate and spend limits are off (Unthrottled); AI pause, data sharing and provider limits still apply.';
 return `AI pause, data sharing, provider limits and ${typeof mode==='string'&&Object.hasOwn(AI_RETRY_MODE_CONTROLS,mode)?AI_RETRY_MODE_CONTROLS[mode]:'the configured AI usage limits'} still apply.`;
}
// Fleet Investigations offers one administrator retry for every investigation
// blocked under the current AI configuration (#934). It sends no provider request;
// pause, data sharing and the saved mode's usage controls still decide when each one runs.
function retryBlockedInvestigations(status,hostId=null){
 const count=status?.blocked;
 if(!isAdmin()||!Number.isInteger(count)||count<1)return '';
 return `<div class="actions" id="retry-blocked-investigations"><button data-action="retry-blocked-investigations"${hostId?` data-host="${esc(hostId)}"`:''}>Retry blocked investigations</button><p class="help">${count} investigation${count===1?' is':'s are'} blocked${hostId?' on this server':''} after a non-transient failure. Each investigation\'s retry reason names the cause. Retry after correcting the provider account, key or model when that is the cause; evidence too large to share fails again and needs manual review. No provider request is sent now; ${esc(aiRetryStillApplies(status.admission?.mode??status.admission_mode))}</p></div>`;
}
// Page 2 and later have their own address (#974): <view>[/cached]/page/<n>. Page 1 keeps the bare
// view address, so reloads, Back/Forward and shared links reproduce the page as well as the filter.
function investigationAddress(base,cachedOnly,offset=0){return base+(cachedOnly?'/cached':'')+(offset>0?'/page/'+(offset/50+1):'');}
// Reads the filter and page from the address. Anything else after the view is replaced by the
// nearest valid address without adding a history entry.
function investigationLocation(base){const hash=location.hash;if(hash!==base&&!hash.startsWith(base+'/'))return {cachedOnly:false,offset:0,address:base};const parts=hash.slice(base.length+1).split('/');const cachedOnly=parts[0]==='cached';const rest=parts.slice(cachedOnly?1:0);const page=rest[0]==='page'&&/^[1-9]\d{0,4}$/.test(rest[1]||'')?Number(rest[1]):1;const offset=(page-1)*50;const address=investigationAddress(base,cachedOnly,offset);if(hash!==address)history.replaceState(null,'',address);return {cachedOnly,offset,address};}
function investigationCard(r,base,canChange,selection){return `<div class="card investigation"><div>${isAdmin()&&canChange&&selection&&retriageEligible(r)?retriageCheckbox(r,selection):''}<div class="eyebrow">${esc(hostName(r.host_id))}${hostUpgradeBadge(r.host_id)}</div><h3><code>${esc(r.evidence.executable)}</code></h3><p class="help">UID ${esc(r.evidence.uid)} · Last seen ${date(r.last_seen)}</p>${badge(r.approved?'approved':r.verdict)}${cachedKnownGood(r,base)}</div>${canChange?`<button data-admin data-action="trust" data-id="${r.id}" data-approved="${r.approved}" data-revision="${esc(r.revision)}">${r.approved?'Revoke approval':'Review & approve'}</button>`:''}<div class="description">${esc(r.analysis)}</div><div class="actions" data-admin><a class="button" href="${base}/item/${encodeURIComponent(r.id)}/history">Assessment history</a>${canChange&&['low','medium','high','unknown'].includes(r.verdict)?`<button data-action="retriage-investigation" data-id="${esc(r.id)}">Re-triage</button>`:''}</div>${r.retry?`<p class="help">Retry: ${esc(r.retry.state.replaceAll('_',' '))} · ${r.retry.attempts} attempt${r.retry.attempts===1?'':'s'}${r.retry.next_at?' · Eligibility: '+date(r.retry.next_at):''}${r.retry.reason?'<br>'+esc(r.retry.reason):''}</p>`:''}${canChange&&!r.approved&&['error','pending'].includes(r.verdict)?`<button data-admin data-action="retry-investigation" data-id="${r.id}">Retry investigation</button>`:''}<details><summary>Evidence &amp; SHA-256</summary><pre>${esc(JSON.stringify(r.evidence,null,2))}</pre></details></div>`;}
// Exact finding opened from a notification (#1979): one row through the same
// list API and card renderer, so role gating and actions are unchanged.
async function investigationFinding(revision,context,base,canChange){const root=context.root;let id='';try{id=decodeURIComponent(location.hash.slice((base+'/finding/').length));}catch{id='';}const back=`<a class="button" href="${investigationListAddress.get(context.hostId)||base}">← All investigations for this server</a>`;if(!id||id.length>64||id.includes('/')){root.innerHTML=PatchyUI.error('Invalid finding link','The link does not name a single finding. Open the server investigations list instead.',back);return;}let rows;try{rows=await api('/investigations?host_id='+encodeURIComponent(context.hostId)+'&id='+encodeURIComponent(id)+'&limit=1');}catch(error){if(currentView(revision,'servers')&&root.isConnected){root.innerHTML=PatchyUI.error('Unable to open finding',esc(error.message),back+'<button id="retry-finding-view">Retry</button>');const retry=root.querySelector('#retry-finding-view');if(retry)retry.onclick=render;}return;}if(!currentView(revision,'servers')||!root.isConnected)return;if(!rows.length){root.innerHTML=PatchyUI.error('Finding unavailable','This finding no longer exists on this server or is not visible to your account. It may have been removed after the notification was sent.',back);return;}const r=rows[0];document.title='Investigation finding · Mr Patchy';root.innerHTML=`<p class="help">Approvals apply to this executable identity and behavior only; AI assessments remain advisory.</p><p>${back}</p><section aria-label="Investigation finding" id="investigation-finding">${investigationCard(r,base,canChange,null)}</section>`;const card=root.querySelector('#investigation-finding .card');if(card){card.classList.add('investigation-target');card.tabIndex=-1;card.focus({preventScroll:true});}}
async function investigations(revision=renderRevision,context=null){const key=context?.hostId||'fleet';const root=context?.root||$('#content');const base=context?serverLink(context.hostId,'investigations'):'#investigations';const canChange=!context||(context.host.enabled!==false&&!context.host.deleted_at);if(location.hash.startsWith(base+'/item/'))return investigationAssessmentPage(revision,context,base);if(context&&location.hash.startsWith(base+'/finding/'))return investigationFinding(revision,context,base,canChange);const {cachedOnly,offset,address}=investigationLocation(base);const [rows,status]=await Promise.all([api('/investigations?'+(context?'host_id='+encodeURIComponent(context.hostId)+'&':'')+(cachedOnly?'cached=true&':'')+'offset='+offset+'&limit=50'),context?(isAdmin()&&canChange?api('/hosts/'+encodeURIComponent(context.hostId)+'/investigations/blocked').catch(()=>null):Promise.resolve(null)):api('/investigation-status')]);if(!currentView(revision,context?'servers':'investigations')||!root.isConnected)return;investigationListAddress.set(key,address);const selection=isAdmin()&&canChange?reconcileRetriageSelection(key,rows):new Map();root.innerHTML=(context?'<p class="help">Investigations for this server only. Approvals apply to the exact executable identity and behavior; AI assessments remain advisory.</p>'+retryBlockedInvestigations(status,context.hostId):heading('Behavior investigations','Host-specific executable hashes, identities, and connection patterns.')+(isAdmin()?triageStatus(status)+'<section class="card" id="ai-control-gates" aria-labelledby="ai-control-gates-title" aria-live="polite"><div class="card-head"><h2 id="ai-control-gates-title">Shared AI start gates</h2></div><p class="help" role="status">Loading shared AI start gates…</p></section>':'')+`<div class="notice">Queue: ${status.pending} pending${isAdmin()?' · '+esc(aiAdmissionControl(status)):''} · ${status.workspace_paused?'workspace AI paused':status.enabled?'enabled':'disabled'}. Oldest pending: ${date(status.oldest)}. AI assessments are advisory. A known-good approval applies only to this exact executable hash, user, and connection pattern on this host. Changed behavior creates a new investigation.</div>`+retryBlockedInvestigations(status))+investigationFilter(cachedOnly)+(isAdmin()&&canChange&&(rows.some(retriageEligible)||selection.size)?bulkRetriageBar():'')+(rows.length?rows.map(r=>investigationCard(r,base,canChange,selection)).join(''):offset?empty('Nothing on this page','This page is past the end of the list. Choose Previous, or return to the first page.')+`<a class="button" href="${investigationAddress(base,cachedOnly)}">First page</a>`:cachedOnly?empty('No cached known-good verdicts','No investigation in this view currently shows an exact known-good reuse. Choose All investigations to see every result.'):empty('Nothing to investigate yet','New executable hashes and connection patterns appear here after a server starts reporting.'));serverPagination(root,offset,rows.length===50,n=>{location.hash=investigationAddress(base,cachedOnly,n);},50);const refocused=bindInvestigationFilter(root,base);bindBulkRetriage(root,key,cachedOnly);if(!context&&isAdmin()){await loadAiControlGates(root,revision);if(refocused&&document.activeElement===refocused)refocused.scrollIntoView({block:'nearest'});}}
const TRIAGE_FILTERS={open:'All open',pending:'Pending',failed:'Triage failed',review:'Needs review'};
const TRIAGE_STATE_LABELS={pending:'Pending',error:'Triage failed',high:'High risk',medium:'Medium risk',unknown:'Unknown risk'};
const TRIAGE_RETRY_LABELS={running:'In progress',paused:'AI paused',blocked:'Retry blocked',
 deferred:'Retry deferred',legacy_wait:'Waiting to retry',interrupted:'Interrupted'};

function triageQueueAddress(status,offset=0){
 const query=new URLSearchParams();
 if(status!=='open')query.set('status',status);
 if(offset)query.set('page',String(offset/50+1));
 return '#triage-queue'+(query.size?'?'+query:'');
}

async function triageQueue(revision){
 const root=$('#content');
 const query=new URLSearchParams(location.hash.split('?')[1]||'');
 const status=Object.hasOwn(TRIAGE_FILTERS,query.get('status'))?query.get('status'):'open';
 const pageValue=query.get('page')||'';
 const offset=/^[1-9]\d{0,4}$/.test(pageValue)?(Number(pageValue)-1)*50:0;
 const address=triageQueueAddress(status,offset);
 if(location.hash!==address)history.replaceState(null,'',address);
 const rows=await api('/investigations?'+new URLSearchParams({queue:status,offset,limit:51}));
 if(!currentView(revision,'triage-queue')||!root.isConnected)return;
 const list=rows.slice(0,50);
 const table=`<div class="card table-wrap" id="triage-queue-results"><table aria-label="Open triage findings">
  <thead><tr><th scope="col">Executable</th><th scope="col">Server</th><th scope="col">Status</th></tr></thead>
  <tbody>${list.map(row=>{
   const host=hostName(row.host_id), executable=row.executable||'Executable unavailable';
   const details=serverLink(row.host_id,'investigations/finding/'+encodeURIComponent(row.id));
   const retry=TRIAGE_RETRY_LABELS[row.retry_state];
   return `<tr><td><a class="mint" href="${esc(details)}" aria-label="Open ${esc(executable)} on ${esc(host)}"><code>${esc(executable)}</code></a></td>
    <td>${esc(host)}${hostUpgradeBadge(row.host_id)}<small>Last seen ${esc(date(row.last_seen))}</small></td>
    <td>${esc(TRIAGE_STATE_LABELS[row.verdict]||'Status unavailable')}${retry?`<small>${esc(retry)}${row.next_at?' · '+esc(date(row.next_at)):''}</small>`:''}</td></tr>`;
  }).join('')}</tbody></table></div>`;
 root.innerHTML=heading('Triage queue','Pending, failed and unreviewed findings on managed servers.',
   '<a class="button" href="#investigations">Investigation history</a>')+
  `<form class="toolbar" id="triage-queue-filters"><label>Status<select name="status">
   ${Object.entries(TRIAGE_FILTERS).map(([value,label])=>`<option value="${value}" ${value===status?'selected':''}>${label}</option>`).join('')}
  </select></label><button>Apply filters</button></form>`+
  (list.length?table:offset?empty('No findings on this page','The queue may have changed. Return to the first page.',
   `<a class="button" href="${triageQueueAddress(status)}">First page</a>`):
   empty('No matching open findings','New findings appear here when they need triage or review.'));
 root.querySelector('#triage-queue-filters').onsubmit=event=>{
  event.preventDefault();
  const next=new FormData(event.currentTarget).get('status');
  location.hash=triageQueueAddress(Object.hasOwn(TRIAGE_FILTERS,next)?next:'open');
 };
 serverPagination(root,offset,rows.length>50,next=>{location.hash=triageQueueAddress(status,next);});
}

async function activity(revision=renderRevision,context=null,offset=null){
 if(!context&&location.hash==='#activity/workers')return workerRegistrations(revision);
 if(!context&&location.hash==='#activity/delivery')return alertDelivery(revision);
 if(!context&&location.hash.startsWith('#activity/audit'))return auditWorkspace(revision);
 if(!context&&location.hash.startsWith('#activity/jobs/'))return operationDetail(revision,null,location.hash.slice('#activity/jobs/'.length));
 const key=context?.hostId||'fleet';offset=offset??activityViewContext.get(key)??0;
 const root=context?.root||$('#content');
 const jobs=await api('/jobs?'+(context?'host_id='+encodeURIComponent(context.hostId)+'&':'')+'offset='+offset+'&limit=50');
 if(!currentView(revision,context?'servers':'activity')||!root.isConnected)return;
 activityViewContext.set(key,offset);
 root.innerHTML=(context?'':heading('Fleet activity','Queued operations, results, and recovery decisions.')+activityNavigation('operations'))+`<div class="card"><h2>Operations</h2>${jobs.length?jobs.map(j=>`<details class="source"><summary>${badge(j.state)}${j.probe_attention?.length?' '+badge('attention'):''} ${esc(j.action)} · ${esc(hostName(j.host_id))}${hostUpgradeBadge(j.host_id)} · ${date(j.created)}</summary>${j.probe_attention?.length?`<p class="help">Required application probes failed after patching: ${esc(j.probe_attention.join(', '))}. Review the server; nothing was rolled back or restarted.</p>`:''}${j.ai_deferred?`<p class="help">${j.next_at?'Next AI eligibility: '+date(j.next_at):'Waiting for server and global AI resume.'}</p>`:''}${PatchyUI.commandOutput(j.output,'Operation output','Awaiting execution')}<a class="button" href="${context?serverLink(context.hostId,'patching/jobs/'+encodeURIComponent(j.id)):'#activity/jobs/'+encodeURIComponent(j.id)}">Open operation detail →</a>${isAdmin()&&j.state==='queued'?`<button class="cancel-job" data-id="${j.id}">Cancel queued operation</button>`:''}${isAdmin()&&['running','recovery_required'].includes(j.state)?`<button class="reconcile-job" data-id="${j.id}" data-job-action="${esc(j.action)}">Review interrupted operation</button>`:''}</details>`).join(''):empty('No operations yet','Enrollment, repository checks, and patch runs will appear here.')}</div>`;
 document.querySelectorAll('.cancel-job').forEach(button=>button.onclick=()=>{modal('Cancel queued operation',`<p>Cancel this operation before it starts? A linked release plan will also be cancelled and require a new plan.</p><button class="primary" id="confirm-cancel-job">Cancel operation</button>`);$('#confirm-cancel-job').onclick=async event=>{event.target.disabled=true;try{await api('/operations/jobs/'+button.dataset.id+'/cancel','POST');$('#modal').close();if(root.isConnected)await activity(revision,context,offset);toast('Operation cancelled');}catch(error){toast(error.message);event.target.disabled=false;}};});
 document.querySelectorAll('.reconcile-job').forEach(button=>button.onclick=()=>{
  const advisory=['security-plan','startup-plan'].includes(button.dataset.jobAction);
  modal('Reconcile interrupted operation',advisory?`<p>Review the retained AI run, per-call usage receipt, and spend reservation first. A transmitted call without a receipt may still have incurred a charge. This releases the server queue; it does not retry the advisory request.</p><form id="reconcile-form"><label class="check"><input type="checkbox" required>I reviewed the retained AI and spend records and want to release queued work</label><button class="primary">Reconcile and release queue</button></form>`:`<p>Verify package state, services, reboot status and any snapshot rollback on the target through a trusted console first. Check for a pending reboot timer. This releases the host’s queue; it does not retry the interrupted operation.</p><p class="help">Mr Patchy also requires both the central worker lock and target mutation lock to be idle.</p><form id="reconcile-form"><label class="check"><input type="checkbox" required>I verified the target state and it is safe to resume queued work</label><button class="primary">Reconcile and release queue</button></form>`);
  $('#reconcile-form').onsubmit=async e=>{e.preventDefault();const save=e.target.querySelector('button');if(save.disabled)return;save.disabled=true;try{await api('/operations/jobs/'+button.dataset.id+'/reconcile','POST',advisory?{verified_ai_receipts:true}:{verified_target_state:true});$('#modal').close();if(root.isConnected)await activity(revision,context,offset);}catch(error){toast(error.message);save.disabled=false;}};
 });
 serverPagination(root,offset,jobs.length===50,n=>activity(revision,context,n),50);
}
async function operationDetail(revision,context,rawId){
 const root=context?.root||$('#content'),scope=context?.hostId,back=scope?serverLink(scope,'patching'):'#activity';
 const current=()=>currentView(revision,scope?'servers':'activity')&&root.isConnected;
 if(!scope)root.innerHTML=heading('Operation details','Stored output and outcome, without replaying work.')+activityNavigation('operations')+PatchyUI.loading();
 let id;try{id=decodeURIComponent(rawId);}catch{id='';}
 try{
  if(!id)throw Error('Invalid operation link');
  const data=await api('/jobs/'+encodeURIComponent(id)+(scope?'?host_id='+encodeURIComponent(scope):''));if(!current())return;
  if(data.id!==id||(scope&&data.host_id!==scope))throw Error('Operation identity differs; reopen the operation list.');
  if(!scope){$('#breadcrumb').textContent='Workspace / Activity / Operation';document.title='Operation '+data.id+' · Mr Patchy';}
  const fact=(name,value)=>'<div><dt>'+name+'</dt><dd>'+esc(value??'Not reported')+'</dd></div>';
  root.innerHTML=(scope?'':heading('Operation details','Stored output and outcome, without replaying work.')+activityNavigation('operations'))+'<a class="button" href="'+back+'">← Back to operations</a><section class="card activity-detail"><div class="history-detail-heading">'+PatchyUI.portrait()+'<h2>Operation detail</h2></div>'+badge(data.state)+'<dl class="server-facts">'+fact('Operation ID',data.id)+fact('Server ID',data.host_id)+fact('Action',data.action)+fact('Created',date(data.created))+(data.probe_attention?.length?fact('Needs attention',`Required application probes failed after patching: ${data.probe_attention.join(', ')}`):'')+(data.ai_deferred?fact('AI eligibility',data.next_at?date(data.next_at):'Waiting for server and global AI resume'):'')+'</dl><p class="help">This is a stored observation, not a live target verification. Missing output is not proof of success. Cancellation and interrupted-operation review remain on the operation list with their existing confirmations.</p><h3>Recorded output</h3>'+PatchyUI.commandOutput(data.output,'Recorded operation output','No output recorded yet.')+'</section>';
 }catch(error){if(current())root.innerHTML=(scope?'':heading('Unable to load operation.','The record may be unavailable.')+activityNavigation('operations'))+PatchyUI.error('Operation unavailable',esc(error.message),'<a class="button" href="'+back+'">Back to operations</a><button id="operation-detail-retry">Retry operation</button>');const retry=root.querySelector('#operation-detail-retry');if(retry)retry.onclick=render;}
}
async function auditWorkspace(revision){
 const root=$('#content');if(!isAdmin()){root.innerHTML=heading('Audit trail.','Administrator review only.')+PatchyUI.error('Administrator access required','Return to operations for records available to your role.','<a class="button" href="#activity">Operations</a>');return;}
 let id;try{id=decodeURIComponent(location.hash.slice('#activity/audit'.length).replace(/^\//,''));}catch{id='invalid';}
 const current=()=>currentView(revision,'activity')&&root.isConnected;
 root.innerHTML=heading('Workspace audit','Historical audit records, separate from execution output.')+activityNavigation('audit')+'<div id="audit-workspace">'+PatchyUI.loading()+'</div>';
 $('#breadcrumb').textContent='Workspace / Activity / Audit trail';document.title='Audit trail · Mr Patchy';
 const panel=root.querySelector('#audit-workspace'),note='<p class="help">Audit entries record reported decisions and events; they do not certify target state. Retention can remove entries. Offset pages may shift as new entries arrive.</p>';
 if(id){try{const data=await api('/audit/entries/'+encodeURIComponent(id));if(!current()||!panel.isConnected)return;if(String(data.id)!==id)throw Error('Audit entry identity differs; reopen the list.');panel.innerHTML='<a class="button" href="#activity/audit">← Back to audit trail</a><section class="card activity-detail"><div class="history-detail-heading">'+PatchyUI.portrait()+'<h2>Audit entry</h2></div>'+note+'<p>'+date(data.created)+' · Record '+esc(data.id)+'</p><h3>'+esc(data.action)+'</h3><pre tabindex="0" aria-label="Audit entry detail">'+esc(data.detail)+'</pre></section>';}catch(error){if(current()&&panel.isConnected){panel.innerHTML=PatchyUI.error('Audit entry unavailable',esc(error.message),'<a class="button" href="#activity/audit">Back to audit trail</a><button id="audit-retry">Retry entry</button>');panel.querySelector('button').onclick=render;}}return;}
 let ticket=0;const load=async(offset)=>{const turn=++ticket;panel.innerHTML=PatchyUI.loading();try{const rows=await api('/audit?offset='+offset+'&limit=50');if(!current()||!panel.isConnected||turn!==ticket)return;activityViewContext.set('audit',offset);panel.innerHTML='<section class="card activity-detail"><h2>Audit trail</h2>'+note+(rows.length?'<div class="table-wrap"><table><thead><tr><th>When</th><th>Action</th><th>Record</th></tr></thead><tbody>'+rows.map(row=>'<tr><td>'+date(row.created)+'</td><td>'+esc(row.action)+'</td><td><a class="button" href="#activity/audit/'+encodeURIComponent(row.id)+'">Open entry '+esc(row.id)+'</a></td></tr>').join('')+'</tbody></table></div>':empty('No audit entries on this page','Try Previous or review the retention settings.'))+'</section>';serverPagination(panel,offset,rows.length===50,load,50);}catch(error){if(current()&&panel.isConnected&&turn===ticket){panel.innerHTML=PatchyUI.error('Audit trail unavailable',esc(error.message),'<button>Retry audit trail</button>');panel.querySelector('button').onclick=()=>load(offset);}}};
 await load(activityViewContext.get('audit')||0);
}
function activityNavigation(current){
 return isAdmin()?`<nav class="overview-sections" aria-label="Activity pages"><a href="#activity" ${current==='operations'?'class="active" aria-current="page"':''}>Operations</a><a href="#activity/audit" ${current==='audit'?'class="active" aria-current="page"':''}>Audit trail</a><a href="#activity/workers" ${current==='workers'?'class="active" aria-current="page"':''}>Workers</a><a href="#activity/delivery" ${current==='delivery'?'class="active" aria-current="page"':''}>Alert delivery</a></nav>`:'';
}
function controllerRegistrations(data){
 const field=value=>esc(value===null||value===undefined?'Not reported':value);
 if(data.error)return `<section class="card" id="controller-registrations"><h2>Controllers</h2><p role="alert">${esc(data.error)}</p></section>`;
 const overlap=data.overlap?.state==='multiple'?'<p class="notice">'+esc(data.overlap.reason)+'</p>':data.overlap?.state==='unknown'?'<p class="help">Controller overlap is unknown because the registration scan was incomplete.</p>':'';
 const expected=data.expectation_error?`<p role="alert">${esc(data.expectation_error)}</p>`:(data.expected||[]).length?`<div class="expected-worker-grid">${data.expected.map(row=>`<article class="expected-worker"><h3>${esc(row.id)}</h3>${badge(row.state)}<p>${esc(row.reason)}</p><p class="help">Registration: ${row.registered?'available':'missing'} · Last report: ${row.age_seconds===null?'unavailable':esc(Math.floor(row.age_seconds))+' seconds ago'}</p></article>`).join('')}</div>`:'<p class="help">Configure MRPATCHY_EXPECTED_CONTROLLER_IDS to track missing controllers.</p>';
 const table=data.items.length?`<div class="table-wrap"><table class="controller-registry-table"><thead><tr><th>Identity / runtime</th><th>Liveness</th><th>Version / scheduler</th><th>Last report</th></tr></thead><tbody>${data.items.map(row=>`<tr><td><strong>${field(row.id)}</strong><small>controller · ${field(row.deployment_type)}<br>Boot ${field(row.boot_id)}</small></td><td>${badge(row.state)}<small>${field(row.reason)}</small><small>Readiness: not assessed</small></td><td>${field(row.version)}<small>Scheduler: ${row.scheduler==='embedded'?'embedded in this process':row.scheduler==='disabled'?'disabled in this process':'not reported'}</small></td><td>${row.heartbeat?date(row.heartbeat):'Not reported'}<small>Reported uptime: ${row.uptime_seconds===null||row.uptime_seconds===undefined?'unavailable':field(Math.floor(row.uptime_seconds))+' seconds'}</small></td></tr>`).join('')}</tbody></table></div>${data.more?'<p class="help">Showing the 50 most recently reporting controller registrations; older history is not listed.</p>':''}${data.truncated?'<p class="help controller-registry-truncated">Retained registration history exceeds the scan limit. This instance and expected controllers are always included; other controllers may be missing from this list.</p>':''}`:empty('No controllers registered yet','Restart controllers on this version to begin reporting.');
 return `<section class="card" id="controller-registrations"><h2>Controllers</h2><p class="help">Web instances that recently wrote to the shared database. A fresh report does not verify HTTPS serving, Caddy routing or readiness, and carries no failover or response authority.</p><ul class="help">${(data.gaps||[]).map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul>${overlap}${expected}${table}</section>`;
}
function haHosts(hosts){
 const part=(row,noun)=>{
  if(!row||typeof row!=='object'||!Number.isFinite(row.declared_hosts))return `unknown ${noun}`;
  return `${row.complete===true?'':'at least '}${esc(row.declared_hosts)} ${noun}`;
 };
 return `Distinct declared hosts: ${part(hosts?.controllers,'controller')}, ${part(hosts?.workers,'worker')} (declared, not verified).`;
}
function haReadiness(ha){
 if(!ha||typeof ha!=='object')return '';
 const drill=ha.recovery_drill&&Number.isFinite(ha.recovery_drill.age_seconds)?`Latest recovery drill receipt: ${esc(Math.floor(ha.recovery_drill.age_seconds/86400))} days old (completed ${date(ha.recovery_drill.completed)}).`:'No recovery drill receipt is recorded.';
 const count=value=>Number.isFinite(value)?esc(value):'unknown';
 return `<div class="ha-readiness" id="ha-readiness"><h3>High availability</h3><p><strong>Not supported.</strong> ${esc(ha.mode_text||'The deployment mode cannot be established.')}</p><p class="help">Reporting instances: ${count(ha.instances?.controllers)} controllers, ${count(ha.instances?.workers)} separate workers. ${haHosts(ha.hosts)}</p><ul class="ha-unsupported">${(ha.unsupported||[]).map(gap=>`<li>${esc(gap.text)}</li>`).join('')}</ul><p class="help">${drill}${ha.recovery_drill?' It is an operator attestation, not an HA failure drill.':''}</p><ul class="help">${(ha.gaps||[]).map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul></div>`;
}
function durableFileReadiness(data){
 if(!data)return '';
 const categories={authoritative:'Authoritative',cache:'Rebuildable',coordination:'Coordination'};
 const requirements={
  atomic_publish:'Atomic publication',read_after_publish:'Read after publication',exclusive_create:'Exclusive creation',
  owner_only_permissions:'Owner-only access',symlink_safe_directories:'Symlink-safe directories',
  durable_fsync:'Durable writes',advisory_locks:'Advisory locks'
 };
 const names={
  instance_key:'Instance encryption key',ssh_keys:'SSH keys',ssh_rotation_journal:'SSH rotation journal',
  database_profiles:'Database profiles',evidence_archive:'Evidence archive',vendor_packages:'Vendor package bundles',
  yara_rules:'YARA rules',tls_material:'TLS material',apt_workdirs:'APT work directories',rpm_workdirs:'RPM work directories',
  operation_locks:'Operation locks',database_maintenance_lock:'Database maintenance lock'
 };
 const rows=data.consumers.map(item=>{
  const missing=item.missing.map(key=>requirements[key]??key).join(', ');
  return `<tr><th scope="row">${esc(names[item.id]??item.id)}</th><td>${esc(categories[item.class]??item.class)}</td><td>${missing?esc(missing):'None'}</td></tr>`;
 }).join('');
 const backend=data.backend==='local_filesystem'?'Local filesystem':'Declared backend';
 const status=data.ready?'Declared storage requirements met':'Not HA-ready';
 return `<section aria-labelledby="durable-file-title"><h3 id="durable-file-title">Durable-file readiness</h3>
  <p><strong>${status}</strong> · ${backend}</p><p class="help">This assessment covers shared storage across controllers. Local storage is expected in a single-controller deployment. Missing capabilities are unverified for shared use.</p>
  <div class="table-wrap" tabindex="0" role="region" aria-labelledby="durable-file-title"><table class="durable-files-table"><thead><tr><th scope="col">Consumer</th><th scope="col">Category</th><th scope="col">Unmet requirements</th></tr></thead><tbody>${rows}</tbody></table></div></section>`;
}
function hostPlacement(data){
 if(!data||!Array.isArray(data.components))return '';
 const labels={declared:'Declared',unknown:'Unknown host',stale:'Stale'};
 const rows=data.components.map(item=>`<tr><th scope="row">${esc(item.kind==='controller'?'Controller':'Worker')} ${esc(item.id)}</th><td>${item.host_identity?esc(item.host_identity):'<span class="help">not declared</span>'}</td><td>${esc(labels[item.state]??item.state)}${item.co_located?` · co-located with ${esc(item.co_located_with.join(', '))}`:''}</td></tr>`).join('');
 return `<section aria-labelledby="host-placement-title" id="host-placement"><h3 id="host-placement-title">Host placement</h3>
  <p><strong>Declared, not verified</strong> · no component is counted as host-redundant.</p>${data.complete===false?`<p class="host-placement-partial" role="status"><strong>Partial placement</strong> · ${[['controllers','Controllers'],['workers','Workers']].map(([key,label])=>{const c=(data.counts||{})[key]||{};return `${label}: ${esc(c.listed??0)} listed${c.complete===false?' (more retained, not shown)':''}`;}).join(' · ')}. Counts are not fleet totals.</p>`:''}<ul class="help">${(data.gaps||[]).map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul>
  ${rows?`<div class="table-wrap" tabindex="0" role="region" aria-labelledby="host-placement-title"><table class="host-placement-table"><thead><tr><th scope="col">Component</th><th scope="col">Declared host</th><th scope="col">Placement</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<p class="help">No controller or worker registrations are retained.</p>'}</section>`;
}
function deploymentHealth(data){
 if(data.error)return `<section class="card" id="deployment-health"><h2>Deployment health</h2><p role="alert">${esc(data.error)}</p></section>`;
 const states=Array.isArray(data.states)?data.states:['offline','degraded','unknown','maintenance','healthy'],labels={controllers:'Controllers',workers:'Workers',endpoint_agents:'Endpoint agents'},sources={configuration:'expected list from controller configuration',registrations:'retained registrations',servers:'enabled servers'};
 const overall=data.overall||{state:'unknown',reason:'Deployment health is unavailable.'};
 const rows=Object.keys(labels).map(key=>{const row=(data.components||{})[key]||{counts:{},total:0,state:null,gaps:[]};
  return `<tr><th scope="row">${labels[key]}<small>${esc(sources[row.source]||'source not reported')}</small></th><td>${row.state?badge(row.state):'<span class="help">none counted</span>'}${row.error?`<small role="alert">${esc(row.error)}</small>`:''}</td><td><span class="deployment-health-counts">${states.filter(state=>(row.counts||{})[state]).map(state=>`<span>${esc(row.counts[state])} ${esc(state)}</span>`).join('')||'<span>0 counted</span>'}</span>${(row.gaps||[]).map(gap=>`<small>${esc(gap)}</small>`).join('')}</td></tr>`;}).join('');
 return `<section class="card" id="deployment-health"><h2>Deployment health</h2><p class="deployment-health-overall">${badge(overall.state)} <span>${esc(overall.reason)}</span></p><div class="table-wrap"><table class="deployment-health-table"><thead><tr><th>Component</th><th>Worst state</th><th>Counts</th></tr></thead><tbody>${rows}</tbody></table></div><ul class="help">${(data.gaps||[]).map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul>${haReadiness(data.ha_readiness)}${controllerEligibility(data.controller_eligibility)}<p class="help">Details for each component are listed below.</p>${hostPlacement(data.placement)}${durableFileReadiness(data.durable_files)}</section>`;
}
function controllerEligibility(data){
 // Display-only serving eligibility (#1972): no promotion, demotion, fencing or routing follows from it.
 if(!data||!Array.isArray(data.items))return '';
 const tone={eligible:'healthy',stale:'stale',stopped:'stopped',incompatible:'degraded',identity_collision:'failed',invalid:'unknown',missing:'offline'};
 const label=state=>`<span class="badge ${esc(tone[state]||'unknown')}">${esc(String(tone[state]?state:'invalid').replace('_',' '))}</span>`;
 const rows=data.items.map(row=>`<tr><td><strong>${esc(row.id)}</strong></td><td>${label(row.state)}<small>${esc(row.reason)}</small></td><td>${row.heartbeat?date(row.heartbeat):'Not reported'}${row.age_seconds===null||row.age_seconds===undefined?'':`<small>${esc(Math.floor(row.age_seconds))} seconds ago</small>`}</td></tr>`).join('');
 return `<div class="controller-eligibility" id="controller-eligibility"><h3>Controller serving eligibility</h3><p class="help" role="note"><strong>${esc(data.eligible)} eligible.</strong> ${esc(data.notice)}</p>${data.expectation_error?`<p role="alert">${esc(data.expectation_error)}</p>`:''}${rows?`<div class="table-wrap"><table class="controller-eligibility-table"><thead><tr><th>Controller</th><th>Eligibility</th><th>Last heartbeat</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<p class="help">No controller registrations or expected controllers to evaluate.</p>'}${data.more?'<p class="help">Showing the first 50 evaluated controllers.</p>':''}${data.truncated?'<p class="help">Retained registration history exceeds the scan limit; expected controllers are always evaluated, others may be missing.</p>':''}</div>`;
}
async function loadDeploymentHealth(revision){
 const data=await api('/operations/deployment-health').catch(error=>({error:error.message||'Deployment health is unavailable.'}));
 const section=$('#deployment-health');
 if(!currentView(revision,'activity')||!section||!section.isConnected)return;
 section.outerHTML=deploymentHealth(data);
}
function endpointAgentHealth(data){
 if(data.error)return `<section class="card" id="endpoint-agent-health"><h2>Endpoint agents</h2><p role="alert">${esc(data.error)}</p></section>`;
 const counts=data.counts||{},labels={offline:'offline',degraded:'degraded',unknown:'unknown',healthy:'healthy'};
 const summary=`<p class="endpoint-agent-counts">${Object.keys(labels).map(key=>`${badge(key)} <span>${esc(counts[key]??0)} ${labels[key]}</span>`).join(' ')}</p>`;
 const verified=row=>row.verification.state?`${esc(row.verification.state)}${row.verification.age_seconds===null?'':' · '+esc(row.verification.age_seconds)+' seconds ago'}${row.verification.issue_count?' · '+esc(row.verification.issue_count)+' issue'+(row.verification.issue_count===1?'':'s'):''}`:'Not recorded';
 const table=data.items.length?`<div class="table-wrap"><table class="endpoint-agent-table"><thead><tr><th>Server / deployment</th><th>Health</th><th>Verification</th><th>Telemetry</th><th>Resources</th></tr></thead><tbody>${data.items.map(row=>`<tr><td><a href="${serverLink(row.host_id,'agent')}"><strong>${esc(row.name||row.host_id)}${hostUpgradeBadge(row.host_id)}</strong></a><small>${row.deployment_type?esc(row.deployment_type)+' service (verified receipt)':'Deployment type not verified'}</small></td><td>${badge(row.health)}<small>${esc(row.reason)}</small></td><td>${verified(row)}</td><td>${esc(row.telemetry.state)}<small>${row.telemetry.collected?date(row.telemetry.collected):'No valid collection time'}</small></td><td>${agentResources(row.resources,row.telemetry.state)}</td></tr>`).join('')}</tbody></table></div>`:empty('No monitored endpoint agents','Enabled servers appear here after enrollment.');
 const pager=data.offset>0||data.more?`<div class="actions endpoint-agent-pager">${data.offset>0?`<button type="button" data-agent-offset="${Math.max(0,data.offset-data.limit)}">Previous agents</button>`:''}${data.more?`<button type="button" data-agent-offset="${data.offset+data.limit}">Next agents</button>`:''}<span class="help">Showing ${esc(data.offset+1)}–${esc(data.offset+data.items.length)} of ${esc(data.total)}, worst first.</span></div>`:'';
 return `<section class="card" id="endpoint-agent-health"><h2>Endpoint agents</h2><p class="help">Managed agents on enabled servers, from retained read-only verification receipts and telemetry. Verification older than ${esc(data.verification_stale_seconds)} seconds is unknown, and telemetry older than ${esc(data.telemetry_stale_seconds)} seconds is stale. This view never runs checks, repairs or responses.</p><ul class="help">${(data.gaps||[]).map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul>${summary}${table}${pager}</section>`;
}
function agentResourceBytes(value){const units=['B','KiB','MiB','GiB','TiB','PiB'];let size=Number(value),unit=0;while(size>=1024&&unit<units.length-1){size/=1024;unit++;}return (unit?size.toFixed(1):String(size))+' '+units[unit];}
function agentResources(resources,telemetryState){
 if(!resources||resources.state==='unavailable')return '<span class="help">No current telemetry</span>';
 if(resources.state==='absent')return '<span class="help">Not reported by this agent</span><small>Older agents do not send resource observations.</small>';
 const labels={'disk-space-low':'Low disk space','disk-inodes-low':'Few free inodes','memory-low':'Low available memory','clock-unsynchronized':'Clock not synchronized'};
 const pressure=value=>value===null||value===undefined?'unknown':esc(value)+'%';
 const lines=[resources.disk?`Disk ${esc(resources.disk.used_percent)}% used · ${esc(agentResourceBytes(resources.disk.available))} available`:'Disk: unknown',
  resources.inodes?`Inodes ${esc(resources.inodes.used_percent)}% used`:'Inodes: unknown',
  resources.memory?`Memory ${esc(resources.memory.available_percent)}% available of ${esc(agentResourceBytes(resources.memory.total))}`:'Memory: unknown',
  `Stall (60 s avg): CPU ${pressure(resources.cpu_pressure_avg60)} · memory ${pressure(resources.memory_pressure_avg60)}`,
  resources.clock?`Clock ${resources.clock.synchronized?'synchronized':'not synchronized'} · max error ${esc(resources.clock.max_error_ms)} ms`:'Clock sync: unknown'];
 const attention=(resources.attention||[]).filter(code=>labels[code]).map(code=>`<span class="agent-resource-attention">${labels[code]}</span>`).join('');
 return `${attention?`<span class="agent-resource-flags">${attention}</span>`:''}${lines.map(line=>`<small>${line}</small>`).join('')}${telemetryState==='stale'?'<small>From stale telemetry; current values are unknown.</small>':''}`;
}
async function loadEndpointAgentHealth(revision,offset=0){
 const data=await api('/operations/agents?offset='+offset).catch(error=>({error:error.message||'Endpoint agent health is unavailable.'}));
 const section=$('#endpoint-agent-health');
 if(!currentView(revision,'activity')||!section||!section.isConnected)return;
 section.outerHTML=endpointAgentHealth(data);
 $('#endpoint-agent-health').querySelectorAll('[data-agent-offset]').forEach(button=>button.onclick=()=>loadEndpointAgentHealth(revision,Number(button.dataset.agentOffset)));
}
// Alert delivery (#824): routable target for the alert-delivery in-app notification. Never shows
// URLs, tokens or recipients. Channel settings stay in the Operations panel; the only change made
// here is the notification threshold (#1172), which never sends, retries or acknowledges alerts.
async function alertDelivery(revision){
 const root=$('#content');
 if(!isAdmin()){root.innerHTML=heading('Alert delivery.','Delivery status requires administrator access.')+PatchyUI.error('Administrator access required','Return to operations to review work available to your role.','<a class="button" href="#activity">Operations</a>');return;}
 const [pending,config,limit]=await Promise.all([api('/operations/alert-delivery/pending'),api('/operations/notifications'),api('/operations/alert-delivery-threshold')]);
 if(!currentView(revision,'activity')||!root.isConnected||location.hash!=='#activity/delivery')return;
 $('#breadcrumb').textContent='Workspace / Activity / Alert delivery';document.title='Alert delivery · Mr Patchy';
 const channel=config.unreadable?'Unreadable configuration':!config.enabled?'Disabled':config.channel==='smtp'?'SMTP email':'Webhook';
 const threshold=Number(limit.failed_attempts)||3,attempts=threshold===1?'one or more delivery attempts':threshold+' or more delivery attempts';
 // #1180: counts come from the server across every open undelivered alert, not from one page of rows.
 const failing=Number(pending.failing)||0;
 const status=config.unreadable?'<p class="help warning" role="alert">The saved delivery configuration cannot be read, for example after the encryption key changed. No SMTP or webhook alerts are being sent until it is saved again.</p>'
  :!config.enabled?'<p class="help">External delivery is off. Alerts stay visible in Mr Patchy only.</p>'
  :failing?'<p class="help warning" role="status">'+failing+' open alert'+(failing===1?' has':'s have')+' failed '+attempts+'. '+(pending.mapped_attempt_limit?'Mapped alerts stop after '+esc(pending.mapped_attempt_limit)+' attempts. Verify the event at the receiver before acknowledging it.':'Mr Patchy keeps retrying with backoff.')+'</p>'
  :'<p class="help" role="status">No open alert has failed '+attempts+'.</p>';
 root.innerHTML=heading('Alert delivery.','External SMTP/webhook delivery of server alerts, and what has not arrived yet.')+activityNavigation('delivery')
  +`<section class="card"><h2>Delivery channel</h2><p><strong>${esc(channel)}</strong></p>${status}<div class="actions"><button class="primary" id="open-delivery-settings">Open delivery settings</button></div><p class="help">Settings open in the Operations panel. This page never sends, retries or acknowledges alerts.</p></section>`
  +`<section class="card"><h2>Failure notification</h2><form id="delivery-threshold-form"><label>Notify administrators after this many failed attempts<input name="failed_attempts" type="number" inputmode="numeric" required min="${esc(String(limit.minimum))}" max="${esc(String(limit.maximum))}" step="1" value="${esc(String(threshold))}" aria-describedby="delivery-threshold-help"></label><button>Save threshold</button></form><p class="help" id="delivery-threshold-help">An admin-only in-app notification appears while an open alert has failed this many delivery attempts without being delivered. Default ${esc(String(limit.default))}, from ${esc(String(limit.minimum))} to ${esc(String(limit.maximum))}. Changing it is audited and takes effect on the next alert check. It does not change delivery retries or backoff.</p></section>`
  +pendingDeliveries(pending);
 $('#open-delivery-settings').onclick=operationsPanel;
 bindPendingDeliveries(revision);
 const form=$('#delivery-threshold-form');
 form.onsubmit=async e=>{e.preventDefault();const button=form.querySelector('button'),value=Number(form.elements.failed_attempts.value);
  if(!Number.isInteger(value)||value<limit.minimum||value>limit.maximum)return toast('Use a whole number from '+limit.minimum+' to '+limit.maximum);
  button.disabled=true;
  try{await api('/operations/alert-delivery-threshold','PUT',{failed_attempts:value,expected_failed_attempts:threshold});toast('Alert delivery threshold saved');if(currentView(revision,'activity')&&location.hash==='#activity/delivery')await alertDelivery(revision);}
  catch(error){toast(error.message);if(button.isConnected)button.disabled=false;}};
}
// #1180: every open undelivered alert, paged on the server, newest first.
function pendingDeliveries(data){
 const items=Array.isArray(data.items)?data.items:[],offset=Number(data.offset)||0,size=Number(data.limit)||50,total=Number(data.total)||0;
 const row=a=>`<tr><td>${alertHostLabel(a.host_id)}</td><td>${esc(a.kind)}</td><td>${date(a.created)}</td><td>${esc(String(a.attempts||0))}${data.mapped_attempt_limit&&a.attempts>=data.mapped_attempt_limit?'<small>Retry limit reached</small>':''}</td><td>${a.error?esc(a.error):'—'}</td></tr>`;
 const pager=offset>0||offset+items.length<total?`<div class="actions delivery-pager">${offset>0?`<button type="button" data-delivery-offset="${Math.max(0,offset-size)}">Previous alerts</button>`:''}${offset+items.length<total?`<button type="button" data-delivery-offset="${offset+size}">Next alerts</button>`:''}</div>`:'';
 const body=items.length?`<div class="table-wrap"><table><thead><tr><th scope="col">Server</th><th scope="col">Kind</th><th scope="col">Raised</th><th scope="col">Attempts</th><th scope="col">Last error</th></tr></thead><tbody>${items.map(row).join('')}</tbody></table></div><p class="help" role="status">Showing ${esc(String(offset+1))}–${esc(String(offset+items.length))} of ${esc(String(total))}, newest first. Acknowledge alerts from the Operations panel.</p>${pager}`
  :total?`<p class="help" role="status">No alerts on this page; ${esc(String(total))} open alert${total===1?' is':'s are'} still waiting.</p><div class="actions delivery-pager"><button type="button" data-delivery-offset="0">First alerts</button></div>`
  :empty('Nothing waiting','Every open alert has been delivered, or none are open.');
 return `<section class="card" id="pending-deliveries"><h2 tabindex="-1">Undelivered open alerts</h2>${body}</section>`;
}
let pendingDeliveryRequest=0;
function bindPendingDeliveries(revision){
 $('#pending-deliveries').querySelectorAll('[data-delivery-offset]').forEach(button=>button.onclick=async()=>{
  // Bind the response to the list that requested it: a full page refresh (for example after a
  // threshold save) replaces that section, so a late page response must not overwrite the new one.
  const ticket=++pendingDeliveryRequest,section=$('#pending-deliveries');button.disabled=true;
  try{const data=await api('/operations/alert-delivery/pending?offset='+Number(button.dataset.deliveryOffset));
   if(ticket!==pendingDeliveryRequest||!currentView(revision,'activity')||location.hash!=='#activity/delivery'||!section||!section.isConnected)return;
   section.outerHTML=pendingDeliveries(data);bindPendingDeliveries(revision);$("#pending-deliveries h2").focus();}
  catch(error){toast(error.message);if(button.isConnected)button.disabled=false;}});
}
async function workerRegistrations(revision,offset=0){
 const root=$('#content');
 if(!isAdmin()){root.innerHTML=heading('Worker registrations.','Runtime details require administrator access.')+PatchyUI.error('Administrator access required','Return to operations to review work available to your role.','<a class="button" href="#activity">Operations</a>');return;}
 const [data,controllers]=await Promise.all([api('/operations/workers?offset='+offset),api('/operations/controllers').catch(error=>({error:error.message||'Controller registrations are unavailable.'}))]);
 if(!currentView(revision,'activity')||!root.isConnected)return;
 $('#breadcrumb').textContent='Workspace / Activity / Workers';document.title='Workers · Mr Patchy';
 const field=value=>esc(value===null||value===undefined?'Not reported':value);
 root.innerHTML=heading('Worker registrations.','Reported scheduler loops, with explicit freshness and readiness limits.')+activityNavigation('workers')+`<section class="card"><h2>Coverage & readiness</h2><ul class="help">${data.gaps.map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul><p class="help">A heartbeat expires after ${field(data.fresh_seconds)} seconds. Runtime type is reported configuration. A fresh report does not verify Docker-container health or successful target access.</p><p class="help">Startup schema structure checks required tables, columns and primary keys. Types and other constraints remain unassessed; this point-in-time check is not general readiness.</p></section><section class="card" id="expected-workers"><h2>Expected workers</h2><p class="help" id="expected-worker-source"><strong>${esc(data.expected_count??(data.expected||[]).length)} expected</strong> · ${data.expectation_source==='configuration'?'Source: controller configuration (MRPATCHY_EXPECTED_WORKER_IDS). Removing a registration does not change this list.':'Source: retained worker registrations. Stale and stopped registrations stay expected until an administrator removes them below. Set MRPATCHY_EXPECTED_WORKER_IDS on the controller to use an explicit list instead.'}</p><p class="help">Independent of the registration page. Missing or stale is not a verified stopped process. Readiness is not assessed.</p>${data.expectation_error?`<p role="alert">${esc(data.expectation_error)}</p>`:(data.expected||[]).length?`<div class="expected-worker-grid">${data.expected.map(row=>`<article class="expected-worker"><h3>${esc(row.id)}</h3>${badge(row.state)}<p>${esc(row.reason)}</p><p class="help">Registration: ${row.registered?'available':'missing'} · Last report: ${row.age_seconds===null?'unavailable':esc(Math.floor(row.age_seconds))+' seconds ago'}</p></article>`).join('')}</div>`:empty('No workers expected','No worker registrations are retained and MRPATCHY_EXPECTED_WORKER_IDS is not configured, so zero workers are expected. Workers become expected once they register.')}</section><section class="card"><h2>Registered runtimes</h2><p class="help">On narrow screens, scroll the table horizontally for version, workload and timestamp details.</p>${data.items.length?`<div class="table-wrap"><table class="worker-registry-table"><thead><tr><th>Identity / runtime</th><th>Liveness</th><th>Version / coordinator</th><th>Capacity & active work</th><th>Last report</th></tr></thead><tbody>${data.items.map((row,index)=>`<tr><td><strong>${field(row.id)}</strong><small>${field(row.role)} · ${field(row.deployment_type)}<br>Boot ${field(row.boot_id)}</small><small>Controller/key startup check: ${row.controller_state==='verified'?'verified at startup':row.controller_state==='not_checked'?'not enabled':'not reported'}. Does not verify shared files or target access.</small><small>Schema structure / receipt protocol: ${row.schema_structure==='verified'?'verified at startup':row.schema_structure==='not_checked'?'not enabled':'not reported'}.</small><strong>${row.control?.action==='drain'?'Drain requested':row.control?.action==='resume'?(row.control.revision?'Resume requested':'No drain requested'):'Control unavailable'}</strong><small>Requested revision ${field(row.control?.revision)} · observed ${field(row.control_revision)}<br>Requests apply only to this boot. Refresh to observe progress.</small>${row.controllable?`<button class="worker-control" data-index="${index}">${row.control.action==='drain'?'Resume admission':'Drain worker'}</button>`:'<small>Refresh or inspect this runtime before controlling it.</small>'}${row.removable?`<button class="worker-remove danger" data-index="${index}">Remove registration</button>`:''}</td><td>${badge(row.state)}<small>${field(row.reason)}</small><small>Readiness: not assessed</small></td><td>${field(row.version)}<small>Coordinator at report: ${row.coordinator===true?'yes':row.coordinator===false?'no':'unknown'}</small></td><td>${field(row.active_jobs?.length)} assigned jobs / ${field(row.job_capacity)} capacity<small>${field(row.active_polls)} running polls / ${field(row.poll_capacity)} capacity<br>${field(row.pending_polls)} queued polls · notification: ${row.notification_active===true?'assigned':row.notification_active===false?'idle':'unknown'}<br>AI tasks: ${row.active_ai_tasks===null||row.active_ai_tasks===undefined?'count unavailable':field(row.active_ai_tasks)} / ${field(row.ai_capacity)} capacity</small>${row.active_jobs?.length?`<details><summary>Reported job IDs</summary><ul>${row.active_jobs.map(id=>`<li>${esc(id)}</li>`).join('')}</ul></details>`:''}</td><td>${row.heartbeat?date(row.heartbeat):'Not reported'}<small>Reported uptime: ${row.uptime_seconds===null||row.uptime_seconds===undefined?'unavailable':field(Math.floor(row.uptime_seconds))+' seconds'}</small></td></tr>`).join('')}</tbody></table></div>`:empty('No workers registered yet','Rebuild and restart worker runtimes to begin reporting. Older workers do not register; absence here is not proof that no worker is running.')}<div class="actions"><button id="worker-prev" ${offset?'':'disabled'}>Previous</button><span class="help">Page ${offset/50+1}</span><button id="worker-next" ${data.more?'':'disabled'}>Next</button></div></section>`;
 const firstCard=root.querySelector('.card');if(firstCard){firstCard.insertAdjacentHTML('beforebegin','<section class="card" id="deployment-health"><h2>Deployment health</h2><p class="help">Loading deployment health…</p></section>');loadDeploymentHealth(revision);}
 root.insertAdjacentHTML('beforeend',controllerRegistrations(controllers));
 root.insertAdjacentHTML('beforeend','<section class="card" id="endpoint-agent-health"><h2>Endpoint agents</h2><p class="help">Loading endpoint agent health…</p></section>');loadEndpointAgentHealth(revision);
 root.querySelectorAll('.worker-registry-table tbody tr td:nth-child(4)>small').forEach((cell,index)=>{
  cell.append(document.createElement('br'));
  const row=data.items[index];
  const scoring=document.createElement('span');scoring.className='worker-scoring-capacity';
  scoring.textContent=Number.isInteger(row.active_scoring_tasks)&&Number.isInteger(row.scoring_capacity)
   ? 'Update scoring: '+row.active_scoring_tasks+' assigned / '+row.scoring_capacity+' configured'
   : 'Update scoring: not reported';
  cell.append(scoring,document.createElement('br'));
  const limit=document.createElement('span');limit.className='worker-http-capacity';
  limit.textContent='AI HTTP connections: '+(data.items[index].ai_http_capacity??'Not reported')+' process limit';cell.append(limit,document.createElement('br'),document.createTextNode('Transport ceiling, not provider or task capacity.'));
 });
 // Per-worker AI start eligibility (#2781): derived from the last heartbeat; never promises a start.
 const aiStartLabels={open:'free AI task slots',full:'all AI task slots in use',draining:'not starting AI tasks (draining)',drain_requested:'drain requested',blocked:'blocked by an invalid worker control',unknown:'unknown'};
 root.querySelectorAll('.worker-registry-table tbody tr td:nth-child(4)>small').forEach((cell,index)=>{
  const start=data.items[index]?.ai_start,known=start&&Object.hasOwn(aiStartLabels,start.state)?start.state:'unknown';
  const fact=document.createElement('span');fact.className='worker-ai-start';fact.dataset.aiStart=known;
  const free=known==='open'&&Number.isInteger(start.free_slots)?' ('+start.free_slots+')':'';
  fact.textContent='AI start: '+aiStartLabels[known]+free+'. '+(start&&typeof start.reason==='string'?start.reason:'This registration did not include AI start eligibility.');
  cell.append(document.createElement('br'),fact);
 });
 root.querySelectorAll('.worker-control').forEach(button=>button.onclick=()=>{
  const row=data.items[Number(button.dataset.index)],action=row.control.action==='drain'?'resume':'drain';
  modal(action==='drain'?'Drain worker':'Resume worker admission',`<p><strong>${esc(row.id)}</strong><br>Boot <code>${esc(row.boot_id)}</code></p><p>${action==='drain'?'Stop new assignments after the worker observes this request. Assigned operations, queued polls, AI and notification work finish normally; they are not cancelled. The coordinator role is released.':'Allow this boot to accept work again under existing scheduler, global AI and per-server policies.'}</p><p class="help">This is a cooperative request, not a process shutdown, readiness check or recovery approval. Refresh Workers to see the observed revision and draining/drained state. Restarting creates a new boot and clears this boot-specific request.</p><form id="worker-control-form"><label>Reason<textarea name="reason" minlength="10" maxlength="1000" required></textarea></label><button class="primary">${action==='drain'?'Request drain':'Request resume'}</button></form>`);
  const form=$('#worker-control-form'),dialog=modalRevision;
  form.onsubmit=async event=>{event.preventDefault();const submit=form.querySelector('button');if(submit.disabled)return;submit.disabled=true;
   try{await api('/operations/workers/control','POST',{worker_id:row.id,boot_id:row.boot_id,revision:row.control.revision,action,reason:form.elements.reason.value.trim()});if(dialog!==modalRevision)return;$('#modal').close();toast('Worker '+action+' requested; refresh to observe acknowledgement');if(currentView(revision,'activity')&&location.hash==='#activity/workers')await workerRegistrations(revision,offset);}
   catch(error){if(dialog===modalRevision){toast(error.message);submit.disabled=false;}}
  };
 });
 root.querySelectorAll('.worker-remove').forEach(button=>button.onclick=()=>{
  const row=data.items[Number(button.dataset.index)];
  modal('Remove worker registration',`<p><strong>${esc(row.id)}</strong><br>Boot <code>${esc(row.boot_id||'not reported')}</code> · ${esc(String(row.state).replace('_',' '))}</p><p>Remove this obsolete registration.${row.state==='stopped'?' Its control history is removed with it.':' A pending drain request is kept, so a delayed worker that recovers stays drained.'}${data.expectation_source==='configuration'?' The configured expected-worker list is not changed, so a configured ID will show as missing.':' It will no longer count as an expected worker.'}</p><p class="help">This does not stop a process. Removal is refused while a process still holds this worker identity. A worker that reports again with this ID registers again. The removal is audited.</p><form id="worker-remove-form"><button class="danger">Remove registration</button></form>`);
  const form=$('#worker-remove-form'),dialog=modalRevision;
  form.onsubmit=async event=>{event.preventDefault();const submit=form.querySelector('button');if(submit.disabled)return;submit.disabled=true;
   try{await api('/operations/workers/remove','POST',{worker_id:row.id,boot_id:row.boot_id||''});if(dialog!==modalRevision)return;$('#modal').close();toast('Worker registration removed');if(currentView(revision,'activity')&&location.hash==='#activity/workers')await workerRegistrations(revision,offset);}
   catch(error){if(dialog===modalRevision){toast(error.message);submit.disabled=false;}}
  };
 });
 for(const [selector,next] of [['#worker-prev',Math.max(0,offset-50)],['#worker-next',offset+50]])$(selector).onclick=async()=>{const buttons=[$('#worker-prev'),$('#worker-next')];buttons.forEach(button=>button.disabled=true);try{await workerRegistrations(revision,next);}catch(error){if(currentView(revision,'activity')){toast(error.message);buttons[0].disabled=!offset;buttons[1].disabled=!data.more;}}};
 bindWorkerAiControlGates(root,revision);
}
// Activity → Workers shows the fleet-wide shared AI start gates (#930) after the
// registered runtimes, so idle AI task capacity is not mistaken for a worker
// fault. Display-only: it grants no admission and loads independently, so a slow
// or failed snapshot never blocks the worker, controller or agent sections.
function bindWorkerAiControlGates(root,revision){
 if(!isAdmin()||root.querySelector('#ai-control-gates'))return;
 const controllers=root.querySelector('#controller-registrations');if(!controllers)return;
 controllers.insertAdjacentHTML('beforebegin','<section class="card" id="ai-control-gates" aria-labelledby="ai-control-gates-title" aria-live="polite"><div class="card-head"><h2 id="ai-control-gates-title">Shared AI start gates</h2></div><p class="help" role="status">Loading shared AI start gates…</p></section>');
 loadAiControlGates(root,revision,'activity');
}
async function tlsModal(){
 const revision=modalRevision;let state;
 try{state=await api('/tls');}catch(error){toast(error.message);return;}
 if(revision!==modalRevision)return;
 modal('Internal & external HTTPS',`<p class="help">Two independent certificate profiles share the published HTTPS listener. Use different hostnames; certificate selection follows the hostname requested by your browser. Internal is a certificate profile, not a network access restriction.</p><label>Profile<select id="tls-profile"><option value="internal">Internal</option><option value="external">External / public</option></select></label><div id="tls-profile-editor"></div>`);
 const editor=$('#tls-profile-editor');
 const draw=()=>{
  const profile=$('#tls-profile').value,item=state.profiles[profile];
  editor.innerHTML=`<form id="tls-form"><label class="check"><input name="enabled" type="checkbox" ${item.enabled?'checked':''}>Enable this HTTPS profile</label><label>Domain or IP address<input name="domain" value="${esc(item.domain)}" placeholder="${profile==='internal'?'patchy.home.example.com':'patchy.example.com'}"></label><label>Additional hostnames (one per line)<textarea name="aliases">${esc((item.aliases||[]).join('\n'))}</textarea></label><div class="form-grid"><label>Browser-facing HTTPS port<input name="https_port" type="number" min="1" max="65535" value="${item.https_port||''}" placeholder="Effective browser port (${item.effective_https_port})"></label><label class="check"><input name="redirect_http" type="checkbox" ${item.redirect_http?'checked':''}>Redirect HTTP to this profile's HTTPS address</label></div><label>Certificate mode<select name="mode"><option value="internal">Built-in local CA</option><option value="acme">ACME (Let's Encrypt or custom CA)</option><option value="uploaded">Upload certificate &amp; private key</option></select></label><div id="tls-acme"><label>ACME directory URL<input name="acme_url" type="url" value="${esc(item.acme_url)}" placeholder="https://acme-v02.api.letsencrypt.org/directory"></label><label>ACME account email<input name="email" type="email" value="${esc(item.email)}"></label><label>Challenge method<select name="challenge"><option value="auto">Automatic (HTTP-01 / TLS-ALPN-01)</option><option value="http">HTTP-01 only</option><option value="tlsalpn">TLS-ALPN-01 only</option></select></label><label>ACME server CA bundle ${item.ca_configured?'· configured':''}<input type="file" name="ca" accept=".pem,.crt"></label><label class="check"><input name="clear_ca" type="checkbox">Clear saved CA bundle (use system trust)</label><label>EAB key ID (optional)<input name="eab_id" value="${esc(item.eab_id)}"></label><label>EAB HMAC key ${item.eab_configured?'· configured':''}<input name="eab_key" type="password" autocomplete="new-password" placeholder="Leave blank to keep the saved secret"></label><label class="check"><input name="clear_eab" type="checkbox">Clear saved EAB credentials</label></div><div id="tls-upload"><p class="help">${item.certificate_configured?'A certificate and key are saved. Leave uploads empty to keep them.':'Upload a certificate chain and its matching unencrypted private key.'} The SAN must cover every hostname in this profile.</p><div class="form-grid"><label>Certificate chain PEM<input type="file" name="certificate" accept=".pem,.crt"></label><label>Private key PEM<input type="file" name="private_key" accept=".pem,.key"></label></div></div><p class="help">Public ACME still needs external TCP 80 and/or 443 forwarded to the published Docker ports. An explicit browser port takes priority; otherwise a matching PUBLIC_URL supplies the external port, then HTTPS_PORT is the fallback. Forward that browser port to the Docker-published HTTPS port; the container continues listening on 443. Keep PUBLIC_URL aligned with your default enrollment/SSO address. Curl enrollment also lets you select either enabled HTTPS profile. Changing addresses may require signing in again.</p><button class="primary">Validate &amp; apply this profile</button></form>`;
  const form=$('#tls-form'),selector=$('#tls-profile');
  form.elements.mode.value=item.mode;form.elements.challenge.value=item.challenge;
  const modeChanged=()=>{$('#tls-acme').classList.toggle('hidden',form.elements.mode.value!=='acme');$('#tls-upload').classList.toggle('hidden',form.elements.mode.value!=='uploaded');};
  form.elements.mode.onchange=modeChanged;modeChanged();
  form.onsubmit=async event=>{
   event.preventDefault();const f=new FormData(form),button=form.querySelector('button');button.disabled=true;selector.disabled=true;
   const body={enabled:f.has('enabled'),domain:f.get('domain').trim(),aliases:f.get('aliases').split(/\s+/).filter(Boolean),mode:f.get('mode'),acme_url:f.get('acme_url'),email:f.get('email'),https_port:f.get('https_port')?+f.get('https_port'):null,redirect_http:f.has('redirect_http'),challenge:f.get('challenge'),eab_id:f.get('eab_id'),eab_key:f.get('eab_key'),clear_ca:f.has('clear_ca'),clear_eab:f.has('clear_eab')};
   try{
    for(const key of ['ca','certificate','private_key']){const file=f.get(key);if(file.size>100000)throw Error('Each PEM upload must be at most 100 KB');body[key]=file.size?await file.text():'';}
    const saved=await api('/tls/'+profile,'PUT',body);if(!form.isConnected)return;
    state=saved;draw();toast('HTTPS profile applied. Certificate issuance may continue in the background.');
   }catch(error){if(form.isConnected)toast(error.message);}finally{if(button.isConnected)button.disabled=false;if(selector.isConnected)selector.disabled=false;}
  };
  $('#modal').scrollTop=0;
 };
 $('#tls-profile').onchange=draw;draw();
}
document.addEventListener('click',async e=>{const b=e.target.closest('[data-action]');if(!b)return;const {action,id}=b.dataset,revision=renderRevision;try{if(action==='retry-blocked-investigations'){b.disabled=true;try{const result=await api((b.dataset.host?'/hosts/'+encodeURIComponent(b.dataset.host):'')+'/investigations/blocked/retry','POST');toast(result.detail);if(revision===renderRevision)await render();}finally{if(b.isConnected)b.disabled=false;}return;}if(action==='retry-investigation'){b.disabled=true;try{const result=await api('/investigations/'+id+'/retry','POST');toast(result.detail);if(revision===renderRevision)await render();}finally{if(b.isConnected)b.disabled=false;}return;}if(action==='retriage-investigation')return requestInvestigationRetriage(id);if(action==='revoke-known-good')return requestKnownGoodRevocation(b.dataset.fingerprint,b.dataset.version,b.dataset.linked);if(action==='review-known-good')return requestKnownGoodReview(b.dataset.fingerprint,b.dataset.version,b.dataset.revokedAt,b.dataset.linked);if(action==='add')return addServer();if(action==='inspect')return inspect(id);if(action==='refresh'){b.disabled=true;try{await api(`/hosts/${id}/actions/refresh`,'POST');toast('Operation queued. See Activity for progress.');}finally{if(b.isConnected)b.disabled=false;}return;}if(action==='trust'){const approved=b.dataset.approved!=='true';modal(approved?'Approve known-good behavior':'Revoke behavior approval',`<p>${approved?'Record this exact behavior as reviewed and trusted? Its AI assessment alone is not proof of safety.':'This behavior will no longer be marked as trusted.'}</p><button class="primary" id="confirm-trust">${approved?'Approve behavior':'Revoke approval'}</button>`);const request=modalRequest();$('#confirm-trust').onclick=async event=>{const button=event.currentTarget;if(button.disabled)return;button.disabled=true;try{await api('/investigations/'+id,'PUT',{approved,expected_revision:b.dataset.revision});request.close(approved?'Behavior approval saved':'Behavior approval revoked');if(request.sameSession()&&revision===renderRevision)await render();}catch(error){if(String(error.message).includes('assessment changed')){request.close('The assessment changed. Review the refreshed result before approving.');if(request.sameSession()&&revision===renderRevision)await render();return;}request.error(error);if(request.active())button.disabled=false;}};}}catch(e){toast(e.message);}});
$('#close-modal').onclick=()=>{modalRevision++;releaseRequest++;$('#modal').close();};$('#modal').addEventListener('cancel',()=>{modalRevision++;releaseRequest++;});$('#refresh-page').onclick=render;$('#logout').onclick=async()=>{const session=sessionRevision;try{await api('/logout','POST');if(session===sessionRevision)showLogin();}catch(e){if(session===sessionRevision)toast(e.message);}};$('#login-form').onsubmit=async e=>{e.preventDefault();try{const d=await api('/login','POST',{password:new FormData(e.target).get('password'),username:new FormData(e.target).get('username')||'admin',otp:new FormData(e.target).get('otp')||''});csrf=d.csrf;e.target.reset();loginError('');showShell();await render();resumeEnrollment();}catch(e){loginError(e.message);}};window.addEventListener('hashchange',()=>{modalRevision++;releaseRequest++;$('#modal').close();window.scrollTo(0,0);render();});(async()=>{try{csrf=(await api('/session')).csrf;showShell();await render();resumeEnrollment();}catch{showLogin();}})();

setInterval(()=>{if(!$('#shell').classList.contains('hidden')&&!$('#modal').open&&!document.activeElement?.closest('#server-list-controls,#fleet-review-controls')&&document.visibilityState==='visible'&&(page==='overview'||(page==='servers'&&(!location.hash.startsWith('#servers/')||location.hash.endsWith('/overview')))))refreshInBackground();},30000);

async function repositoryAccessModal(hostId){
 const revision=modalRevision;try{
 const access=await api(`/hosts/${hostId}/repository-access`);if(revision!==modalRevision)return;
 modal('Central repository access',`<p class="help">Configure how Mr Patchy reaches this server’s repositories. Credentials stay encrypted in the database and are passed privately to the central package backend. Target package-manager hooks and plugins are never imported.</p><form id="access-form"><label>APT default release (leave blank for RPM)<input name="default_release" value="${esc(access.default_release||'')}" placeholder="bookworm"></label><label>HTTP(S) proxy (optional, no embedded credentials)<input name="proxy" value="${esc(access.proxy||'')}"></label><label>Private repository CA bundle (PEM)<textarea name="ca">${esc(access.ca||'')}</textarea></label><label>Mirror mappings · JSON object<textarea name="mirrors" placeholder='{"file:/srv/repository": "https://mirror.example.com/repository"}'>${esc(JSON.stringify(access.mirrors||{},null,2))}</textarea></label><p class="help">Map an exact file:, cdrom: or HTTP(S) source URI to a centrally reachable HTTP(S) mirror with the same layout and signed metadata. Original target files are preserved.</p><p class="help">Configured credential scopes: ${esc((access.credential_scopes||[]).join(', ')||'none')}</p><label class="check"><input name="replace_credentials" type="checkbox">Replace saved credentials (empty list clears them)</label><label>New credentials · JSON array<textarea name="credentials" placeholder='[{"machine":"https://repo.example.com/private","login":"user","password":"token"}]'>[]</textarea></label><button class="primary">Save repository access</button></form>`);
 const request=modalRequest();$('#access-form').onsubmit=async e=>{e.preventDefault();const button=e.target.querySelector('button');if(button.disabled)return;button.disabled=true;try{const f=new FormData(e.target);await api(`/hosts/${hostId}/repository-access`,'PUT',{default_release:f.get('default_release'),proxy:f.get('proxy'),ca:f.get('ca'),mirrors:JSON.parse(f.get('mirrors')),replace_credentials:f.has('replace_credentials'),credentials:JSON.parse(f.get('credentials'))});request.close('Repository access saved. Run Check now to refresh candidates.');}catch(error){request.error(error);if(request.active())button.disabled=false;}};
 }catch(e){toast(e.message);}
}
async function backupModal(hostId){
 const revision=modalRevision;try{const result=await api(`/hosts/${hostId}/backups`);if(revision!==modalRevision)return;modal('Restore a repository backup',`<p class="help">Review a saved configuration before restoring it. The current file is backed up again when the restore runs.</p>${result.backups.map((b,i)=>`<div class="card"><h3>${esc(b.path)}</h3><small>Backup ${esc(b.id)}</small><pre>${esc(b.content)}</pre><button class="restore-source" data-index="${i}">Review restoration</button></div>`).join('')||'<p>No restorable backups yet. Backups made by older releases remain on the target for manual recovery.</p>'}`);document.querySelectorAll('.restore-source').forEach(button=>button.onclick=()=>{const b=result.backups[+button.dataset.index];saveSource(b.path,b.content,hostId);});}catch(e){toast(e.message);}
}

// Account controls are available to every role; authorization is enforced by the API.
const usernameLabel=document.createElement('label');usernameLabel.textContent='Username';
const usernameInput=document.createElement('input');usernameInput.name='username';usernameInput.value='admin';usernameInput.autocomplete='username';usernameInput.pattern='[A-Za-z0-9_.\\-]{1,64}';usernameInput.title='Letters, digits, dot, underscore or hyphen (up to 64)';usernameLabel.append(usernameInput);
usernameInput.required=true;usernameInput.maxLength=64;$('#login-form [name=password]').closest('label').before(usernameLabel);
const otpLabel=document.createElement('label');otpLabel.textContent='Authenticator code (if enabled)';
const otpInput=document.createElement('input');otpInput.name='otp';otpInput.autocomplete='one-time-code';otpInput.inputMode='numeric';otpInput.maxLength=16;otpLabel.append(otpInput);
$('#login-form button').before(otpLabel);
const accountButton=document.createElement('button');accountButton.id='account-button';accountButton.textContent='Account';$('#logout').before(accountButton);
$('#header-actions').append(accountButton,$('#logout'));
accountButton.onclick=async()=>{const revision=modalRevision;try{const me=await api('/identity');if(revision!==modalRevision)return;modal('Account · '+me.username,`<p>Role: ${esc(me.role)} · MFA: ${me.mfa?'enabled':'not enabled'}</p><form id="account-form"><label>Current password<input name="password" type="password" required autocomplete="current-password"></label><label>Current authenticator code<input name="otp" maxlength="6"></label><h3>Choose your own password</h3><p class="help">Use at least 12 characters. Changing your password signs out all your sessions and preserves MFA.</p><label>New password (only for password change)<input name="new_password" type="password" minlength="12" autocomplete="new-password"></label><label>Confirm new password<input name="confirm_password" type="password" autocomplete="new-password"></label><div class="actions"><button type="button" id="mfa-setup">Set up authenticator MFA</button><button type="button" id="change-password">Change password</button><button type="button" id="revoke-sessions">Revoke all sessions</button></div></form>${me.role==='admin'?'<button id="manage-users">Manage users</button><button id="operations-panel">Operations</button>':''}`);
const body=()=>Object.fromEntries(new FormData($('#account-form')));
$('#mfa-setup').onclick=async event=>{const revision=modalRevision,button=event.target;button.disabled=true;try{const result=await api('/identity/mfa','POST',body());if(revision!==modalRevision)return;modal('Confirm authenticator',`<p>Add this secret to your authenticator app, then enter its six-digit code. Confirmation revokes existing sessions.</p><pre>${esc(result.secret)}</pre><form id="otp-confirm"><label>Code<input name="otp" required maxlength="6"></label><button class="primary">Enable MFA</button></form>`);$('#otp-confirm').onsubmit=async e=>{e.preventDefault();try{await api('/identity/mfa/confirm','POST',Object.fromEntries(new FormData(e.target)));$('#modal').close();showLogin('Two-factor sign-in enabled. Sign in again with the next code from your authenticator; the code you just used will not be accepted again.');}catch(error){toast(error.message);}};}catch(error){toast(error.message);}finally{if(button.isConnected)button.disabled=false;}};
for(const [id,path,method] of [['change-password','password','PUT'],['revoke-sessions','sessions','DELETE']])$('#'+id).onclick=async()=>{if(id==='change-password'&&$('#account-form [name=new_password]').value!==$('#account-form [name=confirm_password]').value)return toast('New passwords do not match');try{await api('/identity/'+path,method,body());$('#modal').close();showLogin(id==='change-password'?'Password changed. Sign in again.':'All sessions revoked. Sign in again.');}catch(error){toast(error.message);}};
if(me.role==='admin'){$('#manage-users').onclick=()=>{$('#modal').close();location.hash='users';};$('#operations-panel').onclick=operationsPanel;}
}catch(error){toast(error.message);}};

async function operationsPanel(){
 const revision=modalRevision;
 try{
  const [alerts,notification]=await Promise.all([api('/operations/alerts'),api('/operations/notifications')]);
  if(revision!==modalRevision)return;
  const webhook=notification.channel==='webhook'?notification:{};
  modal('Operations',`<div class="operations-links"><button id="advanced-controls">SSO, SMTP &amp; target policies</button><button id="expert-workflows">Staged rollout &amp; advisory matching</button></div>${notification.unreadable?'<p class="help warning" role="alert">The saved alert delivery configuration cannot be read, for example after the encryption key changed. No SMTP or webhook alerts are being sent. Save the webhook form below or the SMTP settings to replace it; saved secrets cannot be recovered and must be entered again.</p>':''}<p class="help">${notification.channel==='smtp'?'SMTP is currently configured. Saving this webhook form switches delivery to webhook.':'Webhook delivery is opt-in and uses HTTPS.'}</p><form id="notification-form"><label>Webhook URL<input name="url" type="url" value="${esc(webhook.url||'')}"></label><label>Bearer token ${webhook.token_configured?'· configured':''}<input name="token" type="password" autocomplete="new-password" placeholder="Leave blank to keep the existing token"></label><label class="check"><input name="clear_token" type="checkbox">Clear saved token</label><label class="check"><input name="enabled" type="checkbox" ${webhook.enabled?'checked':''}>Enable delivery</label><details id="alert-map" ${webhook.mapping?'open':''}><summary>Ticket and SIEM fields · ${webhook.mapping?'custom':'standard'}</summary>
   <p class="help">Leave blank for the standard webhook. Custom fields must include event_id for receiver deduplication. The receiver also gets the Mr Patchy origin marker. Changes apply to pending retries. Mapped delivery stops after 20 total attempts for each open alert, including earlier attempts.</p>
   <label>Field mapping (JSON)<textarea name="mapping" rows="6" spellcheck="false" placeholder="Standard webhook">${esc(webhook.mapping?JSON.stringify(webhook.mapping,null,2):'')}</textarea></label>
   <p class="help">Choose event_id, alert_id, host_id, kind, message, created or created_iso. Use literals for public labels only. Never enter credentials.</p>
   <div class="actions"><button type="button" data-map="ticket">Ticket example</button><button type="button" data-map="siem">SIEM example</button><button type="button" data-map="standard">Use standard fields</button></div>
   <p role="status" class="help"></p></details><button>Save webhook configuration</button></form><h3>Maintenance window</h3><form id="window-form"><label>Server<select name="host">${hosts.map(h=>`<option value="${esc(h.id)}" ${h.id===selected?'selected':''}>${esc(PatchyUI.upgradeOption(h))}</option>`).join('')}</select></label><label>Windows JSON (UTC minutes, Monday=0; [] means unrestricted)<textarea name="windows" disabled></textarea></label><p class="help" id="window-status" role="status">Loading saved policy…</p><button disabled>Save window</button></form><p><a href="/api/audit/export" download>Download audit JSONL</a> · <a href="/api/metrics" target="_blank" rel="noopener">Metrics</a></p><h3>Alerts</h3>${alerts.map(a=>`<div class="card"><strong>${alertHostLabel(a.host_id)} · ${esc(a.kind)}</strong> ${badge(a.state)}<p>${esc(a.message)}</p><button class="ack-alert" data-id="${a.id}" ${a.state!=='open'?'disabled':''}>Acknowledge</button></div>`).join('')||'<p>No alerts recorded.</p>'}`);
  $('#advanced-controls').onclick=advancedControls;
  const fieldEdit=$('#alert-map textarea'),fieldStatus=$('#alert-map [role=status]');
  for(const button of $('#alert-map').querySelectorAll('button'))button.onclick=()=>{
   const choices={ticket:{external_id:'event_id',summary:'message',asset:'host_id',category:'kind'},siem:{id:'event_id',timestamp:'created_iso',host:'host_id',type:'kind',message:'message'}};
   const choice=choices[button.dataset.map];
   fieldEdit.value=choice?JSON.stringify(Object.entries(choice).map(([target,source])=>({target,source})),null,2):'';
   fieldStatus.textContent='Review and save to apply these fields.';fieldEdit.focus();
  };
  $('#notification-form').onsubmit=async e=>{
   e.preventDefault();const f=new FormData(e.target);let mapping=null;
   if(fieldEdit.value.trim()){
    try{mapping=JSON.parse(fieldEdit.value);if(!Array.isArray(mapping))throw Error();}
    catch{$('#alert-map').open=true;fieldStatus.textContent='Enter a JSON array or clear the field for standard delivery.';fieldEdit.focus();return;}
   }
   const summary=$('#alert-map summary');
   try{
    await api('/operations/notifications','PUT',{url:f.get('url'),token:f.get('token'),clear_token:f.has('clear_token'),enabled:f.has('enabled'),mapping});
    summary.textContent='Ticket and SIEM fields · '+(mapping?'custom':'standard');
    fieldStatus.textContent='Saved.';toast('Notification configuration saved');
   }catch(error){fieldStatus.textContent=error.message;toast(error.message);}
  };
  const form=$('#window-form'),status=$('#window-status'),save=form.querySelector('button');let request=0;
  const loadWindow=async()=>{
   const ticket=++request,id=form.elements.host.value;save.disabled=true;form.elements.windows.disabled=true;form.elements.windows.value='';
   status.textContent=id?'Loading saved policy…':'Enroll a server to configure its maintenance window.';
   if(!id)return;
   try{const policy=await api('/operations/'+id+'/window');if(ticket!==request||!form.isConnected)return;
    form.elements.windows.value=JSON.stringify(policy.windows,null,2);form.elements.windows.disabled=false;save.disabled=false;
    status.textContent=policy.windows.length?'Saved policy loaded. Times are UTC.':'No restrictions are saved for this server.';
   }catch(error){if(form.isConnected&&ticket===request)status.textContent=error.message;}
  };
  form.elements.host.onchange=loadWindow;
  form.onsubmit=async e=>{e.preventDefault();const f=new FormData(form),ticket=request;save.disabled=true;try{await api('/operations/'+f.get('host')+'/window','PUT',{windows:JSON.parse(f.get('windows'))});toast('Maintenance window saved');}catch(error){toast(error.message);}finally{if(form.isConnected&&ticket===request)save.disabled=false;}};
  document.querySelectorAll('.ack-alert').forEach(b=>b.onclick=async()=>{try{await api('/operations/alerts/'+b.dataset.id+'/ack','POST');if(b.isConnected)await operationsPanel();}catch(error){toast(error.message);}});
  await loadWindow();
 }catch(error){toast(error.message);}
}

// API-backed expert workflows remain explicit and reviewed.
document.addEventListener('click',event=>{if(event.target.closest('#expert-workflows'))expertWorkflows();});
// Links from the fleet overview open the server list on a distribution upgrade group (#3196).
document.addEventListener('click',event=>{const link=event.target.closest('[data-server-upgrade-filter]');if(link)Object.assign(serverListContext,directoryDefaults,{upgrade:link.dataset.serverUpgradeFilter});});
function expertWorkflows(){
 modal('Reviewed fleet workflows',`<form id="rollout-form"><label>Server IDs in rollout order (first is canary, one per line)<textarea name="hosts">${esc(hosts.map(h=>h.id).join('\n'))}</textarea></label><p class="help">${hosts.map(h=>esc(h.id+' = '+h.name)+PatchyUI.upgradeBadge(h)).join('<br>')}</p><label>Package names including architecture (one per line)<textarea name="packages" placeholder="openssl:amd64"></textarea></label><p class="help">Each server uses its current reviewed candidate. Later servers wait for successful patching and service-health checks on the preceding server. Maintenance windows apply. Review each server’s current reboot and rollback policy before submitting.</p><button class="primary">Queue staged rollout</button></form><h3>Advisory matching</h3><form id="advisory-form"><label>Server<select name="host">${hosts.map(h=>`<option value="${esc(h.id)}">${esc(PatchyUI.upgradeOption(h))}</option>`).join('')}</select></label><label>Installed package names (up to 100, one per line)<textarea name="packages"></textarea></label><p class="help">This sends selected source package names/versions and distro release to OSV. Unsupported derivatives are reported rather than assumed safe.</p><button>Query advisory IDs</button></form><div id="advisory-applicability" aria-live="polite"></div><details><summary>Raw advisory result</summary><pre id="advisory-result"></pre></details>`);
 const lines=value=>value.split('\n').map(x=>x.trim()).filter(Boolean);
 const rolloutForm=$('#rollout-form');
 const checkList=(field,items,min,max,label)=>{
  if(items.length<min||items.length>max)field.setCustomValidity(`Enter ${min} to ${max} ${label}s, one per line.`);
  else{
   const seen=new Set();
   const duplicate=field.value.split('\n').findIndex(line=>{
    const item=line.trim();
    if(!item)return false;
    if(seen.has(item))return true;
    seen.add(item);return false;
   });
   field.setCustomValidity(duplicate<0?'':`Duplicate ${label} on line ${duplicate+1}. Enter each ${label} only once.`);
  }
  return field.reportValidity();
 };
 rolloutForm.oninput=e=>e.target.setCustomValidity('');
 rolloutForm.onsubmit=async e=>{e.preventDefault();
 const {hosts,packages}=rolloutForm.elements,hostIds=lines(hosts.value),packageNames=lines(packages.value);
 if(!checkList(hosts,hostIds,2,50,'server ID')||!checkList(packages,packageNames,1,500,'package'))return;
 try{
 const [policyPairs,preflights]=await Promise.all([Promise.all(hostIds.map(async id=>[id,await api('/hosts/'+id+'/patch-policy')])),Promise.all(hostIds.map(id=>advisoryWithin(api('/hosts/'+id+'/patch-preflight'),PREFLIGHT_DEADLINE_MS)))]);const policies=Object.fromEntries(policyPairs);
 modal('Review staged rollout',`<p>Servers run in this order, with the first acting as canary. A failed or unreconciled server blocks later stages. If the previous server has required application probes, the next installation needs results received within five minutes. A long wait or changed probe configuration can stop the rollout.</p>${rolloutPreflightCount(preflights)}${hostIds.map((id,i)=>`<h3>${esc(hostName(id))}</h3>${recoverySummary(policies[id])}${preflightSummary(preflights[i],{alert:false})}`).join('')}<pre>${esc(packageNames.join('\n'))}</pre><button class="primary" id="confirm-rollout">Approve staged rollout</button>`);
 $('#confirm-rollout').onclick=async()=>{const confirmButton=$('#confirm-rollout');confirmButton.disabled=true;try{const result=await api('/operations/rollouts','POST',{hosts:hostIds,packages:packageNames,expected_recovery_policies:policies});$('#modal').close();toast('Rollout queued: '+result.jobs.length+' servers');}catch(error){confirmButton.disabled=false;toast(error.message);}};
 }catch(error){toast(error.message);}};
 $('#advisory-form').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);try{const result=await api('/operations/'+f.get('host')+'/advisories','POST',{packages:lines(f.get('packages'))});$('#advisory-applicability').innerHTML=advisoryApplicability(result);$('#advisory-result').textContent=JSON.stringify(result,null,2);}catch(error){toast(error.message);}};
}
(async()=>{try{if((await api('/sso')).enabled){const link=document.createElement('a');link.href='/auth/sso';link.textContent='Sign in with your organization';$('#login-form').append(link);}}catch{}})();
// Version applicability only: "affected" is not exploitation evidence and "uncertain" is never shown as safe.
// Advisory record dates are UTC calendar days; an unknown or invalid date renders nothing rather than a guess.
function advisoryDate(value){return typeof value==='number'&&Number.isFinite(value)&&value>0?new Date(value*1000).toISOString().slice(0,10):'';}
function advisoryApplicability(result){const labels={affected:'Affected',fixed:'Fixed',unaffected:'Not affected',uncertain:'Uncertain'},tone={affected:'high',fixed:'complete',unaffected:'low',uncertain:'pending'};const summary=result.summary||{};
 const facts=Object.keys(labels).map(k=>`<span><strong>${Number(summary[k])||0}</strong>${labels[k]}</span>`).join('');
 const packages=(result.results||[]).map(item=>{const rows=(item.applicability||[]).map(a=>{const status=labels[a.status]?a.status:'uncertain';return `<li><span class="badge ${tone[status]}">${labels[status]}</span> <strong>${esc(a.advisory_id||'Unknown advisory')}</strong>${(a.cve_ids||[]).length?' · '+esc(a.cve_ids.join(', ')):''}<div class="help">${esc(a.reason||'')}${a.fixed_version?' · Fixed in '+esc(a.fixed_version):''}${advisoryDate(a.published_at)?' · Published '+esc(advisoryDate(a.published_at)):''}</div></li>`;}).join('');
  return `<h4>${esc(item.binary||'')} <span class="help">source ${esc(item.package?.name||'')} ${esc(item.version||'')}</span></h4>${rows?`<ul class="advisory-applicability">${rows}</ul>`:'<p class="help">No matching advisory IDs.</p>'}`;}).join('');
 return `<div class="status-facts">${facts}</div><p class="help">${esc(result.coverage||'')}</p>${packages}`;}
async function advancedControls(){
 const revision=modalRevision;let notification;try{notification=await api('/operations/notifications');}catch(error){toast(error.message);return;}if(revision!==modalRevision)return;
 modal('Enterprise and recovery controls',`<h3>SSO account binding</h3><p class="help">Configure OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_CLIENT_SECRET in the deployment first. Bind the immutable provider subject to a pre-created account; email matching never grants access.</p><form id="sso-binding"><label>Provider subject<input name="subject" required></label><label>Existing username<input name="username" required></label><button>Bind identity</button></form><h3>SMTP alerts</h3><form id="smtp-form"><label>Mail server<input name="host" required></label><div class="form-grid"><label>Port<input name="port" type="number" value="587"></label><label>Encryption<select name="mode"><option value="starttls">STARTTLS</option><option value="tls">TLS</option></select></label></div><label>Sender<input name="sender" type="email" required></label><label>Recipients (comma separated)<input name="recipients" required></label><label>Username<input name="username"></label><label>Password<input name="password" type="password" autocomplete="new-password" placeholder="Leave blank to keep the existing password"></label><label class="check"><input name="clear_password" type="checkbox">Clear saved SMTP password</label><p class="help" id="smtp-secret-status"></p><label>Private CA PEM (optional)<textarea name="ca"></textarea></label><label class="check"><input name="enabled" type="checkbox">Enable SMTP delivery (replaces webhook delivery)</label><button>Save SMTP configuration</button></form><h3>Target controls</h3><label>Server<select id="advanced-host">${hosts.map(h=>`<option value="${esc(h.id)}">${esc(PatchyUI.upgradeOption(h))}</option>`).join('')}</select></label><div class="actions"><button id="rotate-key">Rotate SSH identity</button><button id="enable-ebpf">Enable eBPF</button><button id="disable-ebpf">Disable eBPF</button></div><p class="help">eBPF requires bpftrace/kernel support and relaxes the collector service sandbox to permit kernel tracing. Script/library hashes are sampled without exporting command-line arguments.</p><form id="recovery-policy"><label class="check"><input name="reboot" type="checkbox">Automatically reboot when required after approved patches</label><label class="check"><input name="rollback" type="checkbox">Automatically roll back failed patches using the validated root-owned adapter</label><p class="help">Install the adapter separately on the managed server at <code>/etc/mrpatchy/rollback</code>. The supplied adapter requires a tested, bootable Snapper/Btrfs root. Other layouts need a compatible site adapter. <a href="https://github.com/StealthCat/MrPatchy/blob/main/docs/ENTERPRISE_RECOVERY.md#automatic-reboot-and-rollback" target="_blank" rel="noopener noreferrer">Rollback adapter setup guide</a></p><p class="help">For automatic reboot only, leave rollback unchecked. Enabling reboot can interrupt services. Reboots must be observed and health verified before advancing a rollout.</p><p id="recovery-policy-error" class="error-text" role="alert"></p><button>Save recovery policy</button></form>`);
 const smtpForm=$('#smtp-form');
 if(notification.channel==='smtp'){for(const key of ['host','port','mode','sender','username','ca'])smtpForm.elements[key].value=notification[key]??'';smtpForm.elements.recipients.value=(notification.recipients||[]).join(', ');smtpForm.elements.enabled.checked=!!notification.enabled;$('#smtp-secret-status').textContent=notification.password_configured?'A password is configured. It is never returned to the browser.':'No SMTP password is configured.';}
 $('#sso-binding').onsubmit=async e=>{e.preventDefault();try{await api('/operations/sso-binding','PUT',Object.fromEntries(new FormData(e.target)));toast('SSO identity bound');}catch(error){toast(error.message);}};
 $('#smtp-form').onsubmit=async e=>{e.preventDefault();const f=new FormData(e.target);try{await api('/operations/smtp','PUT',{host:f.get('host'),port:+f.get('port'),mode:f.get('mode'),sender:f.get('sender'),recipients:f.get('recipients').split(',').map(x=>x.trim()),username:f.get('username'),password:f.get('password'),clear_password:f.has('clear_password'),ca:f.get('ca'),enabled:f.has('enabled')});toast('SMTP settings saved');}catch(error){toast(error.message);}};
 $('#rotate-key').onclick=async event=>{const rotate=event.currentTarget,id=$('#advanced-host').value;rotate.disabled=true;try{await api('/hosts/'+id+'/actions/rotate-key','POST');toast('Rotation queued. Follow Activity for verification.');}catch(error){toast(error.message);}finally{rotate.disabled=false;}};
 for(const [name,enabled] of [['enable-ebpf',true],['disable-ebpf',false]])$('#'+name).onclick=async()=>{const id=$('#advanced-host').value;try{await api('/operations/'+id+'/observability','PUT',{ebpf:enabled});toast('Collector configuration updated');}catch(error){toast(error.message);}};
 const recoveryForm=$('#recovery-policy'),recoveryHost=$('#advanced-host');
 const recoveryError=$('#recovery-policy-error'),recoverySave=recoveryForm.querySelector('button');
 let policyRequest=0;
 const currentPolicyRequest=request=>request===policyRequest&&recoveryForm.isConnected;
 const loadRecoveryPolicy=async()=>{
  const request=++policyRequest,id=recoveryHost.value;
  recoveryError.textContent='';
  recoveryForm.querySelectorAll('input,button').forEach(control=>control.disabled=true);
  if(!id)return;
  try{
   const policy=await api('/hosts/'+id+'/patch-policy');
   if(!currentPolicyRequest(request))return;
   for(const name of ['reboot','rollback'])recoveryForm.elements[name].checked=policy[name];
   recoveryForm.querySelectorAll('input,button').forEach(control=>control.disabled=false);
  }catch(error){if(currentPolicyRequest(request))recoveryError.textContent=error.message;}
 };
 recoveryHost.onchange=loadRecoveryPolicy;
 recoveryForm.onsubmit=async event=>{
  event.preventDefault();
  if(recoverySave.disabled)return;
  const request=policyRequest,id=recoveryHost.value;
  const form=new FormData(recoveryForm);
  recoveryError.textContent='';
  recoverySave.disabled=true;
  try{
   await api('/operations/'+id+'/recovery','PUT',{reboot:form.has('reboot'),rollback:form.has('rollback')});
   if(currentPolicyRequest(request))toast('Recovery policy saved');
  }catch(error){
   if(currentPolicyRequest(request))recoveryError.textContent=error.message;
  }finally{
   if(currentPolicyRequest(request))recoverySave.disabled=false;
  }
 };
 await loadRecoveryPolicy();
}


// Resolve conflicts in the original dialog. No timer can approve or retry a plan.
async function showReleaseBlockers(id,anchor,originalError,notice=''){
 const view=modalRevision,body=$('#modal-body');
 const current=()=>view===modalRevision&&anchor.isConnected&&$('#modal').open;
 if(!current())return;
 const panel=document.createElement('section');
 panel.className='card release-blockers';
 panel.setAttribute('aria-label','Blocking operations');
 panel.innerHTML='<p role="status">Checking pending operations…</p>';
 body.querySelector('.release-blockers')?.remove();
 body.prepend(panel);
 const active=()=>current()&&panel.isConnected;
 const refresh=message=>showReleaseBlockers(id,anchor,'',message);
 const url=`/hosts/${encodeURIComponent(id)}/release-blockers`;
 let result;
 try{result=await api(url);}catch(error){
  if(active()){
   if(originalError||notice)panel.textContent=(notice||originalError)+' '+error.message;
   else panel.remove();
  }
  return;
 }
 if(!active())return;
 const jobs=result.jobs||[],queued=jobs.filter(j=>j.state==='queued');
 if(!jobs.length&&!notice){panel.remove();if(originalError)toast(originalError);return;}
 const label=j=>j.action.replaceAll('-',' ')+' · '+j.id.slice(0,8);
 const status=j=>j.state==='running'?'In progress. Wait for completion.':
  j.ai_wait==='workspace_paused'?'AI is paused across the workspace.':
  j.ai_wait==='server_ai_off'?'Server AI is off in Usage limits. This job cannot start.':
  j.ai_wait==='server_paused'?'AI is paused on this server.':
  j.next_at?'Eligible after '+date(j.next_at):j.priority?'Prioritized for the next eligible worker.':'Queued';
 const row=(j,i)=>`<li><div><strong>${esc(label(j))}</strong> ${badge(j.state)}
  <p class="help">${esc(date(j.created))} · ${esc(status(j))}</p></div>
  ${j.state==='queued'&&!result.busy?`<div class="actions">${j.can_prioritize?`<button type="button" data-prioritize="${i}">Run next</button>`:''}
  <button type="button" data-clear="${i}">Clear</button></div>`:''}</li>`;
 panel.innerHTML=`<div class="toolbar"><h3>${jobs.length?'Pending operations':'No pending operations'}</h3>
  <button type="button" data-refresh>Refresh queue</button></div>
  <p role="status">${esc(notice||originalError)}</p>
  ${jobs.length?`<p class="help">${result.busy?'An operation holds the server lock. Refresh after it finishes to manage queued work.':'Run next gives a queued operation priority. Maintenance windows, freezes, dependencies and AI limits still apply. Clear cancels pending work and any linked plan.'}</p>
  ${jobs.some(j=>j.ai_wait==='server_ai_off')?'<p><a href="#settings/ai/limits" data-ai-link>Review server AI under Usage limits →</a> Enabling it can start other queued AI work.</p>':''}
  <ul>${jobs.map(row).join('')}</ul>
  ${result.more?'<p>Showing the first 100 operations. Refresh after clearing.</p>':''}
  ${queued.length>1&&!result.more&&!result.busy?`<button type="button" data-clear-all>Clear all queued (${queued.length})</button>`:''}`:
  '<p>Retry the original action below. If it is still blocked, check the server requirements.</p>'}
  <div data-confirm></div>`;
 panel.scrollIntoView({block:'nearest'});
 const aiLink=panel.querySelector('[data-ai-link]');
 if(aiLink)aiLink.onclick=()=>$('#close-modal').click();
 panel.querySelector('[data-refresh]').onclick=()=>refresh('Queue refreshed.');
 function confirmAction(items,run){
  const box=panel.querySelector('[data-confirm]');
  const description=run?'Prioritize this operation for the next eligible worker?':
   'Cancel the listed operations? Linked plans will need to be prepared again. Running operations will be left alone.';
  box.innerHTML=`<div class="notice"><strong>${esc(hostName(id))}</strong><p>${description}</p>
   <p>${items.map(j=>esc(label(j))).join(', ')}</p><div class="actions">
   <button type="button" data-back>Back</button><button type="button" class="primary" data-commit>${run?'Confirm run next':'Confirm cancellation'}</button></div></div>`;
  box.querySelector('[data-back]').onclick=()=>box.replaceChildren();
  box.querySelector('[data-back]').focus();
  box.querySelector('[data-commit]').onclick=async()=>{
   if(!active())return;
   panel.querySelectorAll('button').forEach(b=>b.disabled=true);
   const locked=[...body.querySelectorAll('button:enabled')];
   locked.forEach(b=>b.disabled=true);
   let done=0,message='';
   try{
    for(const job of items){
     if(!active())return;
     const key=encodeURIComponent(job.id);
     await api(run?`${url}/${key}/run-next`:`/operations/jobs/${key}/cancel`,'POST');
     done++;
    }
    message=run?'Priority requested. Refresh to check completion.':`Cancelled ${done} queued operation${done===1?'':'s'}.`;
   }catch(error){message=(done?`Cancelled ${done}. `:'')+error.message;}
   finally{if(active())locked.forEach(b=>b.disabled=false);}
   if(!active())return;
   if(!run&&done&&$('#build-release'))return releasePanel(id,message);
   await refresh(message);
  };
 }
 panel.querySelectorAll('[data-clear]').forEach(b=>b.onclick=()=>confirmAction([jobs[Number(b.dataset.clear)]],false));
 panel.querySelectorAll('[data-prioritize]').forEach(b=>b.onclick=()=>confirmAction([jobs[Number(b.dataset.prioritize)]],true));
 const all=panel.querySelector('[data-clear-all]');
 if(all)all.onclick=()=>confirmAction(queued,false);
}

async function releasePanel(id,queueNotice=''){
 const request=++releaseRequest,revision=modalRevision;
 try{
  const rows=await api(`/hosts/${id}/releases`);
  if(request!==releaseRequest||revision!==modalRevision)return;
  modal(hostName(id)+' · Distribution upgrades',`<p>Review the migration method and blockers before deciding whether to upgrade. Native RPM and image migrations delegate package and configuration changes to the migration tool.</p><div class="notice">For APT migrations, planning sends eligible configuration text and authenticated vendor defaults to the configured OpenAI API. For packages that need a replacement it also sends their names, versions and service unit names. Potential secrets are blocked, but detection is heuristic. Use this only for hosts whose configuration may be processed by your API provider. No system upgrade runs during planning.</div><p class="help">GO authorizes package additions/removals, the displayed edits, service interruptions, reboot and one snapshot rollback. A tested release-capable recovery adapter is required. Unsupported migrations appear as blockers.</p><button class="primary" id="build-release">Prepare upgrade plan</button><h3>Saved plans</h3>${rows.map(r=>`<p>${badge(r.state)} ${date(r.created)} <button class="open-release" data-id="${r.id}">Review plan</button></p>`).join('')||'<p class="help">No release plans yet.</p>'}`);
  document.querySelectorAll('.open-release').forEach(b=>b.onclick=()=>reviewRelease(id,b.dataset.id));
  const build=$('#build-release');
  if(queueNotice||rows.some(r=>r.state==='planning')){
   build.disabled=true;
   await showReleaseBlockers(id,build,'',queueNotice);
   build.disabled=false;
  }
  build.onclick=async()=>{
   build.disabled=true;
   try{
    const r=await api(`/hosts/${id}/releases`,'POST',{});
    if(build.isConnected&&$('#modal').open)await reviewRelease(id,r.plan_id);
   }catch(error){
    if(!build.isConnected||!$('#modal').open)return;
    if(error.status===409)await showReleaseBlockers(id,build,error.message);
    else toast(error.message);
   }finally{build.disabled=false;}
  };
 }catch(error){toast(error.message);}
}
// Reviewed steps that run on the installed release before the transition (#3197). They are part of the
// plan digest and of the single GO; an unknown step is shown as such and never hidden.
function releasePrerequisites(plan,target){
 const steps=Array.isArray(plan.prerequisites)?plan.prerequisites:[];
 if(!steps.length)return '';
 const current=`${esc(target.distribution||'the installed release')} ${esc(target.from_version||'')}`.trim();
 const item=step=>{
  if(step?.step==='updates'){
   const rows=Array.isArray(step.packages)?step.packages:[];
   return `<li><strong>Install ${rows.length} pending update${rows.length===1?'':'s'} on ${current}</strong><p class="help">Exactly these versions are installed; nothing is removed. The upgrade does not start with updates pending.</p><details><summary>Pending updates · ${rows.length} package${rows.length===1?'':'s'}</summary><div class="table-wrap"><table><thead><tr><th>Package</th><th>Version</th></tr></thead><tbody>${rows.map(x=>`<tr><td>${esc(x.package)}</td><td>${esc(x.version)}</td></tr>`).join('')}</tbody></table></div></details></li>`;
  }
  if(step?.step==='reboot')return `<li><strong>Reboot onto ${current}</strong><p class="help">The upgrade continues only after the server returns on a new boot with healthy services and no reboot still pending.</p></li>`;
  return `<li><strong>Unrecognised step</strong><p class="help">${esc(String(step?.step??''))}</p></li>`;
 };
 return `<section class="release-prerequisites" data-release-prerequisites="${steps.length}"><h3>Before the upgrade</h3><p class="help">Pending work on the installed release is part of this plan. The recovery snapshot is taken before the first step, so the one rollback restores the server as it is now.</p><ol>${steps.map(item).join('')}</ol></section>`;
}
// What the upgrade does with every installed package and running service (#3200). All values are escaped.
const RELEASE_OUTCOMES={upgrade:'Upgraded',unchanged:'Unchanged',remove:'Removed',unavailable:'Not provided by the new release',held:'Kept at the installed version',unpackaged:'Not from a package',unknown:'Not reported'};
function releaseCoverage(p){
 const c=p.coverage;if(!c)return '';
 const n=c.packages||{},count=v=>Number(v||0).toLocaleString(),outcome=x=>esc(RELEASE_OUTCOMES[x]||x);
 const additions=p.additions||[],attention=c.attention||[],services=c.services||[];
 const after=x=>x.after&&x.after===x.unit?'Expected running':x.after?'Expected as '+esc(x.after):x.outcome==='remove'?(x.successor?'Not checked after the reboot':'Ends with its package'):'Expected running';
 return `<h3>Coverage</h3><p id="release-coverage-summary">All ${count(n.installed)} installed packages are accounted for: ${count(n.upgrade)} upgraded, ${count(n.unchanged)} unchanged, ${count(n.remove)} removed and ${count(n.unavailable)} not provided by the new release${n.held?`, with ${count(n.held)} kept at the installed version`:''}. The plan installs ${count(n.new)} new packages.</p>${additions.length?`<h4>Replacement packages added by this plan</h4><div class="table-wrap"><table id="release-additions"><thead><tr><th>Replacement</th><th>Version</th><th>Replaces</th><th>Why</th></tr></thead><tbody>${additions.map(x=>`<tr><td>${esc(x.package)}</td><td>${esc(x.version)}</td><td>${esc((x.replaces||[]).join(', '))}</td><td>${esc(x.reason)}</td></tr>`).join('')}</tbody></table></div>`:''}<details id="release-attention"${attention.some(x=>!x.successor)?' open':''}><summary>Packages removed or no longer provided · ${attention.length}</summary>${attention.length?`<div class="table-wrap"><table><thead><tr><th>Package</th><th>Installed</th><th>Outcome</th><th>Services</th><th>Replacement</th><th>Note</th></tr></thead><tbody>${attention.map(x=>`<tr><td>${esc(x.package)}</td><td>${esc(x.installed)}</td><td>${outcome(x.outcome)}</td><td>${esc((x.services||[]).join(', '))}</td><td>${x.successor?esc(x.successor):'<strong>None</strong>'}</td><td>${esc(x.note)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">Every package that was installed on purpose or runs a service is upgraded or unchanged.</p>'}</details><details id="release-services"><summary>Running services · ${services.length}</summary><div class="table-wrap"><table><thead><tr><th>Service</th><th>Package</th><th>Outcome</th><th>After the upgrade</th></tr></thead><tbody>${services.map(x=>`<tr><td>${esc(x.unit)}</td><td>${esc(x.package||'—')}</td><td>${outcome(x.outcome)}${x.successor?' · replaced by '+esc(x.successor):''}</td><td>${after(x)}</td></tr>`).join('')}</tbody></table></div></details>`;
}
async function updateReleaseProgress(r,view){
 if(!r.job_id)return;
 const job=await api('/jobs/'+r.job_id),panel=$('#release-progress');
 if(view===modalRevision&&panel&&panel.isConnected)panel.textContent=job.state+(job.output?'\n'+job.output:'');
}
async function reviewRelease(id,planId,poll){
 const request=++releaseRequest,revision=modalRevision;
 try{
  const r=await api(`/hosts/${id}/releases/${planId}`),p=r.plan||{},t=p.target||{},pending=['planning','approved','running'].includes(r.state);
  if(request!==releaseRequest||revision!==modalRevision)return;
  // Background polls update only the state badge and progress while the plan state is unchanged,
  // so open diffs, scroll position and dialog messages survive. A state change rebuilds the dialog
  // and restores which <details> were open.
  if(poll&&poll.view===modalRevision&&poll.state===r.state&&$('#release-progress')?.isConnected&&$('#modal').open){
   const badgeNode=$('#modal-body .toolbar .badge');if(badgeNode)badgeNode.outerHTML=badge(r.state);
   await updateReleaseProgress(r,poll.view);
   if(pending)setTimeout(()=>{if(poll.view===modalRevision&&$('#modal').open)reviewRelease(id,planId,poll);},5000);
   return;
  }
  // The go/no-go decision gets the same advisory resource/clock preflight as patch review (#2511, #342).
  // It is bounded, never blocks GO and is skipped for planning, approved, running and finished plans.
  const decision=['ready','blocked'].includes(r.state);
  const preflight=decision?await advisoryWithin(api(`/hosts/${id}/patch-preflight`),PREFLIGHT_DEADLINE_MS):null;
  if(request!==releaseRequest||revision!==modalRevision)return;
  const openDetails=poll?[...document.querySelectorAll('#modal-body details')].map(x=>x.open):[];
  modal('Release upgrade · '+hostName(id),`<div class="toolbar">${badge(r.state)}<button id="refresh-release">Refresh progress</button></div><h3>${esc(t.distribution||'Preparing inventory')} ${esc(t.from_version||'')} → ${esc(t.version||'next supported release')}</h3>${r.error?`<div class="notice">${esc(r.error)}</div>`:''}${pending?'<p class="help">Progress is durable. You can close this window and return from this server’s saved plans.</p>':''}${p.expires?`<p class="help">Approval expires ${date(p.expires)}. Inventory/configuration drift requires a new plan.</p>`:''}${(p.blockers||[]).length?`<div class="notice"><strong>Cannot proceed</strong><ul>${p.blockers.map(x=>`<li>${esc(x)}</li>`).join('')}</ul></div>`:''}${(p.warnings||[]).map(x=>`<p class="help">${esc(x)}</p>`).join('')}${releasePrerequisites(p,t)}${t.executor?`<h3>Migration method</h3><p>${esc(t.executor)} · ${esc(p.package_manager)} · ${esc((p.services||[]).length)} services to verify</p>${t.artifact?`<p>Artifact SHA-256 <code>${esc(t.artifact)}</code></p>`:''}`:`<details><summary>Package transaction · ${(p.transaction||[]).length} changes</summary><div class="table-wrap"><table><thead><tr><th>Action</th><th>Package</th><th>Version</th></tr></thead><tbody>${(p.transaction||[]).map(x=>`<tr><td>${esc(x.action)}</td><td>${esc(x.package)}</td><td>${esc(x.version)}</td></tr>`).join('')}</tbody></table></div></details>${releaseCoverage(p)}<h3>Configuration migration</h3>${(p.reviews||[]).map(x=>`<p><strong>${esc(x.path)}</strong><br>${esc(x.reason)}</p>`).join('')}${(p.edits||[]).map(x=>`<details class="source"><summary>${esc(x.path)}${x.migrated_from?' · carried over from '+esc(x.migrated_from):''}</summary><pre>${esc(x.diff)}</pre></details>`).join('')}<details class="source"><summary>Repository configuration</summary>${Object.entries(p.sources||{}).map(([path,content])=>`<h3>${esc(path)}</h3><pre>${esc(content)}</pre>`).join('')}</details>`}${decision?`${preflightSummary(preflight)}<div class="notice">${esc(p.authorization)}</div><div class="actions"><button id="decline-release">No-go · Keep current release</button><button class="primary" id="approve-release" ${r.state!=='ready'?'disabled':''}>GO · Execute approved plan</button></div>`:''}<pre id="release-progress"></pre>`);
  if(poll)document.querySelectorAll('#modal-body details').forEach((x,i)=>{if(openDetails[i])x.open=true;});
  const panel=$('#release-progress'),view=modalRevision;
  const current=()=>panel.isConnected&&$('#modal').open&&view===modalRevision;
  $('#refresh-release').onclick=()=>reviewRelease(id,planId);
  // Bind to this view before awaiting progress. A slow job response must never
  // attach an older plan's approval to a newly opened dialog.
  const controls=['#approve-release','#decline-release'].map(selector=>$(selector)).filter(Boolean);
  for(const [selector,decision] of [['#approve-release','go'],['#decline-release','no-go']]){
   const control=$(selector);if(!control)continue;
   control.onclick=async()=>{if(!current())return;controls.forEach(x=>x.disabled=true);try{await api(`/hosts/${id}/releases/${planId}/decision`,'POST',{decision,digest:r.digest});if(current())await reviewRelease(id,planId);}catch(error){
    if(!current())return;
    if(error.status===409&&decision==='go')await showReleaseBlockers(id,panel,error.message);
    else toast(error.message);
    if(current())controls.forEach(x=>x.disabled=x.id==='approve-release'&&r.state!=='ready');
   }};
  }
  await updateReleaseProgress(r,view);
  if(pending)setTimeout(()=>{if(current())reviewRelease(id,planId,{view,state:r.state});},5000);
 }catch(error){toast(error.message);}
}

// Keyboard shortcut to the current workspace heading; route stays unchanged.
const navigationToggle = $('#expand-navigation');
const workspaceNav = $('#workspace-navigation');
function expandNavigation(expanded) {
 navigationToggle.setAttribute('aria-expanded', String(expanded));
 navigationToggle.textContent = expanded ? 'Close sections' : 'All sections';
 workspaceNav.classList.toggle('expanded', expanded);
}
navigationToggle.onclick = () => expandNavigation(navigationToggle.getAttribute('aria-expanded') !== 'true');
workspaceNav.addEventListener('click', event => { if (event.target.closest('a')) expandNavigation(false); });
workspaceNav.addEventListener('keydown', event => {
 if (event.key === 'Escape' && navigationToggle.getAttribute('aria-expanded') === 'true') {
  expandNavigation(false);
  navigationToggle.focus();
 }
});
$('.skip-link').onclick=event=>{event.preventDefault();const target=$('#shell').classList.contains('hidden')?$('#login-form [name=username]'):($('#page-title')||$('#content'));target?.focus();target?.scrollIntoView({block:'start'});};
