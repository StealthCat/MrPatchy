'use strict';
let scheduleDate=new Date(),scheduleView=(typeof matchMedia==='function'&&matchMedia('(max-width:700px)').matches)?'day':'month',scheduleHostPolicies={};
const localDay=value=>{const d=new Date(value);return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,'0')}-${String(d.getDate()).padStart(2,'0')}`;};
const clock=value=>new Date(value*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit'});
const scheduleDescription=p=>`${p.frequency==='weekly'?p.days.map(day=>['Mon','Tue','Wed','Thu','Fri','Sat','Sun'][day]).join(', '):p.frequency==='monthly'?'Day '+p.month_day+' each month':'Every day'} · ${String(Math.floor(p.minute/60)).padStart(2,'0')}:${String(p.minute%60).padStart(2,'0')} ${p.timezone}`;
// Recorded schedule diagnostics are read-only; opening them never retries a patch.
function scheduleResultLink(run){
 const operation=run.job_id||run.refresh_id;
 return operation?`<a href="${serverLink(run.host_id,'patching/jobs/'+encodeURIComponent(operation))}">Open ${run.job_id?'patch':'repository check'} operation →</a>`:'';
}
function scheduleReasons(event){
 const reasons=(event.reasons||[]).map(r=>`<p class="schedule-reason"><strong>${esc(r.state)}${r.count>1?' ('+r.count+' runs)':''}:</strong> ${esc(r.detail)}</p>`).join('');
 const recorded=Object.values(event.states||{}).some(n=>n>0);
 return reasons+(recorded?`<button type="button" class="quiet" data-schedule-results="${esc(event.id)}">View server results</button>`:'');
}
function bindScheduleResults(root,hostId=''){
 root.querySelectorAll('[data-schedule-results]').forEach(button=>button.onclick=()=>scheduledResults(button.dataset.scheduleResults,hostId));
}
async function scheduledResults(eventId,hostId=''){
 modal('Scheduled patch results','<div id="schedule-results"><p role="status">Loading recorded results…</p></div>');
 const root=$('#schedule-results'),revision=modalRevision,pager=panelPager(()=>root.isConnected&&revision===modalRevision);
 const load=async(offset,focus)=>{
  const turn=pager.begin();root.innerHTML='<p role="status">Loading recorded results…</p>';
  try{
   const data=await api('/schedules/results?event_id='+encodeURIComponent(eventId)+'&offset='+offset+(hostId?'&host_id='+encodeURIComponent(hostId):''));
   if(!pager.live(turn))return;
   root.innerHTML='<p class="help">Recorded outcomes explain why work stopped. Viewing results does not retry or approve any operation. Operation links show the full retained output.</p>'+data.items.map(run=>`<article class="source"><h3>${esc(hostName(run.host_id))} ${badge(run.state)}</h3><p class="schedule-reason">${esc(run.detail||'No additional diagnostic was recorded.')}</p>${scheduleResultLink(run)}</article>`).join('')+(!data.items.length?'<p>No recorded results for this window and server scope.</p>':'')+`<div class="actions"><button type="button" data-results-prev ${offset===0?'disabled':''}>Previous</button><span role="status">${data.items.length?'Results '+(offset+1)+'–'+(offset+data.items.length):'No results'}</span><button type="button" data-results-next ${!data.has_more?'disabled':''}>Next</button></div>`;
   root.querySelector('[data-results-prev]').onclick=()=>load(Math.max(0,offset-data.limit),'prev');
   root.querySelector('[data-results-next]').onclick=()=>load(offset+data.limit,'next');
   if(focus){let button=root.querySelector('[data-results-'+focus+']');if(button.disabled)button=root.querySelector('[data-results-'+(focus==='next'?'prev':'next')+']');button.focus();}
  }catch(error){if(pager.live(turn)){root.innerHTML=PatchyUI.error('Unable to load scheduled results',esc(error.message))+'<button type="button" data-results-retry>Retry loading results</button>';root.querySelector('[data-results-retry]').onclick=()=>load(offset);}}
 };
 await load(0);
}
function scheduleSettingsAlert(data){
 const affected=data.schedules.filter(p=>data.settings_conflicts?.[p.id]?.length);
 if(!affected.length)return '';
 return `<section class="card schedule-conflicts" role="alert" aria-labelledby="schedule-conflicts-title">
 <h2 id="schedule-conflicts-title">Server settings conflict with patch schedules</h2>
 ${affected.map(p=>`<h3>${esc(p.name)}</h3><ul>${data.settings_conflicts[p.id].map(item=>`
 <li><a class="mint" href="${serverLink(item.host_id,'maintenance')}">${esc(item.name)}</a> — ${esc(item.reason)}</li>`).join('')}</ul>`).join('')}
 <p class="help">Select a server to review its maintenance settings, or edit the schedule below.</p></section>`;
}
async function schedules(revision=renderRevision){
 const data=await api('/schedules');if(!currentView(revision,'schedules'))return;
 scheduleHostPolicies=data.host_policies||{};
 const enabled=data.schedules.filter(p=>p.enabled),urgent=enabled.filter(p=>p.high.enabled||p.critical.enabled);
 $('#content').innerHTML=heading('Patch schedules','Manage recurring patch windows and out-of-cycle updates.','<button class="primary" id="new-schedule">+ Create schedule</button>')+`
 ${scheduleSettingsAlert(data)}
 <div class="schedule-stats"><div class="card"><span class="eyebrow">RECURRING SCHEDULES</span><strong>${enabled.length}</strong><span class="help">enabled · ${data.schedules.length-enabled.length} paused</span></div><div class="card"><span class="eyebrow">OUT-OF-CYCLE POLICIES</span><strong>${urgent.length}</strong><span class="help">schedules watching high / critical updates</span></div><div class="card"><span class="eyebrow">INSTALLATION POLICY</span><p class="help">Only explicitly enabled schedules install updates. Healthy targets, verified repositories, package holds and recovery checks still apply.</p></div></div>
 <section class="card"><div class="toolbar"><div><h2 id="calendar-title">Patch calendar</h2><span class="help">Display timezone: ${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)} · windows show allowed start times, not predicted duration</span></div><label>View<select id="calendar-view"><option value="month">Month calendar</option><option value="day">Day · hourly</option></select></label></div><div class="toolbar"><div class="actions"><button id="calendar-prev" aria-label="Previous period">←</button><button id="calendar-today">Today</button><button id="calendar-next" aria-label="Next period">→</button></div><label>Date<input id="calendar-date" type="date" value="${localDay(scheduleDate)}"></label></div><div id="patch-calendar" aria-live="polite"></div><p class="help">Mint: regular patching · amber: high priority · red: critical. Select a day for its hourly view. Out-of-cycle events appear after eligible updates are detected.</p></section>
 <section class="card" id="patch-readiness">Loading readiness…</section>
 <section class="card" id="change-freezes"></section>
 <section class="card" id="annual-holidays"></section>
 <section class="card" id="package-deferrals"></section>
 <section class="card"><h2>Your schedules</h2>${data.schedules.length?`<div class="schedule-list">${data.schedules.map(p=>`<article class="schedule-item"><div><h3>${esc(p.name)} ${badge(p.enabled?'enabled':'paused')}</h3><p>${esc(scheduleDescription(p))}</p><p class="help">${p.all_hosts?'All configured servers, including future enrollments':p.host_ids.length+' selected servers'} · ${p.window_minutes} minute start window · ${esc(p.priorities.join(', '))}</p><p class="help">${['critical','high'].map(level=>`${level}: ${p[level].enabled?'after '+p[level].after_minutes+' min'+(p[level].bypass_window?' · bypasses maintenance windows':' · respects maintenance windows'):'off'}`).map(esc).join('<br>')}</p></div><div class="actions"><button data-gates="${p.id}">Check eligibility</button><button data-edit-schedule="${p.id}">Edit</button>${p.enabled?`<button data-pause-schedule="${p.id}">Pause</button>`:''}<button data-delete-schedule="${p.id}">Delete</button></div></article>`).join('')}</div>`:empty('A predictable patching rhythm','Create a schedule for all servers or a selected group. Automatic installation stays off until you approve it.')}</section>
 <section class="card"><div class="card-head"><h2>Recent scheduled runs</h2><a href="#activity" class="mint">Full job output ↗</a></div>${data.runs.length?`<div class="table-wrap"><table><thead><tr><th>Start</th><th>Server</th><th>Trigger</th><th>State</th><th>Details</th></tr></thead><tbody>${data.runs.map(r=>`<tr><td>${date(r.due)}</td><td>${esc(hostName(r.host_id))}</td><td>${badge(r.trigger)}</td><td>${badge(r.state)}</td><td><p class="schedule-reason">${esc(r.detail)}</p>${scheduleResultLink(r)}</td></tr>`).join('')}</tbody></table></div>`:empty('No scheduled runs yet','Future recurring windows appear above. Run history records queued, skipped, failed and completed work.')}</section>`;
 patchReadiness($('#patch-readiness'));
 AdminTools.changeFreezes($('#change-freezes'));
 AdminTools.packageDeferrals($('#package-deferrals'));
 $('#new-schedule').onclick=()=>scheduleEditor();
 document.querySelectorAll('[data-gates]').forEach(b=>b.onclick=()=>scheduleGates(data.schedules.find(p=>p.id===b.dataset.gates)));
 document.querySelectorAll('[data-edit-schedule]').forEach(b=>b.onclick=()=>scheduleEditor(data.schedules.find(p=>p.id===b.dataset.editSchedule)));
 document.querySelectorAll('[data-pause-schedule]').forEach(b=>b.onclick=async()=>{b.disabled=true;try{const p=data.schedules.find(p=>p.id===b.dataset.pauseSchedule);await api('/schedules/'+p.id,'PUT',{...p,enabled:false,approved:false});await schedules(revision);toast('Schedule paused; queued work cancelled. Running patches may finish.');}catch(e){toast(e.message);b.disabled=false;}});
 document.querySelectorAll('[data-delete-schedule]').forEach(b=>b.onclick=()=>{const p=data.schedules.find(p=>p.id===b.dataset.deleteSchedule);modal('Delete schedule',`<p>Delete <strong>${esc(p.name)}</strong> and cancel its queued work? Running patches may finish. Run history stays available.</p><button class="primary" id="confirm-delete-schedule">Delete schedule</button>`);const request=modalRequest();$('#confirm-delete-schedule').onclick=async event=>{const button=event.currentTarget;if(button.disabled)return;button.disabled=true;try{await api('/schedules/'+p.id,'DELETE',{revision:p.revision});request.close('Schedule deleted');if(request.sameSession()&&currentView(revision,'schedules'))await schedules(revision);}catch(error){request.error(error);if(request.active())button.disabled=false;}};});
 const calendar=$('#patch-calendar'),view=$('#calendar-view'),picker=$('#calendar-date');view.value=scheduleView;let ticket=0;
 const load=async()=>{
  const request=++ticket;calendar.innerHTML='<p role="status">Loading calendar…</p>';
  const start=new Date(scheduleDate.getFullYear(),scheduleDate.getMonth(),scheduleView==='month'?1:scheduleDate.getDate());
  const end=new Date(start);if(scheduleView==='month'){start.setDate(start.getDate()-((start.getDay()+6)%7));end.setMonth(end.getMonth()+1);end.setDate(end.getDate()+((8-end.getDay())%7));}else end.setDate(end.getDate()+1);
  try{
   const {events}=await api(`/schedules/calendar?start=${start.getTime()/1000}&end=${end.getTime()/1000}`);
   if(request!==ticket||!calendar.isConnected||!currentView(revision,'schedules'))return;
   $('#calendar-title').textContent=scheduleDate.toLocaleDateString([],{month:'long',year:'numeric',...(scheduleView==='day'?{day:'numeric'}:{})});
   const eventCard=e=>`<div class="calendar-event ${esc(e.trigger)}"><strong>${clock(e.start)} · ${esc(e.title)}</strong><small>${e.trigger==='regular'?e.servers+' servers':esc(hostName(e.host_id))+' · '+e.trigger} · start by ${clock(e.end)}</small><small>${Object.entries(e.states).map(([state,n])=>esc(state)+': '+n).join(' · ')||'Planned'}${e.timezone?' · '+esc(e.timezone):''}</small>${scheduleReasons(e)}</div>`;
   if(scheduleView==='month'){
    // Rows remain Monday–Sunday weeks; columns are displayed Sat, Mon–Fri, Sun (#1540).
    const order=[5,0,1,2,3,4,6],names=['Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'];
    let html='<div class="calendar-month">'+order.map(i=>`<div class="calendar-weekday">${names[i].slice(0,3)}</div>`).join(''),week=[];
    for(let day=new Date(start);day<end;day.setDate(day.getDate()+1)){
     const key=localDay(day),items=events.filter(e=>localDay(e.start*1000)===key),name=names[(day.getDay()+6)%7];
     week.push(`<div class="calendar-cell ${day.getMonth()!==scheduleDate.getMonth()?'outside':''} ${key===localDay(new Date())?'today':''}" data-weekday="${name}"><button class="calendar-day" data-day="${key}" aria-label="Hourly schedule for ${name} ${key}">${day.getDate()}</button>${items.slice(0,3).map(eventCard).join('')}${items.length>3?`<button class="quiet" data-day="${key}" aria-label="${items.length-3} more on ${name} ${key}">+${items.length-3} more</button>`:''}</div>`);
     if(week.length===7){html+=order.map(i=>week[i]).join('');week=[];}
    }
    calendar.innerHTML=html+week.join('')+'</div>';
    calendar.querySelectorAll('[data-day]').forEach(b=>b.onclick=()=>{scheduleDate=new Date(b.dataset.day+'T12:00:00');scheduleView='day';view.value='day';picker.value=b.dataset.day;load();});
   }else{
    // Real elapsed hours preserve both repeated fall-back hours and omit spring-forward gaps.
    let html='<div class="calendar-hours">';
    for(let hour=start.getTime()/1000;hour<end.getTime()/1000;hour+=3600){
     const items=events.filter(e=>e.start<hour+3600&&e.end>hour);
     html+=`<div class="calendar-hour"><time>${new Date(hour*1000).toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',timeZoneName:'short'})}</time><div>${items.map(eventCard).join('')||'<span class="help">—</span>'}</div></div>`;
    }
    calendar.innerHTML=html+'</div>';
   }
   bindScheduleResults(calendar);
  }catch(e){if(request===ticket&&calendar.isConnected){calendar.innerHTML=PatchyUI.error('Unable to load calendar',esc(e.message));toast(e.message);}}
 };
 view.onchange=()=>{scheduleView=view.value;load();};picker.onchange=()=>{if(picker.value){scheduleDate=new Date(picker.value+'T12:00:00');load();}};
 for(const [id,direction] of [['calendar-prev',-1],['calendar-next',1]])$('#'+id).onclick=()=>{if(scheduleView==='month'){scheduleDate.setDate(1);scheduleDate.setMonth(scheduleDate.getMonth()+direction);}else scheduleDate.setDate(scheduleDate.getDate()+direction);picker.value=localDay(scheduleDate);load();};
 $('#calendar-today').onclick=()=>{scheduleDate=new Date();picker.value=localDay(scheduleDate);load();};await load();
}
function scheduleGates(p){
 const choices=hosts.filter(h=>p.all_hosts||p.host_ids.includes(h.id));
 modal('Check eligibility',`<h3>${esc(p.name)}</h3>${choices.length?`<label>Server<select id="gate-host">${choices.map(h=>`<option value="${esc(h.id)}">${esc(PatchyUI.upgradeOption(h))}</option>`).join('')}</select></label><div id="gate-result" aria-live="polite"></div>`:'<p>No servers in scope.</p>'}`);
 if(!choices.length)return;
 const select=$('#gate-host'),root=$('#gate-result');
 const instant=value=>value==null?'Unknown':new Date(value*1000).toLocaleString();
 let ticket=0;
 select.onchange=async()=>{
  const current=++ticket;
  root.textContent='Checking eligibility…';
  try{
   const data=await api('/schedules/'+encodeURIComponent(p.id)+'/eligibility?'+new URLSearchParams({host_id:select.value,revision:p.revision}));
   if(!root.isConnected||ticket!==current)return;
   const next=data.next_regular_window==null?'No predictable opening in the next 62 days':instant(data.next_regular_window);
   root.innerHTML=`${data.enabled?'':'<p class="notice">Paused. Times assume the schedule is enabled.</p>'}
    <p>Next regular window with server rules clear<br><strong>${esc(next)}</strong></p>
    ${data.patch_exceptions.map(e=>`<p class="notice">Patch exception approved by ${esc(e.approved_by)} through ${esc(instant(e.expires_at))} · ${esc(e.reason)}</p>`).join('')}
    <p>Installed updates · ${data.held_count} held · ${data.deferred_count} deferred</p>
    ${data.deferrals_valid?'':'<p role="alert">Invalid deferral policy blocks package selection.</p>'}
    ${data.triggers.map(t=>`<h3>${esc(t.trigger)} · ${t.selected_count} matching updates</h3>
     <p>${t.eligible?'Server rules clear now':'Blocked by '+esc(t.blocking_rule.replaceAll('_',' '))+' · next opening '+esc(instant(t.next_eligible_at))}</p>
     <ol>${t.rules.map(rule=>`<li><strong>${esc(rule.status)}</strong> · ${esc(rule.detail)}</li>`).join('')}</ol>`).join('')}
    <p class="help">Snapshot at ${esc(instant(data.evaluated_at))} in ${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)}. Times describe server rules only. Package counts use current inventory and urgency delays. Approval, health, recovery and repository checks still apply.</p>`;
  }catch(error){if(root.isConnected&&ticket===current)root.textContent=error.message;}
 };
 select.onchange();
}
function scheduleEditor(existing){
 const editing=!!existing?.id;
 const p=existing||{name:'Weekly fleet updates',enabled:false,all_hosts:true,host_ids:[],timezone:Intl.DateTimeFormat().resolvedOptions().timeZone,frequency:'weekly',days:[6],month_day:1,minute:120,window_minutes:120,priorities:['critical','high','normal','low'],critical:{enabled:false,after_minutes:0,bypass_window:false},high:{enabled:false,after_minutes:60,bypass_window:false},recovery:{reboot:false,rollback:false}};
 modal(editing?'Edit patch schedule':'Create patch schedule',`<form id="schedule-form"><label>Name<input name="name" value="${esc(p.name)}" required maxlength="120"></label><label>Server scope<select name="scope"><option value="all">All configured servers, including future enrollments</option><option value="selected">Selected servers</option></select></label><fieldset id="schedule-hosts"><legend>Servers</legend>${hosts.map(h=>`<label class="check"><input type="checkbox" name="hosts" value="${h.id}" ${p.host_ids.includes(h.id)?'checked':''}>${esc(h.name)}${PatchyUI.upgradeBadge(h)}</label>`).join('')||'<p class="help">No servers configured yet.</p>'}</fieldset><div class="form-grid"><label>Repeat<select name="frequency"><option value="daily">Daily</option><option value="weekly">Weekly</option><option value="monthly">Monthly</option></select></label><label>IANA timezone<input name="timezone" value="${esc(p.timezone)}" required placeholder="America/New_York"></label><label>Start time<input type="time" name="start_time" value="${String(Math.floor(p.minute/60)).padStart(2,'0')}:${String(p.minute%60).padStart(2,'0')}" required></label><label>Start window · minutes<input type="number" name="window_minutes" min="15" max="1440" value="${p.window_minutes}" required></label></div><fieldset id="schedule-days"><legend>Days of week</legend><div class="actions">${['Mon','Tue','Wed','Thu','Fri','Sat','Sun'].map((day,i)=>`<label class="check"><input type="checkbox" name="days" value="${i}" ${p.days.includes(i)?'checked':''}>${day}</label>`).join('')}</div></fieldset><label id="schedule-month-day">Day of month<input name="month_day" type="number" min="1" max="31" value="${p.month_day}"></label><p class="help">The first recurring run is a future start time after saving. Missed windows are skipped; active windows resume after a worker restart. Nonexistent DST times and missing month days are skipped; repeated DST times run once. Patches may finish after their start window.</p><fieldset><legend>Regular patch priorities</legend><div class="actions">${['critical','high','normal','low'].map(level=>`<label class="check"><input type="checkbox" name="priorities" value="${level}" ${p.priorities.includes(level)?'checked':''}>${level}</label>`).join('')}</div></fieldset><h3>Out-of-cycle patching</h3><p class="help">Independent of the recurring priorities. Delay starts when an update is first discovered centrally; detection follows your repository check interval. The same start-window length applies once an urgent run is created. Existing server maintenance windows use UTC.</p>${['critical','high'].map(level=>`<fieldset><legend>${level[0].toUpperCase()+level.slice(1)} priority</legend><label class="check"><input type="checkbox" name="${level}_enabled" ${p[level].enabled?'checked':''}>Enable out-of-cycle patching</label><label>Patch after · minutes from discovery<input type="number" name="${level}_after" min="0" max="43200" value="${p[level].after_minutes}" required></label><label class="check"><input type="checkbox" name="${level}_bypass" ${p[level].bypass_window?'checked':''}>Allow this priority outside server maintenance windows</label></fieldset>`).join('')}<h3>Approved recovery behavior</h3><p class="help" id="schedule-recovery-match"></p><label class="check"><input type="checkbox" name="reboot" ${p.recovery.reboot?'checked':''}>Permit automatic reboot when required</label><label class="check"><input type="checkbox" name="rollback" ${p.recovery.rollback?'checked':''}>Permit configured snapshot rollback</label><p class="help">These choices must match each server's saved recovery policy; mismatches block the run. They do not change target policies or create snapshot support. Held packages, unsafe package state, unhealthy targets and recovery quarantine remain protected. A failed urgent batch is not retried unchanged; review Activity.</p><label class="check"><input type="checkbox" name="enabled" ${p.enabled?'checked':''}>Enable this schedule and its out-of-cycle rules</label><label class="check" id="schedule-approval"><input type="checkbox" name="approved">I authorize unattended installation of future matching updates on this scope, including the selected window overrides and recovery behavior</label><p class="help">Saving edits cancels this schedule's queued work. Already running package operations may finish.</p><button class="primary">Review schedule →</button></form>`);
 const form=$('#schedule-form');form.elements.scope.value=p.all_hosts?'all':'selected';form.elements.frequency.value=p.frequency;
 const draw=()=>{$('#schedule-hosts').hidden=form.elements.scope.value==='all';$('#schedule-days').hidden=form.elements.frequency.value!=='weekly';$('#schedule-month-day').hidden=form.elements.frequency.value!=='monthly';form.elements.approved.required=form.elements.enabled.checked;
 const scope=form.elements.scope.value==='all'?hosts:hosts.filter(h=>[...form.querySelectorAll('[name=hosts]:checked')].some(input=>input.value===h.id));
 const mismatches=scope.filter(h=>{const saved=scheduleHostPolicies[h.id]||{};return !!saved.reboot!==form.elements.reboot.checked||!!saved.rollback!==form.elements.rollback.checked;});
 $('#schedule-recovery-match').textContent=mismatches.length?'These servers currently have different recovery policies and will be blocked: '+mismatches.map(h=>h.name).join(', '):'The selected recovery choices match current target policies.';
 };draw();form.onchange=draw;
 form.onsubmit=async event=>{event.preventDefault();const f=new FormData(form),[hour,minute]=f.get('start_time').split(':').map(Number),body={name:f.get('name'),enabled:f.has('enabled'),approved:f.has('approved'),all_hosts:f.get('scope')==='all',host_ids:f.getAll('hosts'),timezone:f.get('timezone'),frequency:f.get('frequency'),days:f.getAll('days').map(Number),month_day:+f.get('month_day'),minute:hour*60+minute,window_minutes:+f.get('window_minutes'),priorities:f.getAll('priorities'),recovery:{reboot:f.has('reboot'),rollback:f.has('rollback')},...(editing?{revision:existing.revision}:{})};
 if(!body.days.length&&body.frequency!=='weekly')body.days=[0];
 try{new Intl.DateTimeFormat('en',{timeZone:body.timezone});}catch{return toast('Enter a valid IANA timezone, such as America/New_York.');}
 for(const level of ['critical','high'])body[level]={enabled:f.has(level+'_enabled'),after_minutes:+f.get(level+'_after'),bypass_window:f.has(level+'_bypass')};
 if(!body.priorities.length||(!body.all_hosts&&!body.host_ids.length)||!body.days.length)return toast('Select servers, weekdays and at least one regular priority.');
 const preview=modalRequest(),reviewButton=form.querySelector('button[type=submit]')||form.querySelector('button:last-of-type');
 let report;
 if(reviewButton)reviewButton.disabled=true;
 try{report=await api('/schedules/preview'+(editing?'?exclude='+encodeURIComponent(existing.id):''),'POST',body);}
 catch(error){return preview.error(error);}
 finally{if(reviewButton)reviewButton.disabled=false;}
 if(!preview.active()||!form.isConnected)return;
 modal('Review unattended patching',`<p><strong>${esc(body.name)}</strong> · ${badge(body.enabled?'enabled':'paused')}</p><p>${esc(scheduleDescription(body))} · ${body.window_minutes} minute start window</p><p>Scope: ${body.all_hosts?'all configured servers, including future enrollments':body.host_ids.map(id=>esc(hostName(id))).join(', ')}</p><p>Regular priorities: ${esc(body.priorities.join(', '))}</p>${['critical','high'].map(level=>`<p>${level}: ${body[level].enabled?'after '+body[level].after_minutes+' minutes'+(body[level].bypass_window?' <strong>outside maintenance windows allowed</strong>':' · respects maintenance windows'):'disabled'}</p>`).join('')}<p>Automatic reboot: <strong>${body.recovery.reboot?'permitted':'off'}</strong> · snapshot rollback: <strong>${body.recovery.rollback?'permitted':'off'}</strong></p><p class="help">Enabled schedules install matching updates without individual approval. Server recovery policies must match. Package installation may restart services.</p><h3>Schedule conflicts</h3><p>Next 62 days · ${report.occurrences} regular starts · ${report.servers} active servers</p>${report.warnings.length?report.warnings.map(w=>`<p role="status">${esc(w)}</p>`).join(''):'<p>No conflicts found for regular starts or current work.</p>'}<button id="back-schedule">Back to edit</button> <button class="primary" id="save-schedule">${body.enabled?'Approve & enable schedule':'Save paused schedule'}</button>`);
 $('#back-schedule').onclick=()=>scheduleEditor({...body,...(editing?{id:existing.id}:{})});
 const request=modalRequest();$('#save-schedule').onclick=async e=>{const button=e.currentTarget;if(button.disabled)return;button.disabled=true;try{await api('/schedules'+(editing?'/'+existing.id:''),editing?'PUT':'POST',body);request.close('Patch schedule saved');if(request.sameSession()&&page==='schedules')await schedules();}catch(error){request.error(error);if(request.active())button.disabled=false;}};
 };
}

// The dashboard never starts a scan or a patch. Only the current page may paint.
async function patchReadiness(root,offset=0){
 const ticket=String(Number(root.dataset.ticket||0)+1);
 root.dataset.ticket=ticket;
 const current=()=>root.isConnected&&root.dataset.ticket===ticket;
 root.setAttribute('aria-busy','true');
 try{
  const data=await api('/schedules/insights?offset='+offset);
  if(!current())return;
  const age=seconds=>seconds<60?Math.round(seconds)+' s':Math.ceil(seconds/60)+' min';
  const history=data.trend||[],latest=history.at(-1);
  const stamp=t=>new Date(t*1000).toLocaleString();
  const trend=history.map(p=>`<tr><td>${new Date(p.at*1000).toISOString().slice(0,10)}</td><td>${p.critical}</td><td>${p.high}</td><td>${p.unknown}</td><td>${p.servers.compliant} / ${p.total}</td><td>${p.servers.unknown}</td></tr>`).reverse().join('');
  const rows=data.rows.map(row=>{
   const evidence=Object.entries(row.evidence).map(([name,ok])=>`<div>${ok?'✓':'—'} ${esc(name)}</div>`).join('');
   const duration=row.samples?`${age(row.seconds)} · ${row.samples} runs`:'No history';
   const windowText=row.minutes_left===null?'Unrestricted':row.minutes_left===0?'Closed':Math.ceil(row.minutes_left)+' min left';
   return `<tr><td><a class="mint" href="${serverLink(row.id,'patching')}">${esc(row.name)}${hostUpgradeBadge(row.id)}</a></td>
    <td>${row.blockers.length?row.blockers.map(esc).join('<br>'):'No observed blockers'}</td>
    <td>${row.critical} critical · ${row.high} high${row.unknown?' · '+row.unknown+' unknown age':''}</td>
    <td>${duration}<br>${windowText}${row.overrun?'<br><strong>May exceed window</strong>':''}</td>
    <td><details><summary>${row.recovery_score}/100</summary>${evidence}</details></td></tr>`;
  }).join('');
  root.innerHTML=`<div class="toolbar"><h2>Patch readiness</h2><button data-refresh>Refresh readiness</button></div>
   <p>Regular windows · active servers · final checks still apply. Urgent policies may bypass a maintenance window.</p>
   <div class="schedule-stats"><div><strong>${data.queued} queued</strong><p>Oldest wait ${age(data.oldest_seconds)}</p></div>
   <div><strong>${data.completions} completions</strong><p>Last hour across workers</p></div>
   <div><strong>${data.db_ms} ms database</strong><p>Scheduler ${data.scheduler_ms==null?'awaiting sample':data.scheduler_ms+' ms · '+stamp(data.at)}</p></div></div>
   <p>${latest?`Fleet overdue · ${latest.critical} critical over 24h · ${latest.high} high over 7d · ${latest.unknown} unknown age · sampled ${stamp(latest.at)}`:'Awaiting first fleet sample'}</p>
   ${trend?`<details><summary>Daily policy compliance and overdue updates · ${history.length} samples</summary><div class="table-wrap"><table><thead><tr><th>UTC day</th><th>Critical</th><th>High</th><th>Unknown age</th><th>Compliant servers</th><th>Stale or unknown servers</th></tr></thead><tbody>${trend}</tbody></table></div></details>`:''}
   <div class="table-wrap"><table><thead><tr><th>Server</th><th>Readiness</th><th>Overdue updates</th><th>Median patch time</th><th>Recovery evidence</th></tr></thead>
   <tbody>${rows||'<tr><td colspan="5">No active servers on this page.</td></tr>'}</tbody></table></div>
   <p class="help">Recovery evidence earns 25 points per confirmed item. Expand each score for details. Previous snapshots may no longer exist. Controller recovery drill evidence ${data.drill_ready?'current':'incomplete or stale'}.</p>
   ${offset?'<button data-prev>Previous servers</button>':''} ${data.more?'<button data-next>Next servers</button>':''}`;
  root.querySelector('[data-refresh]').onclick=()=>patchReadiness(root,offset);
  root.querySelector('[data-prev]')?.addEventListener('click',()=>patchReadiness(root,offset-50));
  root.querySelector('[data-next]')?.addEventListener('click',()=>patchReadiness(root,offset+50));
 }catch{
  if(current()){
   root.innerHTML='<p role="status">Patch readiness unavailable.</p><button>Retry readiness</button>';
   root.querySelector('button').onclick=()=>patchReadiness(root,offset);
  }
 }finally{if(current())root.removeAttribute('aria-busy');}
}
