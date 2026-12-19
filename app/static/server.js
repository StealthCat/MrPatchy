'use strict';
const SERVER_TABS=[['overview','Overview'],['settings','Settings',true],['connection','Connection',true],['agent','Agent health',true],['packages','Packages'],['patching','Patching timeline'],['investigations','Investigations'],['ai','AI activity',true],['history','History'],['repositories','Repositories',true],['maintenance','Maintenance',true],['security','Security',true],['integrity','File integrity',true],['findings','Integrity findings'],['startup','Startup files',true],['files','File status',true]];
async function fleetFirmware(offset=0){
 modal('Fleet firmware','<p role="status">Loading saved snapshots…</p>');
 const request=modalRequest(),body=$('#modal-body');
 try{
  const page=await api('/firmware/inventory?limit=20&offset='+offset);
  if(!request.active()||!$('#modal').open)return;
  body.innerHTML=`<section class="firmware-inventory">
   <p class="help">Active servers · Saved snapshots only. Collect contacts one server and saves its device list and cached offers. Daily collection checks cached offers after a successful full poll, at most once every 24 hours. Neither action refreshes catalogs or installs firmware.</p>
   <button type="button" id="firmware-assess" ${page.items.length?'':'disabled'}>Check policy on this page</button>
   <button type="button" id="firmware-check-all">Check entire fleet</button>
   <button type="button" id="firmware-rules">Manage policies</button>
   <div id="firmware-assessment" role="status"></div>
   <div id="firmware-rows"></div>
   <div class="actions"><button id="firmware-prev" ${offset?'':'disabled'}>Previous</button>
   <span>Page ${offset/20+1}</span><button id="firmware-next" ${page.more?'':'disabled'}>Next</button></div></section>`;
  const rows=body.querySelector('#firmware-rows');
  body.querySelector('#firmware-rules').onclick=()=>firmwarePolicies(page,offset);
  const assess=body.querySelector('#firmware-assess'),output=body.querySelector('#firmware-assessment');
  const all=body.querySelector('#firmware-check-all');
  assess.onclick=()=>check(false);
  all.onclick=()=>check(true);
  async function check(fleet){
   all.disabled=assess.disabled=true;output.textContent=fleet?'Checking all active servers…':'Checking saved inventory…';
   try{
    const url=fleet?'/firmware/compliance/fleet':'/firmware/compliance?limit=20&offset='+offset;
    const report=await api(url);
    if(!request.active()||!output.isConnected)return;
    if(!fleet&&(report.items.length!==page.items.length||report.items.some((r,i)=>r.host_id!==page.items[i].host_id))){
     output.textContent='The server list changed. Reopen Fleet firmware to check the current page.';
     return;
    }
    const label=value=>esc(value.replaceAll('_',' '));
    const counts=values=>Object.entries(values).filter(([,n])=>n).map(([key,n])=>esc(String(n))+' '+label(key)).join(' · ')||'None assessed';
    output.innerHTML=`<section class="card"><h3>Policy check · ${date(report.evaluated_at)}</h3>
     <p>${report.coverage.reported} of ${report.coverage.expected} servers assessed ${fleet?'across the fleet':'on this page'}. Unassessed servers count as unknown.</p>
     <p>Servers · ${counts(report.host_counts)}</p><p>Devices · ${counts(report.device_counts)}</p>
     <p class="help">Uses saved versions and current policies. Review class-specific rules in View saved. This check grants no permission to install firmware.</p>
     <button data-export-policy>Download ${fleet?'fleet':'page'} as JSON</button>
     <p class="help">Includes server names, IDs and policy results for ${fleet?'every active server':'this page only'}.</p>
     <p role="status" data-export-message></p>
     ${fleet&&report.items.length>20?'<p>Showing the first 20 servers. Download the fleet report for all results.</p>':''}
     ${report.items.slice(0,20).map(r=>`<details><summary>${esc(r.name)} · ${label(r.category)}</summary>
      ${r.reason?'<p>'+label(r.reason)+'</p>':''}
      ${r.collected?'<p>Observed · '+date(r.collected)+'</p>':''}
      <p>Devices · ${counts(r.device_counts)}</p></details>`).join('')}</section>`;
    const download=output.querySelector('[data-export-policy]'),message=output.querySelector('[data-export-message]');
    download.onclick=async()=>{
     download.disabled=true;message.textContent=fleet?'Rechecking fleet evidence…':'Checking the current page…';
     try{
      const fresh=await api(url);
      if(!request.active()||!download.isConnected)return;
      const key=fleet?'fleet_revision':'page_revision';
      if(!report[key]||fresh[key]!==report[key]){
       message.textContent='The policy or server evidence changed. Run the check again before downloading.';
       return;
      }
      PatchyUI.downloadReport(fresh,'mrpatchy-firmware-'+(fleet?'fleet':'offset-'+offset)+'-'+Math.floor(fresh.evaluated_at)+'.json');
      message.textContent='Download requested.';
     }catch(error){if(request.active())message.textContent='Unable to export. Check this page again.';}
     finally{download.disabled=false;}
    };
   }catch(error){if(request.active())output.textContent=error.message;}
   finally{all.disabled=false;assess.disabled=!page.items.length;}
  };
  if(!page.items.length)rows.textContent='No active servers on this page.';
  for(const item of page.items){
   const row=document.createElement('article'),stats=item.summary.statuses||{};
   row.className='card';
   row.innerHTML=`<strong>${esc(item.name)}</strong> · ${esc(item.outcome.replaceAll('_',' '))}
    ${item.collected?`<p>${item.stale?'Stale · ':''}${date(item.collected)} · ${item.summary.devices} devices · ${stats.update_available||0} with updates · ${stats.pending_activation||0} pending activation · ${item.summary.missing_since_previous} missing since previous check${firmwareChangeCounts(item.summary)}</p>`:''}
    <div class="actions"><button class="view" ${item.collected?'':'disabled'}>View saved</button><button class="history">History</button><button class="collect">Collect</button><button class="daily">${item.daily?'Disable daily collection':'Enable daily collection'}</button></div>`;
   async function open(collect){
    const buttons=row.querySelectorAll('button');
    for(const b of buttons)b.disabled=true;
    const button=row.querySelector(collect?'.collect':'.view'),label=button.textContent;
    button.textContent=collect?'Collecting…':'Loading…';
    try{
     const saved=await api('/hosts/'+encodeURIComponent(item.host_id)+'/firmware/snapshot',collect?'POST':'GET');
     if(request.active()&&$('#modal').open)await serverFirmware({id:item.host_id,name:item.name},saved,offset);
    }catch(error){request.error(error);}
    finally{
     button.textContent=label;
     row.querySelector('.history').disabled=false;
     row.querySelector('.daily').disabled=false;
     row.querySelector('.collect').disabled=false;
     row.querySelector('.view').disabled=!item.collected;
    }
   }
   row.querySelector('.view').onclick=()=>open(false);
   row.querySelector('.history').onclick=()=>firmwareHistory({id:item.host_id,name:item.name},offset);
   row.querySelector('.daily').onclick=async()=>{
    const button=row.querySelector('.daily');
    button.disabled=true;
    try{
     const result=await api('/hosts/'+encodeURIComponent(item.host_id)+'/firmware/daily','PUT',{enabled:!item.daily,scope:item.scope});
     if(!request.active()||!$('#modal').open)return;
     item.daily=result.enabled;
     button.textContent=item.daily?'Disable daily collection':'Enable daily collection';
    }catch(error){request.error(error);}
    finally{button.disabled=false;}
   };
   row.querySelector('.collect').onclick=()=>open(true);
   rows.append(row);
  }
  body.querySelector('#firmware-prev').onclick=()=>fleetFirmware(offset-20);
  body.querySelector('#firmware-next').onclick=()=>fleetFirmware(offset+20);
 }catch(error){if(request.active())body.textContent='Unable to load saved firmware snapshots.';}
}

function firmwareChangeCounts(summary){
 const c=summary.changes;
 if(!c)return '';
 const counts=[[c.new_id,'new ID'],[c.identity_changed,'identity change'],[c.version_changed,'version change'],[c.version_uncertain,'uncertain version change']];
 return counts.filter(([n])=>Number.isSafeInteger(n)&&n>0).map(([n,label])=>' · '+n+' '+label+(n===1?'':'s')).join('');
}

async function firmwarePolicies(page,offset,notice=''){
 modal('Firmware policies','<p role="status">Loading saved rules…</p>');
 const request=modalRequest(),body=$('#modal-body'),path='/firmware/policies';
 const active=()=>request.active()&&$('#modal').open;
 let data;
 try{data=await api(path);}catch(error){if(active())body.textContent=error.message;return;}
 if(!active())return;
 const layers=data.layers;
 const hosts=new Map(page.items.map(item=>[item.host_id,item.name]));
 const label=row=>[row.host_id?(data.servers[row.host_id]||hosts.get(row.host_id)||row.host_id):'Fleet',row.device_class].filter(Boolean).join(' · ');
 const snapshot=data.as_of??Date.now()/1000;
 const expired=row=>row.policy.exception?.expires_at<=snapshot;
 const expiryDate=exc=>{
  if(!exc||!Number.isFinite(exc.expires_at))return '';
  const date=new Date(exc.expires_at*1000);
  return Number.isFinite(date.getTime())&&date.getUTCFullYear()<=9999?date.toISOString().slice(0,19):'';
 };
 const invalidException=layers.some(({policy:{exception:e}})=>e!==undefined&&(!expiryDate(e)||typeof e.reason!=='string'||!e.reason.trim()||e.reason.length>128||Object.keys(e).some(key=>!['expires_at','reason'].includes(key))));
 const deferred=p=>expiryDate({expires_at:p.deferred_until});
 const invalidLimits=layers.some(({policy:p})=>
  (p.deferred_until!==undefined&&!deferred(p))||
  (p.excluded!==undefined&&typeof p.excluded!=='boolean')||
  (p.approved_channels!==undefined&&(!Array.isArray(p.approved_channels)||p.approved_channels.length>64||
   p.approved_channels.some(c=>typeof c!=='string'||!c.trim()||[...c].length>128||/[\r\n]/.test(c)))));
 const fields={min_version:'Minimum version',pin_version:'Pinned version',reboot_rule:'Reboot rule'};
 const facts=row=>Object.entries(fields).map(([key,title])=>serverFact(title,row.policy[key]||'Inherit')).join('')+
  serverFact('Channels',Array.isArray(row.policy.approved_channels)?row.policy.approved_channels.join(' · ')||'Empty list':'Inherit')+
  serverFact('Deferral',deferred(row.policy)?deferred(row.policy).replace('T',' ')+' UTC'+(row.policy.deferred_until<=snapshot?' (ended)':''):'Inherit')+
  serverFact('Exclusion',row.policy.excluded?'Excluded':row.policy.excluded===false?'No local exclusion':'Inherit')+
  serverFact('Note',row.note||'None')+(row.policy.exception?serverFact(expired(row)?'Exception expired':'Exception expires',expiryDate(row.policy.exception).replace('T',' ')+' UTC')+serverFact('Exception reason',row.policy.exception.reason):serverFact('Exception','Inherit'));
 const advanced=row=>Object.entries(row.policy).filter(([key])=>!['exception','approved_channels','deferred_until','excluded'].includes(key)&&!Object.hasOwn(fields,key));
 const locked=invalidLimits||invalidException||!data.policy_valid||data.orphaned.length||layers.some(row=>row.policy.unattended?.enabled);
 function list(){
  body.innerHTML=`<section class="firmware-inventory">
   <div class="actions"><button data-fleet>Back to fleet firmware</button><button class="primary" data-create ${locked?'disabled':''}>Add rule</button></div>
   ${notice?'<p role="status">'+esc(notice)+'</p>':''}
   <p>More specific settings take precedence in this order: fleet, device class, server, then server and class. Blank fields inherit earlier settings.</p>
   <p class="help">Changing policy does not run a firmware operation. Review effective rules on a saved device.</p>
   ${locked?'<p class="notice">Read only. '+esc(data.error||(invalidLimits?'Review invalid channel, exclusion or deferral fields':invalidException?'Review invalid exception fields':data.orphaned.length?'Resolve missing server references':'Review existing unattended permissions'))+' using the policy API before editing here.</p>':''}
   ${!locked&&layers.some(expired)?'<div class="notice">Expired exceptions must be renewed or removed before other edits. <button data-clean>Review expired exceptions</button></div>':''}
   ${!layers.length&&data.policy_valid?'<p>No saved rules yet.</p>':''}
   ${layers.map((row,i)=>`<article class="card"><h3>${esc(label(row))}</h3>
    <p class="help">${esc(row.key)} · Saved by ${esc(row.owner)}</p>
    <dl class="server-facts">${facts(row)}</dl>
    ${advanced(row).length?`<details><summary>Additional policy fields</summary><pre>${esc(JSON.stringify(Object.fromEntries(advanced(row)),null,2))}</pre></details>`:''}
    ${locked?'':`<div class="actions"><button data-edit="${i}">Edit rule</button>${advanced(row).length?'':'<button data-remove="'+i+'">Remove rule</button>'}</div>`}
   </article>`).join('')}</section>`;
  body.querySelector('[data-fleet]').onclick=()=>fleetFirmware(offset);
  body.querySelector('[data-create]').onclick=()=>edit();
  const clean=body.querySelector('[data-clean]');
  if(clean)clean.onclick=()=>{
   const next=layers.flatMap(item=>{
    if(!expired(item))return [item];
    const policy={...item.policy};delete policy.exception;
    return Object.keys(policy).length?[{...item,policy}]:[];
   });
   body.innerHTML=`<section class="firmware-inventory"><h3>Review expired exceptions</h3>
    <p>Removing an exception can expose an inherited exception. Rules containing only an exception will also lose their notes.</p>
    ${layers.filter(expired).map(item=>`<article class="card"><h4>${esc(label(item))}</h4><p>${esc(item.key)} · ${Object.keys(item.policy).length===1?'Remove entire rule':'Remove exception only'}</p><dl class="server-facts">${facts(item)}</dl></article>`).join('')}
    <p>Saving replaces the reviewed policy list and records you as its owner.</p>
    <p role="alert"></p><div class="actions"><button data-save class="primary">Remove expired exceptions</button><button data-back>Back</button></div></section>`;
   confirmChanges(next,list,'Expired exceptions removed.');
  };
  for(const button of body.querySelectorAll('[data-edit]'))button.onclick=()=>edit(layers[Number(button.dataset.edit)]);
  for(const button of body.querySelectorAll('[data-remove]'))button.onclick=()=>review(layers[Number(button.dataset.remove)],null,list);
 }
 function edit(old,draft=old){
  const values=draft?.policy||{};
  body.innerHTML=`<form class="firmware-inventory firmware-rule">
   <h3>${old?'Edit '+esc(label(old)):'Add a firmware rule'}</h3>
   ${old?'<p>'+esc(old.key)+'</p>':`<label>Apply to<select name="server" required><option value="">Select scope</option><option value="fleet">Entire fleet</option>
    ${page.items.map((item,i)=>`<option value="${i}">${esc(item.name)} · ${esc(item.host_id)}</option>`).join('')}</select></label>
    <p class="help">Servers are from the current inventory page. Leave the class blank to cover all device classes in this scope.</p>
    <label>Device class (optional)<input name="deviceClass" maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9._:\\-]{0,63}"></label>`}
   <label>Minimum version<input name="min_version" maxlength="128" placeholder="Inherit" pattern="v?[0-9]+([.][0-9]+){0,5}"></label>
   <label>Pinned version<input name="pin_version" maxlength="128" placeholder="Inherit" pattern="v?[0-9]+([.][0-9]+){0,5}"></label>
   <p class="help">Use dotted numbers such as 1.2.3. A pin must meet the minimum.</p>
   <label>Reboot rule<select name="reboot_rule"><option value="">Inherit</option><option value="manual">Manual</option><option value="forbid">Forbid</option><option value="allow">Allow</option></select></label>
   <details class="policy-limits" ${values.approved_channels||values.deferred_until!==undefined||values.excluded!==undefined?'open':''}>
    <summary>Channels, deferral and exclusion</summary>
    <label>Approved channels<select name="channelMode"><option value="">Inherit</option><option value="list">Specify channels</option><option value="empty">Override with an empty list</option></select></label>
    <label data-channels>One channel per line<textarea name="channels" rows="3"></textarea></label>
    <p class="help">Up to 64 channels of 128 characters each. These settings do not approve a release.</p>
    <label>Defer until (UTC)<input type="datetime-local" step="1" name="defer"></label>
    <label>Exclusion<select name="exclusion"><option value="">Inherit</option><option value="yes">Exclude at this scope</option><option value="no">No local exclusion</option></select></label>
    <p class="help">A broader exclusion still applies. An excluded device cannot count as compliant.</p>
   </details>
   <fieldset><legend>Temporary exception</legend>
    <p class="help">Excepted devices do not count as compliant. Clear both fields to inherit any broader exception.</p>
    <label>Expires (UTC)<input type="datetime-local" name="expires" step="1"></label>
    <label>Reason<textarea name="reason" maxlength="128"></textarea></label>
   </fieldset>
   <label>Note (optional)<textarea name="note" maxlength="200"></textarea></label>
   <p role="alert"></p><div class="actions"><button type="submit" class="primary">Review changes</button><button type="button">Cancel</button></div></form>`;
  const form=body.querySelector('form'),controls=form.elements;
  for(const key of Object.keys(fields))controls[key].value=values[key]||'';
  controls.channelMode.value=values.approved_channels?.length?'list':values.approved_channels?'empty':'';
  controls.channels.value=values.approved_channels?.join('\n')||'';
  controls.channelMode.onchange=()=>form.querySelector('[data-channels]').hidden=controls.channelMode.value!=='list';
  controls.channelMode.onchange();
  controls.exclusion.value=values.excluded===undefined?'':values.excluded?'yes':'no';
  controls.defer.value=deferred(values);
  const originalDeferral=controls.defer.value;
  controls.expires.value=expiryDate(values.exception);
  controls.reason.value=values.exception?.reason||'';
  const originalDate=controls.expires.value,originalReason=controls.reason.value;
  controls.note.value=draft?.note||'';
  if(!old&&draft){
   controls.server.value=draft.host_id?String(page.items.findIndex(item=>item.host_id===draft.host_id)):'fleet';
   controls.deviceClass.value=draft.device_class||'';
  }
  form.querySelector('[type=button]').onclick=list;
  form.onsubmit=event=>{
   event.preventDefault();
   const error=form.querySelector('[role=alert]');
   const row=old?{...old,policy:{...old.policy}}:{policy:{}};
   if(!old){
    const host=controls.server.value!=='fleet',cls=controls.deviceClass.value.toLowerCase();
    row.scope=host?(cls?'host_device_class':'host'):(cls?'device_class':'fleet');
    if(host)row.host_id=page.items[Number(controls.server.value)].host_id;
    if(cls)row.device_class=cls;
    if(layers.some(other=>other.scope===row.scope&&other.host_id===row.host_id&&other.device_class===row.device_class)){
     error.textContent='A rule already exists for this scope. Edit the existing rule.';return;
    }
   }
   for(const key of Object.keys(fields)){
    if(controls[key].value)row.policy[key]=controls[key].value;
    else delete row.policy[key];
   }
   const invalidLimit=message=>{form.querySelector('.policy-limits').open=true;error.textContent=message;};
   if(controls.channelMode.value==='list'){
    const channels=[...new Set(controls.channels.value.split('\n').map(c=>c.trim()).filter(Boolean))];
    if(!channels.length||channels.length>64||channels.some(c=>[...c].length>128))return invalidLimit('Enter 1 to 64 channels, up to 128 characters each.');
    row.policy.approved_channels=channels.sort();
   }else if(controls.channelMode.value==='empty')row.policy.approved_channels=[];
   else delete row.policy.approved_channels;
   if(controls.exclusion.value)row.policy.excluded=controls.exclusion.value==='yes';
   else delete row.policy.excluded;
   if(controls.defer.value){
    const time=controls.defer.valueAsNumber/1000;
    if(controls.defer.value!==originalDeferral&&(!Number.isFinite(time)||time<=snapshot))return invalidLimit('Choose a future UTC deferral or clear it.');
    row.policy.deferred_until=controls.defer.value===originalDeferral?values.deferred_until:time;
   }else delete row.policy.deferred_until;
   const reason=values.exception&&controls.reason.value===originalReason?values.exception.reason:controls.reason.value.trim();
   if(reason||controls.expires.value){
    const time=values.exception&&controls.expires.value===originalDate?values.exception.expires_at:controls.expires.valueAsNumber/1000;
    if(!reason||!Number.isFinite(time)||time<=snapshot){
     error.textContent='Enter a future UTC expiry and a reason, or clear both exception fields.';return;
    }
    row.policy.exception={expires_at:time,reason};
   }else delete row.policy.exception;
   row.note=controls.note.value.trim();
   if(!Object.keys(row.policy).length){error.textContent='Set at least one policy field or remove the rule from the list.';return;}
   review(old,row,()=>edit(old,row));
  };
 }
 function review(old,row,back){
  const target=row||old;
  const blocked=layers.some(item=>item!==old&&expired(item));
  body.innerHTML=`<section class="firmware-inventory"><h3>${row?'Review rule':'Remove rule'} · ${esc(label(target))}</h3>
   <p>${esc(target.host_id||'Entire fleet')} · ${esc(target.device_class||'All device classes')}</p>
   ${old?`<h4>Current</h4><dl class="server-facts">${facts(old)}</dl>`:''}
   ${row?`<h4>Proposed</h4><dl class="server-facts">${facts(row)}</dl>`:'<p>Removing this rule can expose inherited settings.</p>'}
   ${advanced(target).length?'<p>These additional fields will be preserved.</p><pre>'+esc(JSON.stringify(Object.fromEntries(advanced(target)),null,2))+'</pre>':''}
   <p class="help">Saving replaces the policy list at the reviewed revision and records you as its owner. This does not authorize installation.</p>
   <p role="alert">${blocked?'Review expired exceptions on the policy list before saving this change.':''}</p><div class="actions"><button data-save class="primary" ${blocked?'disabled':''}>${row?'Save rule':'Confirm removal'}</button><button data-back>Back</button></div></section>`;
  const next=layers.filter(item=>item!==old);
  if(row)next.push(row);
  confirmChanges(next,back,row?'Rule saved.':'Rule removed.');
 }
 function confirmChanges(next,back,message){
  const save=body.querySelector('[data-save]'),cancel=body.querySelector('[data-back]');
  cancel.onclick=back;
  save.onclick=async()=>{
   if(!active()||locked||save.disabled)return;
   const payload=next.map(item=>{const copy={...item};delete copy.key;delete copy.owner;return copy;});
   save.disabled=cancel.disabled=true;
   try{
    await api(path,'PUT',{expected_revision:data.revision,layers:payload});
    if(active())await firmwarePolicies(page,offset,message);
   }catch(error){
    if(!active()||!save.isConnected)return;
    cancel.disabled=false;
    const stale=error.status===409;
    body.querySelector('[role=alert]').textContent=stale?'Policy changed. Reload and review the current rules.':
     error.status===422?'Check the version pin, minimum and expiry dates on saved rules. No changes were saved.':error.message;
    if(stale){cancel.textContent='Reload rules';cancel.onclick=()=>firmwarePolicies(page,offset);}
    else save.disabled=false;
   }
  };
 }
 list();
}

async function firmwareHistory(host,offset,search=''){
 modal('Firmware history · '+host.name,'<p role="status">Loading collection attempts…</p>');
 const request=modalRequest(),body=$('#modal-body'),url='/hosts/'+encodeURIComponent(host.id)+'/firmware/history';
 try{
  const page=await api(url+(search?'?search='+encodeURIComponent(search):''));
  if(!request.active()||!$('#modal').open)return;
  body.innerHTML=`<section class="firmware-inventory"><button>Back to fleet firmware</button>
   <p class="help">Last ${esc(page.limit)} attempts for this enrollment. Viewing history does not contact the server.</p>
   <form data-history-search><label>Device name, ID, vendor or version<input type="search" maxlength="256" autocomplete="off"></label>
    <button type="submit">Search observations</button>${search?'<button type="button">Clear search</button>':''}</form>
   ${search?`<p role="status">${page.items.length} matching observations · ${page.without_evidence} attempts without evidence</p>
   <p class="help">Search missing devices by ID. Versions are observations and do not prove installation time.</p>`:''}
   <div data-attempts></div></section>`;
  const form=body.querySelector('[data-history-search]'),input=form.querySelector('input');
  input.value=search;
  form.onsubmit=event=>{event.preventDefault();firmwareHistory(host,offset,input.value.trim());};
  if(search)form.querySelector('[type=button]').onclick=()=>firmwareHistory(host,offset);
  body.querySelector('button').onclick=()=>fleetFirmware(offset);
  const rows=body.querySelector('[data-attempts]');
  if(!page.items.length&&!search)rows.textContent='No collection history yet. Use Collect to save an observation.';
  for(const item of page.items){
   const row=document.createElement('article'),stats=item.summary.statuses||{};
   row.className='card';
   row.innerHTML=`<strong>${date(item.attempted)}</strong> · ${esc(item.outcome.replaceAll('_',' '))}
    ${item.collected?`<p>${item.stale?'Stale · ':''}${item.summary.devices} devices · ${stats.update_available||0} with updates · ${stats.pending_activation||0} pending activation · ${item.summary.missing_since_previous} missing${firmwareChangeCounts(item.summary)}</p>
    ${(item.matches||[]).map(d=>`<p><strong>${esc(d.name||d.device_id)}</strong> · ${esc(d.status.replaceAll('_',' '))}<br>${esc([d.vendor,d.device_id].filter(Boolean).join(' · '))}${d.before?'<br>'+esc(d.before)+' → ':d.version?'<br>Observed · ':''}${esc(d.version||'')}${d.staged_version?' · Staged '+esc(d.staged_version):''}${d.change?' · '+esc(d.change.replaceAll('_',' ')):''}</p>`).join('')}
    ${item.omitted?'<p>'+item.omitted+' more matches. Narrow your search.</p>':''}
    <button>View observation</button>`:'<p>No device list saved for this attempt.</p>'}`;
   rows.append(row);
   const button=row.querySelector('button');
   if(button)button.onclick=async()=>{
    button.disabled=true;
    try{
     const saved=await api(url+'?observation_id='+encodeURIComponent(item.id));
     if(request.active()&&$('#modal').open)await serverFirmware(host,saved,offset,search);
    }catch(error){request.error(error);}
    finally{button.disabled=false;}
   };
  }
 }catch(error){if(request.active())body.textContent='Unable to load firmware history.';}
}

function addPiStatus(body,host,request){
 const section=document.createElement('details');
 section.className='firmware-inventory';
 section.innerHTML='<summary>Raspberry Pi boot EEPROM</summary><p class="help">Read the native bootloader status independently of fwupd. This does not change the release stream, stage firmware or reboot the server.</p><button type="button">Check EEPROM</button><div role="status"></div>';
 body.append(section);
 const button=section.querySelector('button'),output=button.nextElementSibling;
 button.onclick=async()=>{
  button.disabled=true;output.textContent='Reading EEPROM status…';
  try{
   const data=await api('/hosts/'+encodeURIComponent(host.id)+'/firmware/rpi-eeprom');
   if(!request.active()||!section.isConnected)return;
   const state=data.classification,detail=state.detail,service=data.auto_update_service,boot=data.bootloader_version;
   const labels={verified_current:'Matches the selected stream',update_available:'Update available',pending_reboot:'Staged update awaits reboot',unsupported_model:'No supported board detected',missing_tool:'EEPROM tool missing',collection_failed:'Check failed',stale_unknown:'Cannot verify version'};
   const stamp=t=>Number.isSafeInteger(t)&&t>0?date(t):'Unknown';
   output.innerHTML=`<p><strong>${esc(labels[state.status]||'Unknown')}</strong> · ${esc(data.model||'Model unavailable')}</p>
    ${state.reason?'<p>'+esc(state.reason)+'</p>':''}
    ${detail?`<p>Release stream · ${esc(detail.release||'Unknown')}</p>
     <p>Current build · ${stamp(detail.current_epoch)}<br>Candidate build · ${stamp(detail.latest_epoch)}</p>
     ${state.release_requires_review?'<p class="notice">Review this release stream before planning a change.</p>':''}`:''}
    ${state.status!=='unsupported_model'?`<p>Running bootloader · ${esc(boot.version||'Unknown')}${boot.build?' · '+esc(boot.build):''}</p>
    <p>Auto-update service · ${esc(service.enabled||'Enablement unknown')} · ${esc(service.active||'Activity unknown')}</p>`:''}
    <p class="help">Checked ${stamp(data.observed_at)}. This check does not verify the firmware image.</p>`;
  }catch(error){if(request.active())output.textContent=error.message;}
  finally{button.disabled=false;}
 };
}

function securityHistory(history){
 if(!history?.length)return '';
 return `<details class="hsi-history"><summary>Comparison history · ${history.length}</summary>
  <p class="help">Up to ten records. Replacements show the comparison before approval.</p>
  ${history.map(item=>`<details><summary>${date(item.at)} · ${item.action==='replacement'?'Baseline replaced':esc(item.status)} · ${item.total_changes} changed</summary>
   <p>${item.current_baseline?'Current baseline':'Earlier baseline'} · ${esc(item.actor)} · ${esc(item.reason)}</p>
   <p>${esc(item.hsi.before||'Unknown')} → ${esc(item.hsi.after||'Unknown')} · fwupd ${esc(item.fwupd_version||'unknown')}</p>
   <p>${item.counts.regressed} regressed · ${item.counts.coverage_lost} lost coverage · ${item.counts.improved} improved</p>
   ${item.changes.map(c=>`<p>${esc(c.id)} · ${esc(c.kind.replaceAll('_',' '))}<br>${esc(c.before||'Not reported')} → ${esc(c.after||'Not reported')}</p>`).join('')}
   ${item.total_changes>item.changes.length?'<p>Showing the first 20 changes with regressions first.</p>':''}
  </details>`).join('')}</details>`;
}

function securityExceptions(report){
 if(!report.baseline||!report.exceptions)return '';
 const entries=report.exceptions,failed=report.attributes.filter(a=>a.status==='failed'&&!entries.some(i=>i.attribute===a.appstream_id));
 if(!entries.length&&!failed.length)return '';
 const states={pending:'Awaiting a second administrator',excepted:'Approved exception',expired:'Expired',reassess:'Reading changed',unavailable:'Cannot verify',not_yet_valid:'Not yet valid'};
 const reason='<label>Reason<input name="reason" maxlength="240" required autocomplete="off"></label>';
 const submit=(value,label)=>`<button type="submit" value="${value}">${label}</button>`;
 return `<details><summary>Security exceptions · ${entries.length}</summary>
  <p>Exceptions apply to one failed reading on this baseline. They leave failure counts unchanged and never authorize a fix. Replacing the baseline clears them.</p>
  ${entries.map(i=>`<details><summary>${esc(i.attribute)} · ${esc(states[i.state]||'Unknown')}</summary>
   <p>Requested by ${esc(i.owner)} · Expires ${date(i.expires_at)}<br>${esc(i.reason)}</p>
   ${i.reviewer?'<p>Reviewed by '+esc(i.reviewer)+'</p>':''}
   ${report.review?`<form data-hsi-exception><input type="hidden" name="attribute" value="${esc(i.attribute)}">${reason}
    ${i.state==='pending'?submit('approve','Approve exception'):''}${submit('remove','Remove exception')}<p role="status"></p></form>`:''}</details>`).join('')}
  ${failed.length&&report.review?`<form data-hsi-exception>
   <p>A different administrator must approve the request. Expiry counts from today.</p>
   <label>Failed attribute<select name="attribute">${failed.map(a=>`<option>${esc(a.appstream_id)}</option>`).join('')}</select></label>
   <label>Days until expiry<input type="number" name="days" required min="1" max="180" value="7"></label>
   ${reason}${submit('request','Request exception')}<p role="status"></p></form>`:''}</details>`;
}

function securityBaseline(report){
 const diff=report.comparison,baseline=report.baseline;
 if(!diff)return '';
 const changes=diff.changes.filter(c=>c.kind!=='unchanged'||c.result_changed);
 const label={no_baseline:'No saved baseline',unchanged:'Baseline matches',drifted:'Changes since approval',incomplete:'Incomplete comparison',not_comparable:'Comparison unavailable',invalid_baseline:'Invalid saved baseline'};
 const summary=c=>c?esc([c.status,c.result,c.result_success?'expected '+c.result_success:'',c.hsi_level!=null?'level '+c.hsi_level:'',c.plugin,c.rule_version].filter(Boolean).join(' · ')):'Not reported';
 return `<section class="hsi-comparison"><h4>${esc(label[diff.status]||'Unknown comparison')}</h4>
  ${baseline?`<p>Approved by ${esc(baseline.approved_by)} · ${date(baseline.approved_at)}<br>${esc(baseline.reason)}</p>`:''}
  ${diff.hsi?`<p>${esc(diff.hsi.before||'Unknown')} → ${esc(diff.hsi.after||'Unknown')}</p>`:''}
  ${diff.fwupd_version_changed?'<p>fwupd version changed since approval.</p>':''}
  ${diff.requires_review?'<p class="notice">Review the differences and any missing measurements before relying on this comparison.</p>':''}
  ${changes.map(c=>`<details><summary>${esc(c.appstream_id)} · ${esc(c.kind==='unchanged'?'result changed':c.kind.replaceAll('_',' '))}</summary>
   <p>Approved · ${summary(c.before)}<br>Current · ${summary(c.after)}</p>${c.rule_changed?'<p>Measurement rules changed.</p>':''}</details>`).join('')}
  ${securityHistory(report.history)}
  ${securityExceptions(report)}
  ${report.review&&baseline?`<details><summary>Record comparison</summary>
   <p>Save a summary against the current baseline without replacing it.</p>
   <form data-hsi-record><label>Comparison note<input name="reason" required maxlength="240" autocomplete="off"></label>
    <button type="submit">Save comparison</button><p role="status"></p></form></details>`:''}
  ${report.review?`<details><summary>${baseline?'Replace baseline':'Save baseline'}</summary>
   <p>This records the current results, including failures, for comparison. It makes no changes to the server.</p>
   <form data-hsi-approval><label>Reason for approval<input name="reason" required maxlength="240" autocomplete="off"></label>
    <button type="submit">${baseline?'Confirm replacement':'Confirm baseline'}</button><p role="status"></p></form></details>`:
   '<p class="help">A complete reading from the last five minutes is required to save a baseline.</p>'}
 </section>`;
}

async function showFirmwareBios(button,host,request){
 const output=button.nextElementSibling;
 button.disabled=true;output.textContent='Reading BIOS settings…';
 try{
  const result=await api('/hosts/'+encodeURIComponent(host.id)+'/firmware/bios');
  if(!request.active()||!output.isConnected)return;
  const pending=result.reboot_pending==null?'Unknown':result.reboot_pending?'Yes':'No';
  const rows=result.settings.map(s=>{
   const current=s.sensitive||s.type==='string'?'Withheld':s.current??'Unavailable';
   const lock=s.read_only?'Read only':s.locked?'Restricted':'Reported writable';
   return `<details><summary>${esc(s.id)} · ${esc(String(current))}</summary>
    <p>${esc(s.setting_id||'No native ID')} · ${esc(s.type)} · ${lock}</p>
    ${s.allowed?'<p>Allowed · '+esc(s.allowed.join(', '))+'</p>':''}
    ${s.min!=null?'<p>Range · '+esc(String(s.min))+' to '+esc(String(s.max))+(s.step?' · Step '+esc(String(s.step)):'')+'</p>':''}
    ${s.reasons.length?'<p>'+esc(s.reasons.join(' · ').replaceAll('_',' '))+'</p>':''}</details>`;
  });
  output.innerHTML=`<p><strong>${result.status==='reported'?rows.length+' settings':'BIOS settings unavailable'}</strong> · ${esc(result.status.replaceAll('_',' '))}</p>
    ${result.reason?'<p class="notice">'+esc(result.reason)+'</p>':''}
    ${result.truncated?'<p class="notice">Only the first 512 entries were checked.</p>':''}
    <p>Reboot pending · ${pending}</p><p class="help">${esc(result.summary.disclaimer)}</p>${rows.join('')}`;
 }catch(error){if(request.active())output.textContent=error.message;}
 finally{button.disabled=false;}
}

async function showFirmwareSecurity(button,host,request){
 const output=button.nextElementSibling;
 button.disabled=true;output.textContent='Reading fwupd security attributes…';
 try{
  const report=await api('/hosts/'+encodeURIComponent(host.id)+'/firmware/security');
  if(!request.active()||!output.isConnected)return;
  const counts=report.summary.counts,order=['failed','unknown','stale','unsupported','not_applicable','passed'];
  const totals=order.filter(state=>counts[state]).map(state=>counts[state]+' '+state.replaceAll('_',' '));
  output.innerHTML=`<p><strong>${esc(report.hsi||'HSI unavailable')}</strong> · fwupd ${esc(report.fwupd_version||'version unknown')}${report.observed_at?' · '+date(report.observed_at):''}</p>
   ${report.reason?'<p class="notice">'+esc(report.reason)+'</p>':''}
   ${totals.length?'<p>'+esc(totals.join(' · '))+'</p>':''}
   <p class="help">${esc(report.summary.disclaimer)}</p>
   ${securityBaseline(report)}
   ${report.attributes.slice().sort((a,b)=>order.indexOf(a.status)-order.indexOf(b.status)).map(attr=>`
    <details><summary>${esc(attr.name||attr.appstream_id)} · ${esc(attr.status.replaceAll('_',' '))}</summary>
    <p>${esc(attr.appstream_id)} · Level ${esc(attr.hsi_level??'unknown')}</p>
    <p>Reported · ${esc(attr.result||'unknown')} · Expected · ${esc(attr.result_success||'unknown')}</p>
    <p>Plugin · ${esc(attr.plugin||'unknown')} · Rule version · ${esc(attr.rule_version||'unknown')}</p></details>`).join('')}`;
  for(const form of output.querySelectorAll('[data-hsi-approval],[data-hsi-record],[data-hsi-exception]'))form.onsubmit=async event=>{
   const record=form.hasAttribute('data-hsi-record');
   event.preventDefault();
   const submit=form.querySelector('button'),status=form.querySelector('[role=status]');
   if(!request.active()||!form.isConnected||button.disabled||submit.disabled)return;
   button.disabled=submit.disabled=true;status.textContent='Checking the server again…';
   try{
    const url='/hosts/'+encodeURIComponent(host.id)+'/firmware/security/';
    if(form.hasAttribute('data-hsi-exception')){
     const values=Object.fromEntries(new FormData(form));
     if(values.days)values.days=Number(values.days);
     await api(url+'exceptions','POST',{...values,action:event.submitter.value,review:report.review,reviewed_at:report.reviewed_at});
     if(request.active()&&form.isConnected)output.textContent='Exception review saved. Read security attributes again to see the current status.';
     return;
    }
    await api(url+(record?'comparisons':'baseline'),record?'POST':'PUT',{
     review:report.review,reviewed_at:report.reviewed_at,reason:form.elements.reason.value
    });
    if(request.active()&&form.isConnected){
     output.textContent=record?'Comparison recorded. Read security attributes again to see history.':'Baseline saved. Read security attributes again to compare.';
    }
   }catch(error){if(request.active())status.textContent=error.message;submit.disabled=false;}
   finally{button.disabled=false;}
  };
 }catch(error){if(request.active())output.textContent=error.message;}
 finally{button.disabled=false;}
}

function savedFirmwareReview(form,review,host,request){
 const result=form.nextElementSibling,button=form.querySelector('button');
 let revision=0;
 const devices=form.elements.device_index,classes=form.elements.device_class;
 const assignment=form.querySelector('[data-class-assignment]');
 const selected=()=>review.assignments?.[Number(devices.value)];
 const describe=()=>{
  const current=selected();
  if(!assignment||!current)return;
  const changed=classes.value!==(current.device_class||'');
  assignment.innerHTML=`<p class="help">Saved class · ${esc(current.device_class||'Unassigned')}</p>`+
   (!current.eligible?'<p class="help">Assignment requires a connected device with a plugin and identifiers.</p>':
    changed?`<button type="button" data-assign>${classes.value?'Use class in reports':'Clear saved class'}</button>`:'');
  const assign=assignment.querySelector('[data-assign]');
  if(!assign)return;
  assign.onclick=()=>{
   const index=Number(devices.value),choice=classes.value||null;
   assignment.innerHTML=`<p>${esc(devices.selectedOptions[0].textContent)} · ${choice?'Use '+esc(choice)+' in compliance reports':'Remove class from reports'}?</p>
    <div class="actions"><button type="button" data-confirm>Confirm class change</button><button type="button" data-cancel>Cancel</button></div>`;
   assignment.querySelector('[data-cancel]').onclick=describe;
   assignment.querySelector('[data-confirm]').onclick=async()=>{
    revision+=1;
    const buttons=[...form.querySelectorAll('button,select')];
    buttons.forEach(b=>b.disabled=true);
    result.textContent='Saving class…';
    try{
     const saved=await api('/hosts/'+encodeURIComponent(host.id)+'/firmware/device-class','PUT',{
      device_index:index,device_class:choice,saved_review:review.token});
     if(!request.active()||!form.isConnected)return;
     if(!saved.policy_review){result.textContent='Inventory changed. Reopen the saved inventory.';return;}
     review=saved.policy_review;
     devices.disabled=classes.disabled=button.disabled=false;
     describe();
     result.textContent=choice?'Class saved for reports.':'Saved class cleared.';
    }catch(error){
     if(!request.active()||!form.isConnected)return;
     result.textContent=error.message;
     if(error.status!==409){buttons.forEach(b=>b.disabled=false);describe();}
    }
   };
  };
 };
 function chooseDevice(){
  classes.value=selected()?.device_class||'';
  describe();
 }
 chooseDevice();
 form.onchange=event=>{
  revision+=1;result.textContent='';button.disabled=false;
  if(event.target===devices)chooseDevice();else describe();
 };
 form.onsubmit=async event=>{
  event.preventDefault();
  revision+=1;
  const current=revision,params=new URLSearchParams(new FormData(form));
  params.set('saved_review',review.token);
  params.set('host_id',host.id);
  button.disabled=true;result.textContent='Checking saved version…';
  try{
   const data=await api('/firmware/policies/preview?'+params);
   if(!request.active()||current!==revision||!form.isConnected)return;
   const record=data.assessment,policy=data.effective;
   const requirements=[policy.min_version&&'Minimum '+policy.min_version,policy.pin_version&&'Pinned '+policy.pin_version].filter(Boolean);
   const labels={verified_compliant:'Meets version policy',noncompliant:'Does not meet policy',no_policy:'No version requirement',policy_conflict:'Policy conflict',exempt:'Exempt',unsupported:'Unsupported device',pending_activation:'Pending activation',stale_unknown:'Cannot verify'};
   const reasons=[...record.reasons,...data.conflicts].map(text=>text.replaceAll('_',' '));
   result.innerHTML=`<p><strong>${esc(labels[record.category]||'Cannot verify')}</strong> · Installed ${esc(record.installed_version||'unknown')}</p>
    ${requirements.length?'<p>'+esc(requirements.join(' · '))+'</p>':''}
    ${reasons.length?'<p>'+esc(reasons.join(' · '))+'</p>':''}
    ${policy.approved_channels?.length?'<dl class="server-facts">'+serverFact('Effective channels',policy.approved_channels.join(' · '))+'</dl>':''}
    ${policy.deferred_active?'<p>Deferred until '+esc(date(policy.deferred_until))+'</p>':''}
    ${policy.excluded?'<p>Excluded by '+esc(policy.excluded_by.join(' · '))+'</p>':''}
    <p class="help">Applied layers · ${esc(data.layers_applied.map(layer=>layer.layer).join(' → ')||'None')}</p>`;
  }catch(error){if(current===revision)result.textContent=error.message;}
  finally{if(current===revision)button.disabled=false;}
 };
}

async function serverFirmware(host,saved=null,offset=0,historySearch=''){
 modal('Firmware · '+host.name,'<p role="status">Reading devices and cached updates from fwupd…</p>');
 const request=modalRequest(),body=$('#modal-body');
 try{
  const result=saved?saved.evidence:await api('/hosts/'+encodeURIComponent(host.id)+'/firmware/inventory');
  if(!request.active()||!$('#modal').open)return;
  function savedHeader(){
   if(!saved)return;
   const header=document.createElement('div');
   header.innerHTML=`<button>${saved.id?'Back to firmware history':'Back to fleet firmware'}</button><p class="${saved.stale?'notice':'help'}">${saved.stale?'Stale or unavailable · ':''}${saved.id?'Historical attempt':'Latest attempt'} · ${esc(saved.outcome.replaceAll('_',' '))} · ${date(saved.attempted)}</p>`;
   header.querySelector('button').onclick=()=>saved.id?firmwareHistory(host,offset,historySearch):fleetFirmware(offset);
   body.prepend(header);
  }
  if(!result){body.textContent='No saved firmware inventory for this server.';savedHeader();return;}
  const labels={pending_activation:'Pending activation',verified_current:'Verified current',update_available:'Update available',blocked_requirements:'Blocked by requirements',disconnected:'Disconnected',no_vendor_support:'No provider support',no_matching_release:'No matching release in cache',stale_unknown:'Unknown · check the device and catalog',collection_failed:'Collection failed'};
  const {classification,collection}=result,devices=classification.devices;
  const count=devices.filter(d=>d.status==='update_available').length;
  const problems=[collection.reason||classification.reason,!collection.reason&&collection.updates_reason].filter(Boolean);
  function reference(id){
   return /^CVE-[0-9]{4}-[0-9]{4,7}$/.test(id)?'<a href="https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(id)+'" target="_blank" rel="noopener noreferrer">'+esc(id)+'</a>':esc(id);
  }
  function firmwareAdvisories(){
   if(saved)return '';
   const report=result.advisories;
   if(!report)return '<p class="help">Advisory assessment unavailable. Verify the current server helper and check both device and update listings.</p>';
   const states={fixed_installed:'Fix version reached',exposed_fix_available:'Fix offered',exposed_fix_blocked:'Fix blocked',exposed_fix_not_offered:'Fix not offered',unknown:'Unknown'};
   const coverage={published:'Published references',unknown:'Unknown coverage',no_provider_coverage:'No provider coverage',no_published_advisories:'No published references',no_release_metadata:'No release metadata'};
   return `<details class="firmware-advisories"><summary>Firmware advisories · ${report.complete?'Listings assessed':'Partial assessment'}</summary>
    <p class="help">${esc(report.disclaimer)} Catalog freshness is unverified.</p>
    ${report.devices.map(d=>`<details><summary>${esc(d.name||d.device_id||'Unknown device')} · ${esc(coverage[d.coverage]||'Unknown')} (${d.references.length})</summary>
     <p>Installed · ${esc(d.version||'Unknown')}</p>
     ${d.partial?'<p>Incomplete evidence. Unverified or rejected identifiers cannot establish a fix.</p>':''}
     ${d.omitted?'<p>Additional references omitted · '+esc(String(d.omitted))+'</p>':''}
     ${d.references.map(r=>`<p>${reference(r.id)} · ${esc(states[r.state]||'Unknown')}
      ${r.fixed_in?'<br>Fixed in '+esc(r.fixed_in)+' · '+esc(r.remote||'Unknown source'):''}
      ${r.reason?'<br>'+esc(r.reason):''}</p>`).join('')}</details>`).join('')}</details>`;
  }
  function release(r){
   return `<li><strong>${esc(r.version)}</strong> · ${esc(r.remote||'Unknown source')} · ${esc(r.urgency||'Unknown')} urgency
    ${r.requires_reboot?' · Reboot required':''}
    <div>${esc(r.summary||'')}</div>
    <details><summary>Release details</summary>
    <p>Release ID ${esc(r.release_id||'unknown')} · Branch ${esc(r.branch||'unknown')} · Protocol ${esc(r.protocol||'unknown')}</p>
    ${r.notes?'<p>Release notes · '+esc(r.notes)+'</p>':''}
    ${r.issues?.length?'<p>Release references · '+r.issues.map(id=>r.flags.includes('trusted-metadata')?reference(id):esc(id)+' (unverified)').join(', ')+'</p>':''}
    ${r.update_message?'<p>Update instructions · '+esc(r.update_message)+'</p>':''}
    ${r.detach_caption?'<p>Device instructions · '+esc(r.detach_caption)+'</p>':''}
    ${r.battery_threshold?'<p>Minimum battery · '+esc(r.battery_threshold)+'%</p>':''}
    ${r.size_bytes?'<p>Release size · '+esc(Number(r.size_bytes).toLocaleString())+' bytes</p>':''}
    ${r.install_duration>0?'<p>Estimated installation · '+esc(r.install_duration)+' seconds</p>':''}
    <p>Flags · ${esc(r.flags.join(', ')||'None reported')}</p>
    <p class="help">Check vendor requirements before installation. The provider may omit prerequisite versions.</p>
    <p>Checksums · ${esc(r.checksums.join(', ')||'None reported')}</p></details></li>`;
  }
  const byId=new Map(devices.map(d=>[d.device_id,d]));
  const groups=new Map();
  for(const d of devices)if(d.composite_group){
   if(!groups.has(d.composite_group))groups.set(d.composite_group,[]);
   groups.get(d.composite_group).push(d.name||d.device_id);
  }
  const requirements={'require-ac':'Connect external power','needs-bootloader':'Bootloader mode required',
   'install-all-releases':'Install every intermediate release in provider order',
   'backup-before-install':'Back up device firmware before updating',
   'only-version-upgrade':'Upgrade only','only-explicit-updates':'Explicit version selection required',
   'wait-for-replug':'Reconnect the device when prompted','another-write-required':'Another write is required'};
  function device(d){
   const parent=d.parent_state==='resolved'?byId.get(d.parent_id):null;
   const group=groups.get(d.composite_group);
   const steps=(d.requirements||[]).filter(k=>Object.hasOwn(requirements,k)).map(k=>requirements[k]);
   return `<article class="card">
    <strong>${esc(d.name||d.plugin||'Unnamed device')}</strong> <span class="badge">${esc(labels[d.status]||'Unknown')}</span>
    <p>${esc(d.vendor||'Unknown vendor')} · Installed ${esc(d.version||'unknown')} · ${esc(d.plugin||'Unknown plugin')}${d.update_state?' · '+esc(d.update_state):''}</p>
    ${d.status==='pending_activation'?'<p>Staged version · '+esc(d.staged_version||'Unconfirmed')+'</p>':''}
    ${d.update_state==='needs-reboot'?'<p>Reboot required to activate. Verify the running version afterward.</p>':d.flags.includes('needs-reboot')?'<p>Updates to this device require a reboot.</p>':''}
    ${steps.length?'<p>Requirements · '+esc(steps.join(' · '))+'</p>':''}
    ${d.flags.includes('locked')?'<p class="notice">Device locked. Check with the vendor before planning an update.</p>':''}
    ${d.problems?.length?'<p class="notice">Provider blockers · '+esc(d.problems.join(', '))+'</p>':''}
    ${d.flags.includes('needs-shutdown')?'<p>Power off after updating to activate.</p>':''}
    ${d.flags.includes('needs-activation')?'<p>Separate activation required.</p>':''}
    ${d.available_releases.length?'<ul>'+d.available_releases.map(release).join('')+'</ul>':''}
    <details><summary>Device details</summary><p>Device ID · ${esc(d.device_id||'Unknown')}</p>
    ${d.parent_id?'<p>Parent · '+esc(parent?.name||d.parent_id)+(parent?' · '+esc(parent.version||'Unknown version'):d.parent_state==='cycle'?' · Cycle detected':' · Unresolved')+'</p>':''}
    ${group?'<p>Related components · '+esc(group.slice(0,12).join(', '))+(group.length>12?' and '+(group.length-12)+' more':'')+'</p><p class="help">This group does not determine installation order.</p>':''}
    <p>Version format · ${esc(d.version_format||'Unknown')} · Update protocols · ${esc(d.protocols?.join(', ')||'Unknown')}</p>
    <p>GUIDs · ${esc(d.guids.join(', ')||'None reported')}</p><p>Flags · ${esc(d.flags.join(', ')||'None reported')}</p></details></article>`;
  }
  function runtimeDetails(){
   const info=result.runtime;
   if(info?.version!==1)return '<p class="help">Runtime details unavailable for this observation.</p>';
   const entries=info.plugins?Object.entries(info.plugins).sort(([a],[b])=>a.localeCompare(b)):null;
   const versions=`<p>fwupd daemon · ${esc(info.daemon||'Unknown')}<br>Client library · ${esc(info.runtime||'Unknown')}<br>Client build · ${esc(info.compile||'Unknown')}</p>`;
   if(!entries)return versions+'<p>Plugin inventory unavailable.</p>';
   if(!entries.length)return versions+'<p>No plugins listed.</p>';
   return versions+`<details><summary>Reported plugins (${entries.length})</summary>
    <p class="help">Includes disabled and test plugins. A listed plugin does not establish hardware support.</p>
    <label>Filter plugins <input type="search" data-plugin-filter placeholder="Name or flag"></label>
    <p role="status" data-plugin-count>${entries.length} of ${entries.length} plugins</p>
    <ul data-plugin-list>${entries.map(([name,flags])=>'<li><strong>'+esc(name)+'</strong> · '+esc(flags.join(', ')||'No flags')+'</li>').join('')}</ul></details>`;
  }
  function observationChanges(){
   const comparison=result.comparison;
   if(!comparison?.changes?.length)return '';
   const names=new Map(devices.map(d=>[d.device_id,d.name]));
   const descriptions={new_id:'New device ID',identity_changed:'Identity details changed. Check the device before comparing versions.',
    version_uncertain:'Version evidence changed. Device or version details are incomplete.'};
   return `<details><summary>Changes since ${date(comparison.observed_at)} (${comparison.changes.length})</summary>
    <p class="help">Compared with the previous saved device list. A changed version does not confirm a successful update.</p>
    <ul>${comparison.changes.map(change=>{
     const name=names.get(change.device_id);
     const text=change.kind==='version_changed'?esc(change.before)+' → '+esc(change.after):
      Object.hasOwn(descriptions,change.kind)?descriptions[change.kind]:'Review device details';
     return '<li><strong>'+esc(name||change.device_id)+'</strong> · '+text+
      (name?'<br><small>'+esc(change.device_id)+'</small>':'')+'</li>';
    }).join('')}</ul></details>`;
  }
  function catalogs(){
   if(!result.catalogs?.length)return '<p class="help">Catalog age unknown.</p>';
   return `<details><summary>Catalog age at collection</summary><ul>${result.catalogs.map(c=>{
    const age=c.metadata_age_seconds;
    const elapsed=age==null?'':age<3600?' · under an hour':' · '+Math.floor(age/3600)+' h';
    const setting=value=>value===true?'on':value===false?'off':'unknown';
    const trust=c.trust==='review_required'?'Review required':c.trust==='untrusted'?'Untrusted':'Trust unknown';
    return '<li><strong>'+esc(c.id)+'</strong> · '+esc(c.kind)+' · '+esc(c.metadata_status.replaceAll('_',' '))+elapsed+
     '<br>Signature format · '+esc(c.signing||'unknown')+' · '+trust+
     '<br>Approval required · '+setting(c.approval_required)+
     '<br>Automatic reports · '+setting(c.automatic_reports)+' · Automatic security reports · '+setting(c.automatic_security_reports)+'</li>';
   }).join('')}</ul><p>These settings describe fwupd at collection time. Mr Patchy has not verified these signatures or confirmed a successful refresh.</p></details>`;
  }
  function operationChecks(){
   const checks=result.operation_checks;
   if(checks?.version!==1||!checks.operations)return '<p class="help">Operation checks unavailable for this observation.</p>';
   const ops=checks.operations,ctx=result.context;
   const environments={container:'Container',vm:'Virtual machine',none_detected:'No virtualization detected'};
   const plugins=[...new Set(devices.map(d=>d.plugin).filter(Boolean))].sort();
   const platform=ctx?.version===1?`<p>${esc([ctx.id,ctx.version_id].filter(Boolean).join(' ')||'Unknown OS')} · ${esc(ctx.architecture||'Unknown architecture')} · ${Object.hasOwn(environments,ctx.environment)?environments[ctx.environment]:'Unknown environment'}</p>
    <p>fwupd service before collection · ${esc(ctx.service||'Unknown')}</p>`:'<p>Platform details unavailable for this observation.</p>';
   const states={no_match:'No unique pending match',not_probed:'Not checked',ok:'Listing received',empty:'Empty listing',missing_tool:'Tool missing',permission_denied:'Permission denied',
    daemon_unavailable:'Service unavailable',not_collected:'Not run',nothing_to_do:'No listing returned',
    incomplete_inventory:'Incomplete device identities',inconsistent:'Listings disagree',timeout:'Timed out',
    output_limit:'Response too large',invalid_json:'Invalid response',malformed_output:'Invalid listing',
    empty_output:'No output',failed:'Failed'};
   const label=op=>Object.hasOwn(states,ops[op])?states[ops[op]]:'Unknown';
   return `<details><summary>Operation checks at collection</summary>
    ${platform}
    ${runtimeDetails()}
    <p>Device plugins · ${esc(plugins.join(', ')||'None reported')}</p>
    <p>Device inventory · ${label('enumerate')}<br>Cached updates · ${label('discover')}</p>
    <p class="help">Pending history · ${label('history')}. This view cannot stage or install updates.</p></details>`;
  }
  const review=saved&&!saved.id&&!saved.stale?saved.policy_review:null;
  const reviewForm=review?`<details class="firmware-policy-review"><summary>Review installed firmware against policy</summary>
   <p class="help">Choose a saved device. Checking a version previews the selection. Saving a class changes compliance reports for this device. This check cannot approve or install an update.</p>
   <form><label>Saved device<select name="device_index">${devices.map((d,i)=>`<option value="${i}">${esc(d.name||'Device')} · ${esc(d.version||'Unknown version')} · ${esc(d.device_id)}</option>`).join('')}</select></label>
   <label>Apply policy<select name="device_class"><option value="">Fleet and server only</option>${review.classes.map(c=>`<option value="${esc(c)}">Include class · ${esc(c)}</option>`).join('')}</select></label>
   <button type="submit">Check version</button>${review.assignments?'<div data-class-assignment></div>':''}</form><div role="status"></div></details>`:'';
  body.innerHTML=`<section class="firmware-inventory">
   <p class="help">fwupd · Observed ${date(result.observed_at)} · Read only. Observation age describes the device scan. Catalog freshness is unverified.</p>
   ${reviewForm}
   ${!saved?`<details><summary>Host security</summary><p class="help">Read current fwupd measurements. This does not apply fixes or submit a report.</p>
    <button type="button" data-read-hsi>Read security attributes</button><div role="status"></div></details>`:''}
   ${!saved?`<details><summary>BIOS and UEFI settings</summary><p class="help">Read only. Sensitive and free-text values are withheld. Nothing is saved or changed.</p>
    <button type="button" data-read-bios>Read BIOS settings</button><div role="status"></div></details>`:''}
   ${observationChanges()}
   ${catalogs()}
   ${operationChecks()}
   ${firmwareAdvisories()}
   ${result.missing_since_previous?.length?'<details><summary>Missing since previous observation ('+result.missing_since_previous.length+')</summary><p>'+esc(result.missing_since_previous.join(', '))+'</p></details>':''}
   ${problems.length?'<p class="notice">'+esc(problems.join(' · '))+'. Check fwupd availability and permissions on this server.</p>':''}
   ${devices.length?'<p>'+devices.length+' devices · '+count+' with available updates</p>':'<p>No devices reported.</p>'}
   ${[...devices].sort((a,b)=>Number(b.status==='pending_activation'||!!b.available_releases.length)-Number(a.status==='pending_activation'||!!a.available_releases.length)).map(device).join('')}
  </section>`;
  const bios=body.querySelector('[data-read-bios]');
  if(bios)bios.onclick=()=>showFirmwareBios(bios,host,request);
  const security=body.querySelector('[data-read-hsi]');
  if(security)security.onclick=()=>showFirmwareSecurity(security,host,request);
  if(review)savedFirmwareReview(body.querySelector('.firmware-policy-review form'),review,host,request);
  const filter=body.querySelector('[data-plugin-filter]');
  if(filter)filter.oninput=()=>{
   const rows=body.querySelectorAll('[data-plugin-list] li'),term=filter.value.trim().toLowerCase();
   let count=0;
   for(const row of rows){
    row.hidden=!row.textContent.toLowerCase().includes(term);
    if(!row.hidden)count+=1;
   }
   body.querySelector('[data-plugin-count]').textContent=count+' of '+rows.length+' plugins';
  };
  savedHeader();
 }catch(error){
  if(request.active()&&$('#modal').open)body.textContent='Firmware inventory unavailable. Check the server connection and agent version.';
 }finally{
  if(!saved&&request.active()&&$('#modal').open)addPiStatus(body,host,request);
 }
}

const SERVER_SECTION_GROUPS=[
 {title:'Updates & history',ids:['patching','history','repositories']},
 {title:'Investigations & evidence',ids:['investigations','ai','integrity','startup','files']},
 {title:'Server administration',ids:['connection','agent','maintenance']}
];
const serverLink=(id,tab='overview')=>'#servers/'+encodeURIComponent(id)+'/'+tab;

function serverPagination(root,offset,more,load,size=50){
 const pager=document.createElement('div');pager.className='actions server-pagination';
 pager.innerHTML=`<button ${offset?'':'disabled'}>Previous</button><span class="help">Page ${Math.floor(offset/size)+1}</span><button ${more?'':'disabled'}>Next</button>`;
 const buttons=pager.querySelectorAll('button');
 for(const [button,next] of [[buttons[0],Math.max(0,offset-size)],[buttons[1],offset+size]])button.onclick=async()=>{buttons.forEach(b=>b.disabled=true);try{await load(next);}catch(error){if(root.isConnected){buttons[0].disabled=!offset;buttons[1].disabled=!more;toast(error.message);}}};
 root.append(pager);
}

async function serverWorkspace(revision,quiet=false){
 const parts=location.hash.slice(1).split('/');let id;
 try{id=decodeURIComponent(parts[1]||'');}catch{id='';}
 let h=hosts.find(item=>item.id===id);const root=$('#content');
 if(!h&&isAdmin()){try{const data=await api('/hosts/'+encodeURIComponent(id)+'/summary');if(!currentView(revision,'servers'))return;h={...data.host,architecture:data.system.architecture,package_manager:data.system.package_manager};}catch(error){if(!currentView(revision,'servers'))return;}}
 if(!h){root.innerHTML=heading('Server not found.','This server may have been removed, or the link is invalid.')+'<a class="button" href="#servers">← All servers</a>';return;}
 selected=id;
 let tab=parts[2]||'overview';if(!SERVER_TABS.some(t=>t[0]===tab)){tab='overview';history.replaceState(null,'',serverLink(id));}
 const inactive=h.enabled===false||Boolean(h.deleted_at);
 const allowed=inactive?['overview','settings','history','ai','patching','security','findings','startup','files',...(isAdmin()?['investigations']:[]),...(!h.deleted_at?['connection']:[])]:SERVER_TABS.map(t=>t[0]);
 if(!allowed.includes(tab)){tab='overview';history.replaceState(null,'',serverLink(id));}
 const entry=SERVER_TABS.find(t=>t[0]===tab);
 const tabs=SERVER_TABS.filter(t=>(!t[2]||isAdmin())&&allowed.includes(t[0]));
 $('#breadcrumb').textContent='Workspace / Servers / '+h.name+' / '+entry[1];document.title=h.name+' · '+entry[1]+' · Mr Patchy';
 const previous=quiet && tab==='overview' && root.querySelector('#server-workspace-select')?.value===id
  ? root.querySelector('#server-tab-body') : null;
 root.innerHTML=`<div class="server-back"><a href="#servers">← All servers</a></div>`+
 heading(esc(h.name)+PatchyUI.upgradeBadge(h,true),esc(`${PatchyUI.endpoint(h.address,h.port)} · ${h.architecture||'Architecture not reported'}`),`<span>${badge(h.state)}</span><label class="server-switch"><select id="server-workspace-select" aria-label="Switch server">${hosts.map(item=>`<option value="${esc(item.id)}" ${item.id===id?'selected':''}>${esc(item.name)}</option>`).join('')}</select></label>`+(isAdmin()&&!h.deleted_at&&tab!=='settings'?`<a class="button" href="${serverLink(id,'settings')}">Server settings</a><details class="lifecycle-actions server-command"><summary>Server actions</summary><div class="actions">${inactive?'':'<button id="server-firmware">Firmware inventory</button>'}<button data-host-lifecycle="${esc(h.id)}">${h.enabled===false?'Enable':'Disable'} server</button><button data-host-delete="${esc(h.id)}">Delete server</button></div></details>`:''))+
 (inactive?`<div class="notice">${h.deleted_at?'Deleted from the managed fleet. Local SSH credentials were removed; these records are retained for review.':'Management disabled. Polling, queued operations, scheduled work and host AI requests are suspended. Existing remote agents and services continue running.'}</div>`:'')+
 (inactive?'':patchAttention.has(id)?patchAttentionNotice(patchAttention.get(id),id):patchAttentionUnavailable())+
 `<nav class="server-tabs section-navigation" aria-label="Server sections">${PatchyUI.sectionNavigation(tabs,tab,key=>serverLink(id,key),['overview','packages','findings','security','settings'],SERVER_SECTION_GROUPS)}</nav><section id="server-tab-content" aria-label="${entry[1]}"><h2>${entry[1]}</h2><div id="server-tab-body">${PatchyUI.loading()}</div></section>${isAdmin()&&!['startup','findings'].includes(tab)?'<section id="server-ai-policy" class="card"></section>':''}`;
 root.querySelector('.heading').classList.add('server-workbench-heading');
 const menu=root.querySelector('.server-command');
 if(menu)menu.onkeydown=event=>{
  if(event.key==='Escape'&&menu.open){event.preventDefault();menu.open=false;menu.querySelector('summary').focus();}
 };
 const firmware=root.querySelector('#server-firmware');
 if(firmware)firmware.onclick=()=>serverFirmware(h);
 if(tab==='overview'){const panel=document.createElement('section');panel.className='card';panel.dataset.serverAsset='';$('#server-tab-content').insertBefore(panel,$('#server-tab-body'));serverAssetPanel(panel,h);}
 $('#server-workspace-select').onchange=event=>{const detail=(tab==='overview'&&['system','patching'].includes(parts[3])||tab==='startup'&&['files','coverage','conflicts'].includes(parts[3])||tab==='history'&&['inventory','observations'].includes(parts[3]))?'/'+parts[3]:'';location.hash=serverLink(event.target.value,tab+detail);};
 const body=$('#server-tab-body'),context={root:body,hostId:id,host:h,previous};
 const panel=$('#server-ai-policy');
 if(panel)renderServerAIPolicy(panel,id,Boolean(h.deleted_at)).catch(error=>{if(panel.isConnected)panel.innerHTML=PatchyUI.error('Unable to load server policy',esc(error.message));});
 if(h.deleted_at&&!hosts.some(item=>item.id===id)){const option=document.createElement('option');option.value=id;option.textContent=h.name+' (deleted)';option.selected=true;$('#server-workspace-select').append(option);}
 if(entry[2]&&!isAdmin()){body.innerHTML=PatchyUI.error('Administrator access required','Your role can view the monitoring tabs for this server.',`<a class="button" href="${serverLink(id)}">Server overview</a>`);return;}
 try{
  const views={overview:serverOverview,settings:serverSettings,connection:serverConnection,agent:serverAgent,packages,patching:serverPatching,investigations,ai:aiDiagnostics,history:serverHistory,repositories,maintenance:serverMaintenance,security:serverSecurity,integrity:serverIntegrity,findings:serverIntegrityFindings,startup:startupFiles,files:serverFileStatus};
  if(inactive&&tab==='security')await retainedSecurity(revision,context);else await views[tab](revision,context);
 }catch(error){if(currentView(revision,'servers')&&body.isConnected){body.innerHTML=PatchyUI.error('Unable to load this server tab',esc(error.message),'<button id="retry-server-tab">Retry</button>');$('#retry-server-tab').onclick=render;}}
}

function serverAssetPanel(panel,host){
 const asset=host.asset||{};
 panel.innerHTML=`<h3>Asset details</h3><dl class="server-facts asset-facts">${serverFact('Tags',(asset.tags||[]).join(', ')||'Not set')}${serverFact('Site',asset.site||'Not set')}${serverFact('Rollout service',asset.service||'Not set')}${serverFact('Owner',asset.owner||'Not set')}${serverFact('Environment',asset.environment||'Not set')}${serverFact('Criticality',asset.criticality||'Not set')}</dl><p class="help">Descriptive information for identifying this server.</p>`+
  (isAdmin()&&host.enabled!==false&&!host.deleted_at?'<button type="button" data-asset-edit>Edit asset details</button>':'');
 const edit=panel.querySelector('[data-asset-edit]');
 if(edit)edit.onclick=()=>editServerAsset(host,panel);
}

function editServerAsset(host,panel){
 const asset=host.asset||{},expected=host.asset_revision||'';
 const options=(values,current)=>'<option value="">Not set</option>'+values.map(value=>`<option value="${value}" ${value===current?'selected':''}>${value}</option>`).join('');
 modal('Edit asset details',`<form id="server-asset-form"><p>Asset details for <strong>${esc(host.name)}</strong>.</p><label>Tags<input name="tags" value="${esc((asset.tags||[]).join(', '))}" maxlength="680" aria-describedby="asset-tags-help"></label><p class="help" id="asset-tags-help">Up to 20 tags, separated by commas. Use letters, digits, dots, underscores, colons or hyphens; tags are saved in lowercase.</p><div class="form-grid"><label>Site<input name="site" maxlength="64" value="${esc(asset.site||'')}"></label><label>Rollout service<input name="service" maxlength="64" value="${esc(asset.service||'')}" aria-describedby="asset-service-help"><span id="asset-service-help" class="help">Match the service name in rollout limits exactly. Leave blank if unknown.</span></label><label>Owner<input name="owner" maxlength="64" value="${esc(asset.owner||'')}"></label><label>Environment<select name="environment" aria-label="Environment">${options(['production','staging','development','test'],asset.environment)}</select></label><label>Criticality<select name="criticality" aria-label="Criticality">${options(['low','medium','high','critical'],asset.criticality)}</select></label></div><p class="help">Saving updates descriptive details and their audit history.</p><button type="submit" class="primary">Save asset details</button><p data-asset-feedback role="status" aria-live="polite"></p></form>`);
 const request=modalRequest(),form=$('#server-asset-form'),submit=form.querySelector('[type=submit]'),feedback=form.querySelector('[data-asset-feedback]');
 form.onsubmit=async event=>{
  event.preventDefault();submit.disabled=true;feedback.textContent='Saving asset details…';
  const fields=new FormData(form),value=Object.fromEntries(['site','service','owner','environment','criticality'].map(key=>[key,fields.get(key)]));
  value.tags=fields.get('tags').split(',').map(tag=>tag.trim()).filter(Boolean);
  try{
   const saved=await api('/hosts/'+encodeURIComponent(host.id)+'/asset','PUT',{asset:value,expected_revision:expected});
   if(!request.active())return;
   const restoreFocus=$('#modal').open;
   Object.assign(host,saved);for(const row of hosts)if(row.id===host.id)Object.assign(row,saved);
   if(panel.isConnected)serverAssetPanel(panel,host);
   request.close('Asset details saved');
   if(restoreFocus&&panel.isConnected)panel.querySelector('[data-asset-edit]')?.focus({preventScroll:true});
  }catch(error){if(request.active())feedback.textContent=error.message;}
  finally{if(request.active())submit.disabled=false;}
 };
}

function serverManagementPanel(host){
 if(!isAdmin())return '';
 if(host.deleted_at)return '<section class="card server-management" data-server-management><h3>Server management</h3><p>This server has been deleted from management. Its retained records are read-only; enroll a new server to manage it again.</p><a class="button" href="'+serverLink(host.id,'history')+'">View retained history</a></section>';
 const enabled=host.enabled!==false;
 return `<section class="card server-management" data-server-management><h3>Server management</h3><p>Manage <strong>${esc(host.name)}</strong>. Changes require administrator review and a reason.</p>
 <div class="server-management-option"><h4>${enabled?'Disable':'Enable'} management</h4><p class="help">${enabled?'Pause polling, queued operations, schedules and AI requests for this server. The remote agent and services keep running.':'Resume polling and approved future automation. Previously cancelled work will not restart.'}</p><button data-host-lifecycle="${esc(host.id)}">${enabled?'Disable':'Enable'} server</button></div>
 <div class="server-management-option server-delete-option"><h4>Remove from the managed fleet</h4><p class="help">Delete this server and remove its saved local credentials. Inventory, patching, AI and security history remain under Deleted servers. The remote agent stays installed. Running operations and unresolved recovery holds must be reconciled first.</p><button class="server-delete-button" data-host-delete="${esc(host.id)}">Delete server</button></div></section>`;
}

async function serverSettings(revision,{root,hostId,host}){
 if(!currentView(revision,'servers')||!root.isConnected)return;
 root.innerHTML=serverManagementPanel(host)+(!host.deleted_at?`<section class="card"><h3>More server settings</h3><div class="actions"><a class="button" href="${serverLink(hostId,'connection')}">Connection settings</a>${host.enabled===false?'':`<a class="button" href="${serverLink(hostId,'maintenance')}">Maintenance &amp; recovery</a><a class="button" href="${serverLink(hostId,'agent')}">Agent health</a>`}</div></section>`:'');
}

function spoolCard(spool,hostId){
 const note='<p class="help">Counters come from the latest stored agent telemetry. Backlog age and the last delivery acknowledgment use the agent’s clock. Rates compare consecutive reports from one spool. Retries count already stored batches received again. Check Agent health and connectivity if failed drains increase.</p>';
 if(!spool||spool.status==='unavailable')return `<section class="card" data-spool-health="unavailable"><h3>Agent event spool</h3><p class="help">${esc(spool?.reason||'Spool health could not be loaded.')} Absence of data is not evidence that no events were lost.</p>${note}</section>`;
 const q=spool.queue,l=spool.loss,num=value=>value==null?'Not reported':Number(value).toLocaleString();
 const lost=(l.dropped_batches||0)+(l.lost_observations||0)+(l.unclassified_batches||0);
 const reasons=Object.entries(l.by_reason).map(([name,item])=>`<li>${esc(name)}: ${num(item.batches)} batches, ${num(item.observations)} observations</li>`).join('');
 const age=spool.oldest_age_status==='available'?num(spool.oldest_age_seconds)+' seconds at agent report':spool.oldest_age_status==='empty'?'No pending observations':spool.oldest_age_status==='stale'?'Stale — await fresh telemetry':'Unavailable — '+(spool.oldest_age_reason||'This agent did not report backlog age.');
 const delivery=spool.delivery;
 const deliveryStatus=delivery?.status;
 const timestamp=delivery?.last_acknowledged_at;
 const validTimestamp=Number.isFinite(timestamp)&&timestamp>0&&Number.isFinite(new Date(timestamp*1000).getTime());
 const acknowledgedAt=validTimestamp?date(timestamp):null;
 const staleDelivery=deliveryStatus==='stale'?' (stale)':'';
 let lastDelivery='Unavailable from this agent report';
 if(deliveryStatus==='no_receipt')lastDelivery='No acknowledgment recorded yet';
 if(deliveryStatus==='available'&&acknowledgedAt)lastDelivery=acknowledgedAt;
 if(deliveryStatus==='stale')lastDelivery=(acknowledgedAt??'No acknowledgment recorded')+staleDelivery;
 const batchCount=delivery?.acknowledged_batches;
 const validBatchCount=Number.isSafeInteger(batchCount)&&batchCount>=0;
 const reportedDelivery=['available','no_receipt','stale'].includes(deliveryStatus);
 const acknowledgedBatches=reportedDelivery&&validBatchCount?num(batchCount)+staleDelivery:'Not reported';
 const flow=spool.flow;
 const rate=value=>value==null?'Awaiting comparable reports':num(value)+' observations/s';
 const flowFacts=flow?[
  ['Pending observations',num(flow.pending_observations)],['Ingest rate',rate(flow.ingest_per_second)],['Flush rate',rate(flow.flush_per_second)],
  ['Retried batches',num(flow.retry_batches)],['Failed drains',num(flow.failed_drains)],
  ...(flow.pressure_samples?.length?[['Recent usage (oldest first)',flow.pressure_samples.map(row=>num(row[1])+'%').join(' · ')]]:[]),
  ['Agent report',date(flow.reported_at)],['Controller receipt',date(flow.received_at)],
  ['Counter continuity',flow.clock_skew?'Clock mismatch — check time synchronization':flow.continuity],
  ['Spool replacements',num(flow.replacements)],['Lost observations across tracked spools',num(flow.observed_lost_observations)],
  ['Dropped batches across tracked spools',num(flow.observed_dropped_batches)],
  ['Observations lost to reserve (included in capacity)',num(flow.reserve_lost_observations)]
 ]:[];
 const lag=delivery?.oldest_batch_delay_ms;
 const disk=spool.storage;
 const ev=spool.evictions;
 const evictionFacts=ev&&ev.exec+ev.snapshot+ev.invalid>0?[
  ['Evicted batches since tracking began',num(ev.exec)+' eBPF exec · '+num(ev.snapshot)+' snapshot · '+num(ev.invalid)+' malformed']
 ]:[];
 const diskFacts=disk?[
  ['Spool files on disk',num(disk.allocated_bytes)+' bytes'+(spool.status==='stale'?' (stale)':'')],
  ['Database',num(disk.database_bytes)+' bytes'],
  ['WAL, shared memory and journal',num(disk.wal_bytes+disk.shared_memory_bytes+disk.journal_bytes)+' bytes'],
  ['Reusable database pages',disk.reusable_bytes==null?'Not reported':num(disk.reusable_bytes)+' bytes']
 ]:[['Spool files on disk','Not reported']];
 const facts=[['Oldest queued observation',age],['Oldest observation to acknowledgment',lag==null?'Not reported':num(lag)+' ms'+staleDelivery],...flowFacts,['Last acknowledged delivery',lastDelivery],['Acknowledged batches (current spool)',acknowledgedBatches],['Pending batches',num(q.pending_batches)],...diskFacts,...evictionFacts,['Queued bytes',num(q.queued_bytes)+' of '+num(q.capacity_bytes)],...(q.reserve&&q.reserve.reserve_bytes?[['Free-space reserve',num(q.reserve.reserve_bytes)+' bytes · '+(q.reserve.free_bytes==null?'free space not measured':num(q.reserve.free_bytes)+' free')],['Batches evicted for the reserve (cumulative)',num(q.reserve.evicted_batches)]]:[]),['Dropped batches (cumulative)',num(l.dropped_batches)],['Lost observations (cumulative)',num(l.lost_observations)],['Telemetry collected',date(spool.collected)]];
 return `<section class="card" data-spool-health="${esc(spool.status)}" data-spool-pressure="${esc(spool.pressure)}"><h3>Agent event spool</h3><p>${badge(spool.pressure)} <strong>${q.utilization_percent}%</strong> of capacity used${spool.status==='stale'?' · <strong>stale</strong> (check report age and clock synchronization)':''}</p><dl class="server-facts">${facts.map(([k,v])=>`<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>${spool.invalid_batches>0?`<div class="notice" role="alert">The latest scan found ${num(spool.invalid_batches)} malformed event batch(es). They remain queued and cannot be acknowledged. Preserve the database for review.</div>`:''}${spool.reserve_exhausted===true?'<div class="notice" role="alert">Free disk space is at or below the configured reserve. Check filesystem usage before more batches are evicted.</div>':''}${lost?`<div class="notice" role="status">Events have been lost on this server. Cumulative counts are kept until the agent resets them.<ul>${reasons}${l.unclassified_batches?`<li>unclassified: ${num(l.unclassified_batches)} batches</li>`:''}</ul></div>`:''}${spool.pressure==='warning'||spool.pressure==='critical'?`<div class="notice" role="alert">Spool use is ${esc(spool.pressure)}. Check <a href="${serverLink(hostId,'agent')}">Agent health</a> and the server's connection before the spool fills.</div>`:''}${note}</section>`;
}
const serverFact=(label,value)=>`<div><dt>${label}</dt><dd>${esc(value??'Not reported')}</dd></div>`;

async function serverOverview(revision,{root,hostId,previous}){
 const current=()=>currentView(revision,'servers') && root.isConnected;
 const requested=location.hash.slice(1).split('/')[3]||'summary';
 const section=['summary','system','patching'].includes(requested)?requested:'summary';
 if(section!==requested)history.replaceState(null,'',serverLink(hostId));
 const sections=[['summary','Summary'],['system','System & collector'],['patching','Patching status']];
 if(section!=='summary'){
  const label=sections.find(([key])=>key===section)[1];
  $('#breadcrumb').textContent+=' / '+label;
  document.title=label+' · '+document.title;
 }
 // The upgrade notice offers the same reviewed planning dialog as Servers → Manage; it starts nothing itself.
 root.addEventListener('click',event=>{if(event.target.closest&&event.target.closest('[data-plan-upgrade]')&&isAdmin()&&current())releasePanel(hostId);});
 root.innerHTML=`<nav class="overview-sections" aria-label="Overview pages">${sections.map(([key,label])=>`<a href="${serverLink(hostId,key==='summary'?'overview':'overview/'+key)}" ${key===section?'aria-current="page" class="active"':''}>${label}</a>`).join('')}</nav>`;

 // Each read owns its loading, failure and retry state. Keep the last completed
 // panel visible while polling and discard responses after navigation.
 async function loadPanel(key,label,path,format){
  const panel=document.createElement('div');
  panel.dataset.overviewPanel=key;
  const last=previous?.querySelector(`[data-overview-panel="${key}"][data-loaded]`);
  if(last&&key!=='reviews'){
   panel.replaceChildren(...last.childNodes);
   panel.dataset.loaded='';
  }
  root.append(panel);
  async function load(){
   if(!current() || panel.getAttribute('aria-busy')==='true')return;
   panel.setAttribute('aria-busy','true');
   panel.querySelector('.error-state')?.remove();
   if(!panel.hasAttribute('data-loaded')){
    panel.innerHTML=`<p class="card" role="status">Loading ${label}…</p>`;
   }
   try{
    const result=await api('/hosts/'+encodeURIComponent(hostId)+'/'+path,'GET',undefined,AbortSignal.timeout(30000));
    if(!current())return;
    panel.innerHTML=format(result);
    if(key==='reviews')bindPostureReview(panel,result,'/hosts/'+encodeURIComponent(hostId)+'/'+path,load,current);
    panel.dataset.loaded='';
   }catch(error){
    if(!current())return;
    let reason=error.name==='TimeoutError'?'The request timed out.':esc(error.message);
    if(panel.hasAttribute('data-loaded'))reason+=' Showing the previous result.';
    const retry=`<button type="button" data-retry>Retry ${label}</button>`;
    if(key==='spool' && !panel.hasAttribute('data-loaded')){
     panel.innerHTML=spoolCard(null,hostId);
     panel.firstElementChild.insertAdjacentHTML('beforeend',`<p role="alert">${reason}</p>${retry}`);
    }else{
     if(!panel.hasAttribute('data-loaded'))panel.replaceChildren();
     panel.insertAdjacentHTML('beforeend',PatchyUI.error('Unable to load '+label,reason,retry));
    }
    panel.querySelector('[data-retry]').onclick=load;
   }finally{panel.removeAttribute('aria-busy');}
  }
  await load();
 }
 const reads=[loadPanel('summary','server details','summary',data=>serverOverviewDetails(data,hostId,section))];
 if(section==='summary')reads.push(loadPanel('spool','spool health','spool-health',spool=>spoolCard(spool,hostId)));
 if(section==='system')reads.push(loadPanel('posture','SSH configuration','posture',sshPostureCard));
 if(section==='system')reads.push(loadPanel('workloads','container workloads','workloads',data=>workloadsCard(data,hostId)));
 if(section==='system')reads.push(loadPanel('python-dependencies','Python dependencies','python-dependencies',pythonDependenciesCard));
 if(isAdmin()&&section==='system')reads.push(loadPanel('reviews','posture exceptions','posture/reviews',postureReviewCard));
 if(section==='system')reads.push(loadPanel('checks','system policy checks','posture/checks',postureChecksCard));
 if(section==='system')reads.push(loadPanel('mac-posture','SELinux and AppArmor','posture/mac',macPostureCard));
 if(isAdmin()&&section==='summary'){const panel=document.createElement('section');panel.className='card file-status-panel';root.append(panel);fileStatusPanel(panel,hostId,current).catch(()=>{});}
 if(sessionStorage.getItem('mrpatchy-enrollment-success:'+currentUser.username)===hostId){
  const notice=document.createElement('div');notice.className='notice';notice.setAttribute('role','status');
  notice.textContent='Installation verified. Review current agent health and monitoring data below.';
  root.prepend(notice);
 }
 await Promise.all(reads);
}

function sshPostureCard(data){
 const states={pass:'Pass',fail:'Needs attention',unknown:'Unknown',not_applicable:'Not applicable'};
 return `<section class="card" data-ssh-posture><h3>SSH configuration</h3><p>${esc(data.coverage||'Global defaults only. No connection-specific Match evaluation.')}</p><p class="help">Collected: ${data.evidence_collected_at?esc(new Date(data.evidence_collected_at*1000).toLocaleString()):'Not available'} · Rule pack ${esc(data.version)}. Refreshes with scheduled inventory or an operator inventory refresh.</p><ul class="posture-rules">${(data.results||[]).map(row=>`<li class="card"><h4>${esc(row.setting)}</h4><p><strong>${esc(states[row.state]||'Unknown')}</strong></p><dl class="server-facts"><div><dt>Measured</dt><dd>${esc(row.measured??'Not available')}</dd></div><div><dt>Expected</dt><dd>${esc(row.expected)}</dd></div></dl><p class="help">${esc(row.reason)}</p>${row.remediation?`<p>${esc(row.remediation)}</p>`:''}</li>`).join('')}</ul><p class="help">These checks do not change server configuration.</p></section>`;
}

function workloadsCard(data,hostId){
 const apps=`<a class="button" href="/api/hosts/${encodeURIComponent(hostId)}/sbom?applications=true" download="application-inventory.cdx.json">Download application SBOM</a><p class="help">Includes host packages and available container, Python, npm and JAR records. Check collection times and coverage before sharing paths and versions.</p>`;
 const when=t=>t?esc(new Date(t*1000).toLocaleString()):'Not available';
 const ev=data.evidence,attempt=data.last_attempt||{};
 const runtimeText={accessible:'Read',inaccessible:'Not readable',not_installed:'Not installed',not_reported:'Did not report'};
 const states={current:'Current',stale:'Last verified report; latest collection failed',unavailable:'Not collected yet',not_collected:'Not collected yet'};
 const failure=data.failure?`<p class="notice" role="status">Latest collection ${when(attempt.at)}: ${esc(data.failure)} The last verified report is still shown.</p>`:'';
 if(!ev)return `<section class="card" data-workloads><h3>Container workloads</h3>${apps}<p><strong>${esc(states[data.state]||'Unknown')}</strong></p>${data.failure?`<p class="notice" role="status">${esc(data.failure)}</p>`:'<p class="help">Collected with the next inventory refresh.</p>'}<p class="help">${esc(data.coverage)}</p></section>`;
 const rows=(ev.workloads||[]).map(w=>`<tr><td>${esc(w.name)}</td><td>${esc(w.runtime)}</td><td>${w.state==='running'?'Running':'Stopped'}</td><td><code title="${esc(w.image_digest)}">${esc(w.image_digest.slice(0,19))}…</code></td><td>${w.image_tag?esc(w.image_tag):'<span class="help">No tag</span>'}</td></tr>`).join('');
 const table=rows?`<div class="table-wrap workload-table"><table><caption>Containers</caption><thead><tr><th scope="col">Name</th><th scope="col">Runtime</th><th scope="col">State</th><th scope="col">Image ID</th><th scope="col">Tag</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<p>No containers were reported by the readable runtimes.</p>';
 const runtimes=(ev.runtimes||[]).map(r=>`<div><dt>${esc(r.runtime)}</dt><dd>${esc(runtimeText[r.status]||'Unknown')}</dd></div>`).join('');
 return `<section class="card" data-workloads><h3>Container workloads</h3><p><strong>${esc(states[data.state]||'Unknown')}</strong></p>${failure}<p class="help">Collected: ${when(ev.collected_at)} · Refreshes with each inventory refresh. Read-only; nothing is started, stopped or pulled.</p><a class="button" href="/api/hosts/${encodeURIComponent(hostId)}/sbom?workloads=true" download="packages-and-containers.cdx.json">Download package and container SBOM</a><p class="help">Uses the last stored inventory. Image contents are unknown.</p>${apps}<dl class="server-facts">${runtimes}</dl>${table}${workloadChanges(ev)}<h4>Coverage gaps</h4><ul class="workload-gaps">${(ev.gaps||[]).map(g=>`<li>${esc(g)}</li>`).join('')}</ul><p class="help">${esc(data.coverage)}</p></section>`;
}

// Renders the stored comparison with the previous collection. Only the current
// report's containers can be named; earlier names and images are not retained.
function workloadChanges(ev){
 const heading='<h4>Changes since the previous collection</h4>',c=ev.changes;
 if(!c||typeof c!=='object')return `${heading}<p class="help" data-workload-changes="none">No previous collection is stored for comparison, so changes are not shown.</p>`;
 const list=v=>Array.isArray(v)?v.filter(k=>typeof k==='string'):[];
 const byKey=new Map((ev.workloads||[]).map(w=>[w.key,w]));
 const image=d=>`<code title="${esc(d)}">${esc(String(d).slice(0,19))}…</code>`;
 const earlier=key=>{const at=key.indexOf(':');return `${esc(key.slice(0,at))} container <code title="${esc(key.slice(at+1))}">${esc(key.slice(at+1,at+13))}</code>`;};
 const current=key=>{const w=byKey.get(key);return w?`<strong>${esc(w.name)}</strong> <span class="help">(${esc(w.runtime)}, ${w.state==='running'?'running':'stopped'}, image ${image(w.image_digest)})</span>`:earlier(key);};
 const pairs=(Array.isArray(c.replaced)?c.replaced:[]).filter(p=>Array.isArray(p)&&p.length===2&&p.every(k=>typeof k==='string'));
 const replacedOld=new Set(pairs.map(p=>p[0])),replacedNew=new Set(pairs.map(p=>p[1]));
 const items=[
  ...pairs.map(([was,now])=>`<li><span class="workload-change">Replaced</span> ${current(now)} is a new container with the same name. Previous container: ${earlier(was)}.</li>`),
  ...list(c.added).filter(k=>!replacedNew.has(k)).map(k=>`<li><span class="workload-change">Added</span> ${current(k)}</li>`),
  ...list(c.changed).map(k=>`<li><span class="workload-change">State or image changed</span> ${current(k)}. The earlier state and image are not retained.</li>`),
  ...list(c.removed).filter(k=>!replacedOld.has(k)).map(k=>`<li><span class="workload-change">No longer reported</span> ${earlier(k)}. Its earlier name and image are not retained.</li>`),
  ...Object.entries(c.retagged&&typeof c.retagged==='object'?c.retagged:{}).map(([tag,digests])=>`<li><span class="workload-change">Tag moved</span> <code>${esc(tag)}</code> now labels a newly seen image ID ${list(digests).map(image).join(', ')} on this server. This is not the registry's current resolution.</li>`),
 ];
 const partial=ev.truncated||(ev.runtimes||[]).some(r=>r.status!=='accessible'||r.incomplete);
 const scope=partial?'<p class="notice" role="note" data-workload-changes="partial">This comparison covers only the containers that readable runtimes reported. A container shown as no longer reported may still exist on a runtime that is not readable now, or past the listing limit.</p>':'';
 const body=items.length?`<ul class="workload-changes" data-workload-changes="list">${items.join('')}</ul>`:'<p data-workload-changes="empty">No container changes were found between this collection and the previous one. Changes that happened and reverted between collections are not observed.</p>';
 return `${heading}${scope}${body}`;
}

const PYTHON_DEPENDENCY_ROWS=200;
function pythonDependenciesCard(data){
 const when=t=>t?esc(new Date(t*1000).toLocaleString()):'Not available';
 const ev=data.evidence,attempt=data.last_attempt||{};
 const states={current:'Current',stale:'Last verified report; latest collection failed',unavailable:'Not collected yet',not_collected:'Not collected yet'};
 const head=`<h3>Python dependencies</h3><p><strong>${esc(states[data.state]||'Unknown')}</strong></p>`;
 if(!ev)return `<section class="card" data-python-dependencies>${head}${data.failure?`<p class="notice" role="status">${esc(data.failure)}</p>`:'<p class="help">Collected with the next inventory refresh.</p>'}<p class="help">${esc(data.coverage)}</p></section>`;
 const failure=data.failure?`<p class="notice" role="status">Latest collection ${when(attempt.at)}: ${esc(data.failure)} The last verified report is still shown.</p>`:'';
 const envStatus={accessible:'Read',inaccessible:'Not accessible',unreadable:'Unreadable'};
 const envs=ev.environments||[],components=ev.components||[];
 const envRows=envs.map(e=>`<tr><td><code>${esc(e.path)}</code></td><td>${e.scope==='workload'?'Workload '+esc(e.workload||''):'Host'}</td><td>${esc(envStatus[e.status]||'Unknown')}${e.truncated?' <span class="help">(incomplete)</span>':''}</td><td>${e.status==='accessible'?esc(e.components??0):'<span class="help">Unknown</span>'}</td></tr>`).join('');
 const envTable=envRows?`<div class="table-wrap python-dependency-table"><table><caption>Environments</caption><thead><tr><th scope="col">Path</th><th scope="col">Scope</th><th scope="col">Status</th><th scope="col">Packages</th></tr></thead><tbody>${envRows}</tbody></table></div>`:'';
 const paths=Object.fromEntries(envs.map(e=>[e.key,e.path]));
 const shown=components.slice(0,PYTHON_DEPENDENCY_ROWS);
 const rows=shown.map(c=>`<tr><td>${esc(c.name)}</td><td>${esc(c.version)}</td><td><code>${esc(paths[c.environment]??c.environment)}</code></td><td>${esc(c.format)}</td><td>${c.installer?esc(c.installer):'<span class="help">Not recorded</span>'}</td></tr>`).join('');
 const more=components.length>shown.length?`<p class="help" data-python-dependencies-hidden>Showing ${shown.length} of ${components.length} packages. ${components.length-shown.length} more are in the stored report and are not shown here.</p>`:'';
 const table=rows?`<div class="table-wrap python-dependency-table python-dependency-packages" tabindex="0" role="region" aria-label="Python packages"><table><caption>Packages</caption><thead><tr><th scope="col">Name</th><th scope="col">Version</th><th scope="col">Environment</th><th scope="col">Metadata</th><th scope="col">Installer</th></tr></thead><tbody>${rows}</tbody></table></div>${more}`:'<p>No Python packages were listed by the readable environments.</p>';
 return `<section class="card" data-python-dependencies>${head}${failure}<p class="help">Collected: ${when(ev.collected_at)} · Refreshes with each inventory refresh. Read-only; nothing is installed or run.</p>${envTable}${table}<h4>Coverage gaps</h4><ul class="python-dependency-gaps">${(ev.gaps||[]).map(g=>`<li>${esc(g)}</li>`).join('')}</ul><p class="help">${esc(data.coverage)}</p></section>`;
}
function postureReviewCard(data){
 const labels={open:'Open',pending:'Awaiting another administrator',accepted:'Accepted temporarily',expired:'Expired',reassess:'Needs reassessment'};
 const date=t=>esc(new Date(t*1000).toLocaleString());
 const row=(item,index)=>{
  const r=item.record,f=item.failure;
  const request=f&&['open','expired','reassess'].includes(item.state);
  return `<li class="card"><h4>${esc(item.rule)}</h4><strong>${esc(labels[item.state])}</strong>
   ${f?`<p>Measured <strong>${esc(f.measured)}</strong> · Expected ${esc(f.expected)}</p><p class="help">Collected ${date(f.collected_at)} · Rule version ${esc(f.rule_version)}</p>`:'<p>No current failure with this rule.</p>'}
   ${r?`<p>Requested by ${esc(r.owner)} · Expires ${date(r.expires_at)}</p><p>${esc(r.reason)}</p>${r.reviewer?`<p>Reviewed by ${esc(r.reviewer)}</p>`:''}`:''}
   <form data-review-index="${index}">
    ${request?`<label>Reason <input name="reason" maxlength="500" required placeholder="Omit sensitive data"></label><label>Duration in hours <input type="number" name="hours" required min="1" max="4320" value="24"></label><button value="request">Request exception</button>`:''}
    ${item.can_review?'<button value="approve">Approve exception</button>':''}
    ${r?'<button value="remove" formnovalidate>Remove request or exception</button>':''}
   </form></li>`;
 };
 return `<section class="card" data-posture-reviews><h3>Posture exceptions</h3>
  <p>${esc(data.open_failures)} open failures. Exceptions require another administrator and expire when the evidence changes or the approved time ends. Findings remain visible.</p>
  <p class="help">Requests and decisions are recorded in the audit history.</p><p role="status"></p>
  ${data.rows.length?`<ul class="posture-rules">${data.rows.map(row).join('')}</ul>`:''}</section>`;
}

function bindPostureReview(panel,data,path,reload,current){
 panel.onsubmit=async event=>{
  event.preventDefault();
  const form=event.target,item=data.rows[Number(form.dataset.reviewIndex)],action=event.submitter?.value;
  if(!current()||!item||!action||panel.dataset.saving)return;
  if(action==='remove'&&!confirm('Remove this request or exception? Any active failure will remain open.'))return;
  const body={action,revision:data.revision,rule:item.rule};
  if(action==='request'){body.reason=form.elements.reason.value.trim();body.hours=Number(form.elements.hours.value);}
  const status=panel.querySelector('[role=status]');
  panel.dataset.saving='true';
  status.textContent='Saving review…';
  try{
   await api(path,'POST',body);
   if(current()){panel.removeAttribute('data-loaded');panel.onsubmit=null;await reload();}
  }catch(error){if(current())status.textContent=error.message;}
  finally{delete panel.dataset.saving;}
 };
}

function postureChecksCard(data){
 const names={accounts:'Local accounts and SSH keys',sudo:'Sudo policy',firewall:'Host firewall',audit:'Audit and logging'};
 const states={pass:'Pass',fail:'Needs attention',unknown:'Unknown',not_applicable:'Not applicable'};
 const rule=r=>`<li class="card"><h5>${esc(r.setting.replaceAll('_',' '))}</h5><strong>${esc(states[r.state]||'Unknown')}</strong><dl class="server-facts"><div><dt>Measured</dt><dd>${esc(r.measured??'Unavailable')}</dd></div><div><dt>Expected</dt><dd>${esc(r.expected)}</dd></div></dl><p class="help">${esc(r.reason)}</p>${r.remediation?`<p>${esc(r.remediation)}</p>`:''}</li>`;
 const check=c=>`<details class="card" ${c.state==='fail'?'open':''}><summary><strong>${esc(names[c.ruleset]||c.ruleset)}</strong> · ${esc(states[c.state]||'Unknown')} · ${esc(c.counts.fail)} failed · ${esc(c.counts.unknown)} unknown</summary><p>${esc(c.coverage)}</p><p class="help">Rule pack ${esc(c.version)} · ${c.evidence_collected_at?'Collected '+esc(new Date(c.evidence_collected_at*1000).toLocaleString()):'No collection recorded'}</p><ul class="posture-rules">${c.results.map(rule).join('')}</ul></details>`;
 return `<section class="card" data-posture-checks><h3>System policy checks</h3><p class="help">Read-only results from the latest inventory. Refresh inventory to check again. Evidence expires after 24 hours.</p>${data.checks.map(check).join('')}</section>`;
}

function macPostureCard(data){
 const states={pass:'Pass',fail:'Needs attention',unknown:'Unknown',not_applicable:'Not applicable'};
 const labels={confinement:'Mandatory access control',selinux_mode:'SELinux runtime mode',selinux_config_mode:'SELinux boot mode',apparmor_enabled:'AppArmor',apparmor_profiles:'AppArmor profiles'};
 return `<section class="card" data-mac-posture><h3>SELinux and AppArmor</h3><p>${esc(data.coverage||'Runtime and configured confinement status only.')}</p><p class="help">Collected: ${data.evidence_collected_at?esc(new Date(data.evidence_collected_at*1000).toLocaleString()):'Not available'} · Rule pack ${esc(data.version)}. Refreshes with scheduled inventory or an operator inventory refresh.</p><ul class="posture-rules">${(data.results||[]).map(row=>`<li class="card"><h4>${esc(labels[row.setting]||row.setting)}</h4><p><strong>${esc(states[row.state]||'Unknown')}</strong></p><dl class="server-facts"><div><dt>Measured</dt><dd>${esc(row.measured??'Not available')}</dd></div><div><dt>Expected</dt><dd>${esc(row.expected)}</dd></div></dl><p class="help">${esc(row.reason)}</p>${row.remediation?`<p>${esc(row.remediation)}</p>`:''}</li>`).join('')}</ul><p class="help">These checks do not change server configuration.</p></section>`;
}

function lifecycleNextStep(h,lifecycle){
 const active=h.enabled!==false&&!h.deleted_at;
 const state=PatchyUI.upgradeState(h);
 const pi=lifecycle?.raspberry_pi_inventory||lifecycle?.vendor==='raspbian';
 const report=`<a href="${serverLink(h.id,'overview/system')}">Inspect OS report →</a>`;
 const refresh=active&&(isAdmin()||currentUser?.role==='operator')
  ?`<button type="button" data-operator data-action="refresh" data-id="${esc(h.id)}">Check repositories</button>`:'';
 if(pi)return `<p>Check which image is installed. For Raspberry Pi OS, back up your data and use a fresh image for a major upgrade.</p>
  <div class="actions">${report}<a href="https://www.raspberrypi.com/documentation/computers/os.html#upgrade-to-a-new-major-version" target="_blank" rel="noopener noreferrer">Raspberry Pi OS upgrade guide ↗</a></div>`;
 if(state){
  const label={available:'Upgrade available',unverified:'Upgrade path · offer not verified',not_offered:'Upgrade path · not offered yet'}[state];
  const plan=state!=='not_offered'&&active&&isAdmin()
   ?'<button type="button" class="primary" data-plan-upgrade>Review upgrade plan</button>':'';
  return `<p><strong>${label}</strong><br>${esc(PatchyUI.upgradeRoute(h))}</p>
   ${state!=='available'?'<p class="help">A repository check refreshes the upgrade offer.</p>':''}
   <div class="actions">${plan}${state!=='available'?refresh:''}${!plan?report:''}</div>`;
 }
 if(lifecycle?.state==='standard')return '';
 const reason=h.os_upgrade?.message||'No upgrade target has been verified for this server.';
 return `<p>${esc(reason)}</p><div class="actions">${report}${refresh}</div>`;
}
function rebootHealthReview(health,hostId){
 const link=`<a href="${serverLink(hostId,'maintenance')}">Review device health →</a>`;
 const title='<h4>Before rebooting</h4>';
 if(!health?.collected)return title+'<p>Health unknown. Refresh agent telemetry for this enrollment before scheduling a reboot.</p>'+link;
 const rows=[
  ['disk_available_percent','Root space available','Free root space and check for incomplete updates.'],
  ['inodes_available_percent','Root inodes available','Remove unneeded files and verify free inodes.'],
  ['memory_available_percent','Memory available','Check memory use and wait for load to settle.'],
  ['clock_synchronized','System clock','Restore time synchronization and verify the clock.'],
  ['cpu_pressure_avg60','CPU pressure (60s)','Review CPU load and wait for pressure to fall.'],
  ['memory_pressure_avg60','Memory pressure (60s)','Review memory demand and wait for pressure to fall.']
 ];
 const warnings=[],missing=[],facts=[];
 for(const [key,label,guide] of rows){
  const signal=health.signals?.[key];
  if(!signal||signal.status==='unknown'){missing.push(label);continue;}
  const value=key==='clock_synchronized'?(signal.value?'Synchronized':'Unsynchronized'):signal.value+'%';
  facts.push(serverFact(label,value));
  if(signal.status==='attention')warnings.push(`<li><strong>${label} · ${esc(value)}</strong> ${guide}</li>`);
 }
 return title+(warnings.length?`<p><strong>Resolve before rebooting</strong></p><ul>${warnings.join('')}</ul>`:'')+
  (missing.length?`<p>Unknown · ${missing.join(', ')}. Check agent coverage and refresh telemetry.</p>`:'')+
  `<details><summary>Agent readings · ${esc(date(health.collected))}</summary><dl class="server-facts">${facts.join('')}</dl>
  <p class="help">Review available capacity at or below ${esc(health.low_percent)}%, pressure at or above ${esc(health.pressure_percent)}% and any unsynchronized clock.</p></details>
  <p class="help">Advisory only. These readings cannot authorize or prevent a reboot.</p>${link}`;
}
function serverOverviewDetails(data,hostId,section){
 const {host:h,system,collector,counts,jobs,last_patch,lifecycle}=data;
 const reboot=data.reboot&&typeof data.reboot==='object'?data.reboot:{state:'not_reported',packages:[]};
 const rebootLabel={required:'Reboot required',not_required:'No reboot pending',not_reported:'Not reported'}[reboot.state]||'Not reported';
 const rebootPackages=reboot.state==='required'&&Array.isArray(reboot.packages)&&reboot.packages.length?`<p>Requested by: ${reboot.packages.map(name=>`<code>${esc(name)}</code>`).join(', ')}${reboot.packages_truncated?' and more':''}</p>`:'';
 const rebootCard=`<section class="card" data-reboot-state="${esc(reboot.state)}"><h3>Pending reboot</h3><p>${badge(reboot.state==='required'?'reboot required':reboot.state==='not_required'?'current':'unknown')} <strong>${esc(rebootLabel)}</strong></p><p>${esc(reboot.state==='required'?'Installed updates are not in effect until this server reboots. Mr Patchy does not reboot it from this view; schedule a reviewed reboot with patching policy.':reboot.state==='not_required'?'The last inventory reported no pending reboot.':'This server\'s agent has not reported pending-reboot state. Refresh after the agent is updated.')}</p>${rebootPackages}<dl class="server-facts">${serverFact('Reported',reboot.observed?date(reboot.observed):null)}</dl><p class="help">${esc(reboot.gap||'')}</p>${reboot.state==='required'&&isAdmin()&&h.enabled!==false&&!h.deleted_at?rebootHealthReview(reboot.health,hostId):''}</section>`;
 const os=typeof system.os==='string'?system.os:JSON.stringify(system.os||{});
 const fresh=h.last_seen&&Date.now()/1000-h.last_seen>=0&&Date.now()/1000-h.last_seen<120;
 const stats=`<div class="stats server-stats"><a class="stat" href="${serverLink(hostId,'packages')}"><label>Installed packages</label><strong>${counts.packages}</strong><small>${counts.held} held / version-locked</small></a><a class="stat accent" href="${serverLink(hostId,'patching')}"><label>Pending updates</label><strong>${counts.updates}</strong><small>${counts.overdue} past policy deadline</small></a><a class="stat" href="${serverLink(hostId,'investigations')}"><label>Unapproved behaviors</label><strong>${counts.unapproved}</strong><small>${counts.pending_ai} awaiting AI / retry</small></a><a class="stat ${h.integrity.length?'danger':''}" href="${serverLink(hostId,'findings')}"><label>Integrity findings</label><strong>${h.integrity.length}</strong><small>${fresh?'Recent server contact':'Server contact is stale, missing or future-dated'}</small></a></div>`;
 const lifecycleSource=['https://ubuntu.com/about/release-cycle','https://www.debian.org/releases/','https://wiki.almalinux.org/release-notes/'].includes(lifecycle?.source?.url)?`<a href="${esc(lifecycle.source.url)}" target="_blank" rel="noopener noreferrer">Reviewed vendor lifecycle source ↗</a>`:'';
 const lifecycleGaps=Array.isArray(lifecycle?.coverage_gaps)&&lifecycle.coverage_gaps.length?`<div class="notice"><strong>Coverage gaps</strong><ul>${lifecycle.coverage_gaps.map(item=>`<li>${esc(item)}</li>`).join('')}</ul></div>`:'';
 const lifecycleCard=`<section class="card" data-os-lifecycle="${esc(lifecycle?.state||'unknown')}"><h3>OS lifecycle</h3><p>${badge(lifecycle?.state||'unknown')} <strong>${esc(lifecycle?.label||'Lifecycle not verified')}</strong></p><p>${esc(lifecycle?.message||'No verified lifecycle assessment is available.')}</p>${lifecycleNextStep(h,lifecycle)}<dl class="server-facts">${serverFact('Release',lifecycle?.release)}${serverFact(lifecycle?.vendor==='AlmaLinux'?'Security maintenance through':'Standard support through',lifecycle?.standard_until)}${serverFact('Conditional support through',lifecycle?.extended_until)}${serverFact('Catalog reviewed',lifecycle?.catalog_reviewed)}</dl>${lifecycleGaps}<p class="help">Reviewing this status does not schedule or authorize an upgrade. ${lifecycleSource}</p></section>`;
 const summary=`${stats}<div class="server-grid"><section class="card"><h3>At a glance</h3><dl class="server-facts">${serverFact('Machine ID',system.machine_id)}${serverFact('Architecture',system.architecture)}${serverFact('Package manager',system.package_manager)}${serverFact('Last server contact',date(h.last_seen))}</dl><a class="button" href="${serverLink(hostId,'overview/system')}">System & collector details →</a></section>${lifecycleCard}${rebootCard}<section class="card server-overview-guide">${PatchyUI.mascot('working','server-guide-mascot')}<h3>A focused view of this server</h3><p class="help">Package counts and findings reflect stored observations. Missing or stale telemetry cannot establish that a server is healthy.</p><a class="button" href="${serverLink(hostId,'overview/patching')}">Review patching status →</a></section></div><section class="card"><h3>Integrity findings</h3>${h.integrity.length?`<ul>${h.integrity.map(item=>`<li><strong>${esc(item.path||'Collector')}</strong> — ${esc(item.issue||JSON.stringify(item))}</li>`).join('')}</ul>`:'<p class="help">No findings in the latest stored snapshot. This is not a clean-server assessment.</p>'}</section>`;
 const cpu=data.cpu_microcode;
 const microcode=cpu?`${cpu.vendor} · ${cpu.revision==='mixed'?'Mixed revisions':cpu.revision} · ${cpu.logical_cpus} logical CPU${cpu.logical_cpus===1?'':'s'}`:'Not reported';
 const details=`<div class="server-grid"><section class="card"><h3>Identity & connection</h3><dl class="server-facts">${serverFact('Server ID',h.id)}${serverFact('SSH address',PatchyUI.endpoint(h.address,h.port))}${serverFact('Architecture',system.architecture)}${serverFact('Package manager',system.package_manager||'Not reported')}${serverFact('Machine ID',system.machine_id)}${serverFact('Pinned SSH fingerprint',h.fingerprint||'Not pinned')}</dl><details><summary>Operating system report</summary><pre>${esc(os||'Not reported')}</pre></details></section><section class="card"><h3>Collector & freshness</h3><dl class="server-facts">${serverFact('Last server contact',date(h.last_seen))}${serverFact('Inventory collected',date(system.collected))}${serverFact('CPU microcode at inventory',microcode)}${serverFact('Telemetry collected',date(collector.collected))}${serverFact('Integrity sweep',date(collector.hashed_at))}${serverFact('Processes in latest sample',collector.processes)}${serverFact('Managed files monitored',collector.managed_files)}</dl><p class="help">A recent connection alone does not prove the underlying inventory is current. These timestamps are independently reported observations.</p></section></div>`;
 const patching=`<section class="card"><h3>Patching status</h3><dl class="overview-job-counts">${serverFact('Running',jobs.running||0)}${serverFact('Queued',jobs.queued||0)}${serverFact('Recovery required',jobs.recovery_required||0)}</dl>${jobs.recovery_required?'<div class="notice" role="alert">Recovery is required. Review the operation outcome before starting more work.</div>':''}<p>Last repository check: ${date(h.last_repo)}</p>${h.repo_error?`<div class="notice">${esc(h.repo_error)}</div>`:''}${last_patch?`<p>Most recently submitted patch: ${badge(last_patch.state)} · ${date(last_patch.created)}</p>`:'<p class="help">No patch operations recorded yet.</p>'}<p class="help">Submission is not verified installation. Review operation outcomes and recovery holds before retrying work.</p><a href="${serverLink(hostId,'patching')}" class="button">View patching timeline →</a></section>${rebootCard}`;
 const planUpgrade=isAdmin()&&h.enabled!==false&&!h.deleted_at?'<div class="actions"><button type="button" class="primary" data-plan-upgrade>Plan distribution upgrade</button></div>':'';
 const route=h.os_upgrade?.status==='supported'&&['rhel','almalinux','fedora'].includes(h.os_upgrade.distribution)
  ?`<section class="card"><h3>Distribution migration · ${esc(PatchyUI.upgradeRoute(h))}</h3><details class="upgrade-path"><summary>Distribution upgrade path · offer unverified</summary><p>${esc(h.os_upgrade.message)}</p><p>Inventory collected ${esc(date(h.os_upgrade.checked))}. Prepare a plan to check this host before approval.</p></details>${planUpgrade}</section>`
  :h.os_upgrade?.status==='unsupported'&&isAdmin()&&(h.package_manager==='rpm'||h.os_upgrade.message?.includes('new-image'))
  ?`<section class="card"><h3>Distribution migration</h3><p>${esc(h.os_upgrade.message)}</p><p>Check for a local migration adapter and a verified destination before proceeding.</p>${planUpgrade}</section>`:'';
 // Distribution upgrade status (#3196): stated in full, with the plan action for administrators. An Ubuntu
 // path whose offer is unchecked, unverifiable or withheld is explained without claiming availability.
 const upgradeState=PatchyUI.upgradeState(h),upgrade=h.os_upgrade||{};
 const upgradeFacts=`<p class="help upgrade-facts">${[['Inventory collected',upgrade.checked?date(upgrade.checked):''],['Offer checked',upgrade.offer_checked?date(upgrade.offer_checked):''],['Offered release',upgrade.offered_version]].filter(([,value])=>value).map(([label,value])=>`${label}: ${esc(value)}`).join(' · ')}</p>`;
 const upgradeNotice=upgradeState==='available'
  ?`<section class="notice upgrade-notice" role="status" data-upgrade-state="available"><h3>Distribution upgrade available · ${esc(PatchyUI.upgradeRoute(h))}</h3><p>${esc(upgrade.message||'A distribution upgrade is available.')}</p>${upgradeFacts}<p class="help">This report starts no upgrade. ${isAdmin()?'A plan lists every package, configuration and reboot step for one go/no-go decision.':'An administrator can review the upgrade plan.'}</p>${planUpgrade}</section>`
  :upgradeState
  ?`<section class="card upgrade-offer" data-upgrade-state="${upgradeState}"><h3>Distribution upgrade path · ${upgradeState==='not_offered'?'not offered yet':'offer not verified'}</h3><p><strong>${esc(PatchyUI.upgradeRoute(h))}</strong></p><p>${esc(upgrade.message||'')}</p>${upgradeFacts}<p class="help">An upgrade is reported as available only after Ubuntu's own check confirms the offer for this server. The check runs with each repository check${upgradeState==='not_offered'?'.':' and again when a plan is prepared.'} This report starts no upgrade.</p>${upgradeState==='unverified'?planUpgrade:''}</section>`
  :'';
 return `${hostErrorNotice(h)}${upgradeNotice}${route}<div class="server-overview-page" data-overview-section="${section}">${section==='summary'?summary:section==='system'?details:patching}</div>`;

}

async function serverPatching(revision,context){
 if(location.hash.slice(1).split('/')[3]==='jobs')return operationDetail(revision,context,location.hash.slice(1).split('/')[4]||'');
 const {root,hostId}=context;let cursor=new Date();cursor.setHours(0,0,0,0);
 root.innerHTML=`<section class="card"><div class="toolbar"><div><h3>Scheduled start windows</h3><p class="help">Times use ${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)}. These are allowed start windows, not promised completion times.</p></div><div class="actions"><button id="server-period-prev">← Previous month</button><button id="server-period-today">Today</button><button id="server-period-next">Next month →</button></div></div><p id="server-period" class="help"></p><div id="server-calendar"></div></section><div id="server-patch-policies"></div><section class="card"><h3>Pending updates &amp; expected installation</h3><div id="server-patch-forecast"></div></section>${isAdmin()?'<section class="card" id="server-exposure-history" aria-labelledby="server-exposure-history-title"><h3 id="server-exposure-history-title">CVE exposure history</h3><div class="exposure-history-body"></div></section><section class="card" id="server-python-advisories" aria-labelledby="server-python-advisories-title"><h3 id="server-python-advisories-title">Python package advisories (PyPI)</h3><div class="python-advisories-body"></div></section>':''}<section id="server-operations"><h3>Operations for this server</h3><div id="server-job-list"></div></section>`;
 const calendar=$('#server-calendar'),policies=$('#server-patch-policies'),forecast=$('#server-patch-forecast'),jobsRoot=$('#server-job-list'),pager=panelPager(()=>root.isConnected&&currentView(revision,'servers'));
 const load=async()=>{
  const turn=pager.begin(),start=new Date(cursor.getFullYear(),cursor.getMonth(),1),end=new Date(cursor.getFullYear(),cursor.getMonth()+1,1);
  calendar.innerHTML='<p role="status">Loading start windows…</p>';
  try{
   const data=await api(`/hosts/${hostId}/patching?start=${start.getTime()/1000}&end=${end.getTime()/1000}`);
   if(!pager.live(turn))return;
   $('#server-period').textContent=start.toLocaleDateString([],{month:'long',year:'numeric'});
   calendar.innerHTML=data.events.length?`<div class="server-timeline">${data.events.map(e=>`<article><time>${date(e.start)}</time><div><h4>${esc(e.title)} ${badge(e.trigger)}</h4><p>Start window ends ${date(e.end)}</p><p class="help">${Object.entries(e.states).map(([state,count])=>esc(state)+': '+count).join(' · ')||'Planned window; no run recorded'}${e.timezone?' · Schedule timezone '+esc(e.timezone):''}</p>${scheduleReasons(e)}</div></article>`).join('')}</div>`:empty('No patch windows in this month','Check the assigned schedules below. On-demand work appears in Operations.');
   bindScheduleResults(calendar,hostId);
   policies.innerHTML=`<div class="server-grid"><section class="card"><h3>Schedules covering this server</h3>${data.schedules.length?data.schedules.map(p=>`<div class="server-policy"><h4>${esc(p.name)} ${badge(p.enabled?'enabled':'paused')}</h4><p>${esc(scheduleDescription(p))} · ${p.window_minutes} minute start window</p><p class="help">Priorities: ${esc(p.priorities.join(', '))}<br>${['critical','high'].map(level=>esc(level+': '+(p[level].enabled?'after '+p[level].after_minutes+' minutes'+(p[level].bypass_window?' · bypasses maintenance windows':''):'off'))).join('<br>')}</p></div>`).join(''):'<p class="help">No schedule covers this server. Updates require an on-demand installation.</p>'}${isAdmin()?'<a href="#schedules" class="button">Manage fleet schedules</a>':''}</section><section class="card"><h3>Maintenance &amp; recovery policy</h3>${serverWindowText(data.windows)}<p>Automatic reboot: <strong>${data.recovery.reboot?'enabled':'disabled'}</strong><br>Snapshot rollback: <strong>${data.recovery.rollback?'enabled':'disabled'}</strong></p><p class="help">Package holds, repository verification, target health and reviewed approvals still apply.</p>${isAdmin()?`<a href="${serverLink(hostId,'maintenance')}" class="button">Server maintenance settings</a>`:''}</section></div>`;
  }catch(error){if(pager.live(turn))calendar.innerHTML=PatchyUI.error('Unable to load calendar',esc(error.message));}
 };
 $('#server-period-prev').onclick=()=>{cursor=new Date(cursor.getFullYear(),cursor.getMonth()-1,1);load();};$('#server-period-next').onclick=()=>{cursor=new Date(cursor.getFullYear(),cursor.getMonth()+1,1);load();};$('#server-period-today').onclick=()=>{cursor=new Date();load();};
 const pending=async()=>{try{const rows=await api('/hosts/'+hostId+'/packages?updates=true');if(!root.isConnected)return;forecast.innerHTML=rows.length?`<div class="table-wrap"><table><thead><tr><th>Package</th><th>Candidate</th><th>Priority / deadline</th><th>Expected installation</th></tr></thead><tbody>${rows.map(p=>`<tr><td>${esc(p.name)}${p.held?'<small>Held by target policy</small>':''}</td><td>${esc(p.candidate)}</td><td>${badge(p.priority)}<small>${date(p.due)}</small></td><td>${installationCell(p.installation)}</td></tr>`).join('')}</tbody></table></div><a href="${serverLink(hostId,'packages')}" class="button">Review &amp; install updates</a>`:'<p class="help">No pending updates in the latest repository results.</p>';}catch(error){if(root.isConnected)forecast.innerHTML=PatchyUI.error('Unable to load forecast',esc(error.message));}};
 await Promise.all([load(),pending(),exposureHistory(revision,root,hostId),pythonAdvisories(revision,root,hostId),activity(revision,{hostId,root:jobsRoot})]);
}

// Stored advisory-scan ledger only (#858): version applicability, never exploitation evidence, a clean-host verdict
// or verified patch activation. Administrators only; the endpoint is admin-only and the card makes no outbound call.
async function exposureHistory(revision,root,hostId){
 const card=root.querySelector('#server-exposure-history');if(!card)return;
 const body=card.querySelector('.exposure-history-body'),pager=panelPager(()=>body.isConnected&&currentView(revision,'servers'));
 const load=async()=>{
  const turn=pager.begin(),current=()=>pager.live(turn);
  body.innerHTML='<p role="status">Loading exposure history…</p>';
  try{
   const data=await api('/operations/'+encodeURIComponent(hostId)+'/advisories');
   if(!current())return;
   body.innerHTML=exposureHistoryContent(data?.exposure_history);
  }catch(error){
   if(!current())return;
   body.innerHTML='<div class="notice" role="alert"><p>Exposure history is unavailable. The rest of this page is unaffected.</p><button type="button" class="exposure-history-retry">Retry exposure history</button></div>';
  }
  const retry=body.querySelector('.exposure-history-retry');if(retry)retry.onclick=load;
  const refresh=body.querySelector('.exposure-history-refresh');if(refresh)refresh.onclick=load;
 };
 await load();
}

function exposureHistoryContent(history){
 const time=value=>typeof value==='number'&&Number.isFinite(value)&&value>0?date(value):'Unknown';
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'Unknown';
 const text=value=>typeof value==='string'&&value?esc(value):'Unknown';
 const reasons={fixed:'a fixed version was observed',unaffected:'an unaffected version was observed','not-listed':'the advisory was no longer listed for the installed version'};
 const limits='<p class="help">This is version applicability recorded by administrator-run advisory scans. It is not exploitation evidence, not a clean-host verdict and does not verify that a patch took effect: required restarts and reboots are not confirmed.</p>';
 const refresh='<div class="actions"><button type="button" class="exposure-history-refresh">Refresh exposure history</button></div>';
 if(!history||typeof history!=='object'||!Array.isArray(history.items))return '<div class="notice" role="status"><p>Exposure history is unavailable in this response.</p></div>'+limits+refresh;
 const items=history.items,coverage=typeof history.coverage==='string'?'<p class="help exposure-history-coverage">'+esc(history.coverage)+'</p>':'';
 const summary='<div class="status-facts" role="status"><span><strong>'+count(history.open)+'</strong>Open exposures</span><span><strong>'+count(items.length)+'</strong>Records shown</span></div>';
 const truncated=history.truncated===true?'<div class="notice">Only the first '+count(items.length)+' records are shown. Open exposures are listed first, and the open total above counts every record for this server.</div>':'';
 if(!items.length)return summary+'<p>No affected advisory has been recorded for this server. A server that has never had an advisory scan also shows no records, so this is not a clean-host verdict.</p>'+limits+coverage+refresh;
 const rows=items.map(item=>{
  const row=item&&typeof item==='object'?item:{},open=row.state==='open',resolved=row.state==='resolved'&&typeof row.resolved_at==='number'&&Number.isFinite(row.resolved_at)&&row.resolved_at>0;
  const state=open?'<span class="badge high">Open</span>':resolved?'<span class="badge complete">Resolved</span>':'<span class="badge pending">Unknown state</span>';
  const cves=Array.isArray(row.cve_ids)&&row.cve_ids.length?' · '+esc(row.cve_ids.filter(c=>typeof c==='string').join(', ')):'';
  const fixed=typeof row.fixed_version==='string'&&row.fixed_version?' · Vendor fix '+esc(row.fixed_version):'';
  const reopened=Number.isSafeInteger(row.reopened)&&row.reopened>0?' · Reopened '+row.reopened.toLocaleString()+' time'+(row.reopened===1?'':'s'):'';
  const published=advisoryDate(row.published_at),gap=typeof row.publication_to_first_affected==='number'&&Number.isFinite(row.publication_to_first_affected)&&row.publication_to_first_affected>=0?Math.floor(row.publication_to_first_affected/86400):null;
  const publication=published?'<div class="help">Published '+esc(published)+' (UTC)'+(gap===null?'':' · First seen affected '+(gap<1?'less than a day':gap.toLocaleString()+' day'+(gap===1?'':'s'))+' after publication (exposure in that period was not measured)')+'</div>':'';
  const resolution=resolved?'<div>Resolved '+esc(time(row.resolved_at))+' at version '+text(row.resolved_version)+': '+esc(reasons[row.resolved_status]||'unknown reason')+'.</div>':'';
  return '<li><div>'+state+' <strong>'+text(row.advisory_id)+'</strong>'+cves+'</div><div class="help">Package '+text(row.package)+fixed+reopened+'</div><div class="help">First affected '+esc(time(row.first_affected_at))+' at version '+text(row.first_affected_version)+' · Last affected '+esc(time(row.last_affected_at))+' at version '+text(row.last_affected_version)+'</div>'+publication+resolution+'</li>';
 }).join('');
 return summary+truncated+'<ul class="advisory-applicability exposure-history-list">'+rows+'</ul>'+limits+coverage+refresh;
}

// Stored administrator OSV PyPI scan (#2660, #2698): version applicability for the server's last verified Python
// dependency report, never exploitation evidence or a clean-host verdict. Loading makes no outbound call; only the
// confirmed Run action sends PyPI package names and versions to OSV.dev. Administrators only, like the endpoint.
const PYTHON_ADVISORY_ROWS=100,PYTHON_ADVISORY_GAPS=20;
async function pythonAdvisories(revision,root,hostId){
 const card=root.querySelector('#server-python-advisories');if(!card)return;
 const body=card.querySelector('.python-advisories-body'),pager=panelPager(()=>body.isConnected&&currentView(revision,'servers'));
 const path='/operations/'+encodeURIComponent(hostId)+'/python-advisories';
 const bind=()=>{
  const retry=body.querySelector('.python-advisories-retry');if(retry)retry.onclick=load;
  const run=body.querySelector('[data-python-advisory-scan]');if(!run)return;
  run.onclick=()=>{
   modal('Run PyPI advisory scan','<p>Send the PyPI package names and versions from this server’s last verified Python dependency report to OSV.dev and store the matched advisories?</p><p class="help">The server is not contacted and nothing is installed or changed. Distribution-managed packages are withheld from PyPI version ranges. The result is version applicability only; a package without a matched advisory is not proven safe.</p><button type="button" class="primary" id="python-advisory-scan-confirm">Send package names and versions to OSV.dev</button>');
   const request=modalRequest(),confirm=$('#python-advisory-scan-confirm');
   confirm.onclick=async()=>{
    confirm.disabled=true;
    try{
     const data=await api(path,'POST');
     if(!request.sameSession())return;
     if(body.isConnected&&currentView(revision,'servers')){pager.begin();body.innerHTML=pythonAdvisoryContent(data);bind();}
     request.close('PyPI advisory scan stored.');
    }catch(error){request.error(error);}
    finally{if(confirm.isConnected)confirm.disabled=false;}
   };
  };
 };
 const load=async()=>{
  const turn=pager.begin(),current=()=>pager.live(turn);
  body.innerHTML='<p role="status">Loading PyPI advisory scan…</p>';
  try{
   const data=await api(path);
   if(!current())return;
   body.innerHTML=pythonAdvisoryContent(data);
  }catch(error){
   if(!current())return;
   body.innerHTML='<div class="notice" role="alert"><p>The PyPI advisory scan result is unavailable. The rest of this page is unaffected.</p><button type="button" class="python-advisories-retry">Retry PyPI advisory scan</button></div>';
  }
  bind();
 };
 await load();
}

function pythonAdvisoryContent(data){
 const time=value=>typeof value==='number'&&Number.isFinite(value)&&value>0?date(value):'Unknown';
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'Unknown';
 const text=value=>typeof value==='string'&&value?esc(value):'Unknown';
 const run='<div class="actions"><button type="button" data-python-advisory-scan>Run PyPI advisory scan</button></div>';
 const limits='<p class="help">This is PyPI version applicability for the packages in the stored report. It is not exploitation evidence, not a clean-host verdict and does not cover virtualenvs, user site-packages or container images.</p>';
 const report=data&&typeof data==='object'&&!Array.isArray(data)?data:null;
 const coverage=report&&typeof report.coverage==='string'&&report.coverage?'<p class="help python-advisories-coverage">'+esc(report.coverage)+'</p>':'';
 if(!report||!['not_checked','checked','stale'].includes(report.state))return '<div class="notice" role="status"><p>The PyPI advisory scan result is unavailable in this response.</p></div>'+limits+run;
 if(report.state==='not_checked')return '<p>No PyPI advisory scan has been stored for this server. That is not a clean-host verdict.</p>'+limits+coverage+run;
 const result=report.result&&typeof report.result==='object'&&!Array.isArray(report.result)?report.result:null;
 if(!result)return '<div class="notice" role="status"><p>The stored PyPI advisory scan is malformed, so every package is unknown.</p></div>'+limits+coverage+run;
 const counts=result.counts&&typeof result.counts==='object'&&!Array.isArray(result.counts)?result.counts:{};
 const stale=report.state==='stale'||report.stale===true,complete=result.complete===true&&!stale;
 const state=stale?'<span class="badge pending">Stale</span>':complete?'<span class="badge complete">Complete</span>':'<span class="badge high">Incomplete</span>';
 const facts='<div class="status-facts" role="status">'+[['affected','Affected'],['unknown','Unknown'],['vendor_managed','Vendor-managed'],['not_affected','Not affected']].map(([key,label])=>'<span><strong>'+count(counts[key])+'</strong>'+label+'</span>').join('')+'</div>';
 const when='<p class="help">'+state+' Scanned '+esc(time(result.checked))+' · Evidence collected '+esc(time(result.evidence_collected_at))+' · '+count(result.sent)+' package queries sent · '+count(result.fetched)+' advisory records fetched</p>';
 const notices=[];
 if(stale)notices.push('Newer Python dependency evidence has been stored since this scan. Run the scan again to check the current packages.');
 if(result.complete!==true)notices.push('This scan is incomplete. Packages without a result are unknown, not unaffected.');
 if(result.truncated_for_storage===true)notices.push('The scan result was too large to store, so per-package results are unknown.');
 const unknown=Array.isArray(result.unknown_components)?result.unknown_components.length:null;
 if(unknown)notices.push(unknown.toLocaleString()+' package'+(unknown===1?' was':'s were')+' not answered by OSV.dev and '+(unknown===1?'is':'are')+' unknown.');
 const notice=notices.length?'<div class="notice python-advisories-notice">'+notices.map(n=>'<p>'+esc(n)+'</p>').join('')+'</div>':'';
 const labels={affected:['high','Affected'],unknown:['pending','Unknown'],vendor_managed:['pending','Vendor-managed']};
 const listed=(Array.isArray(result.results)?result.results:[]).filter(row=>row&&typeof row==='object'&&Object.hasOwn(labels,row.status));
 listed.sort((a,b)=>Object.keys(labels).indexOf(a.status)-Object.keys(labels).indexOf(b.status));
 const shown=listed.slice(0,PYTHON_ADVISORY_ROWS);
 const rows=shown.map(row=>{
  const [tone,label]=labels[row.status],aliases=Array.isArray(row.aliases)?row.aliases.filter(a=>typeof a==='string'&&a):[];
  const where=typeof row.environment==='string'&&row.environment?' · Environment '+esc(row.environment):'';
  return '<li><div><span class="badge '+tone+'">'+label+'</span> <strong>'+text(row.advisory)+'</strong>'+(aliases.length?' · '+esc(aliases.join(', ')):'')+'</div><div class="help">Package '+text(row.name)+' '+text(row.version)+where+'</div><div class="help">'+text(row.reason)+'</div></li>';
 }).join('');
 const more=listed.length>shown.length?'<p class="help">'+(listed.length-shown.length).toLocaleString()+' more not listed.</p>':'';
 const affected=Number.isSafeInteger(counts.affected)?counts.affected:null;
 const empty=!listed.length?'<p>'+(affected===0&&complete?'No PyPI advisory matched the packages in the stored report. A package without a matched advisory is not proven safe.':'No affected, unknown or vendor-managed result is listed. Packages without a result are not proven safe.')+'</p>':'';
 const list=rows?'<ul class="advisory-applicability python-advisories-list">'+rows+'</ul>'+more:'';
 const gapList=(Array.isArray(result.gaps)?result.gaps:[]).filter(g=>typeof g==='string'&&g);
 const gaps=gapList.length?'<details class="python-advisories-gaps"><summary>Coverage gaps ('+gapList.length.toLocaleString()+')</summary><ul>'+gapList.slice(0,PYTHON_ADVISORY_GAPS).map(g=>'<li>'+esc(g)+'</li>').join('')+'</ul>'+(gapList.length>PYTHON_ADVISORY_GAPS?'<p class="help">'+(gapList.length-PYTHON_ADVISORY_GAPS).toLocaleString()+' more not listed.</p>':'')+'</details>':'';
 return facts+when+notice+empty+list+gaps+limits+coverage+run;
}

function serverWindowText(windows){
 const time=value=>String(Math.floor(value/60)).padStart(2,'0')+':'+String(value%60).padStart(2,'0');
 return windows.length?`<ul>${windows.map(w=>`<li>${w.days.map(day=>['Mon','Tue','Wed','Thu','Fri','Sat','Sun'][day]).join(', ')} · ${time(w.start)}–${time(w.end)} UTC</li>`).join('')}</ul>`:'<p class="help">No host maintenance-window restriction. Schedule windows and safety checks still apply.</p>';
}

async function serverHistory(revision,context){
 const {root,hostId,host}=context,parts=location.hash.slice(1).split('/'),kind=parts[3]||'packages';
 if(!['packages','inventory','observations'].includes(kind)){history.replaceState(null,'',serverLink(hostId,'history'));return serverHistory(revision,context);}
 const link=(key,id='')=>serverLink(hostId,'history'+(key==='packages'?'':'/'+key)+(id?'/'+encodeURIComponent(id):''));
 const entries=[['packages','Package changes'],...(isAdmin()?[['inventory','Inventory revisions'],['observations','Process observations']]:[])];
 root.innerHTML='<nav class="overview-sections" aria-label="History pages">'+PatchyUI.sectionNavigation(entries,kind,key=>link(key),entries.map(x=>x[0]),[])+'</nav><div id="history-workspace"></div>';
 const panel=root.querySelector('#history-workspace');
 if(kind==='packages')return packageHistory(revision,{hostId,root:panel});
 if(!isAdmin()){panel.innerHTML=PatchyUI.error('Administrator access required','Inventory and process snapshot pages are restricted to administrators.');return;}
 const current=()=>currentView(revision,'servers')&&panel.isConnected;
 $('#breadcrumb').textContent+=' / '+(kind==='inventory'?'Inventory revisions':'Process observations');document.title=(kind==='inventory'?'Inventory revisions':'Process observations')+' · '+host.name+' · Mr Patchy';
 const note='<p class="help">Retained snapshots are historical observations, not current state or proof of protection. Retention may remove records while you browse. Offset pages may shift as collection continues.</p>';
 let recordId;try{recordId=decodeURIComponent(parts[4]||'');}catch{panel.innerHTML=PatchyUI.error('Invalid history link','Open a record from its history list.');return;}
 const key=hostId+':'+kind,state=historyViewContext.get(key)||{offset:0};historyViewContext.set(key,state);
 if(recordId){
  panel.innerHTML=PatchyUI.loading();
  try{
   const data=await api('/hosts/'+encodeURIComponent(hostId)+'/history/'+encodeURIComponent(recordId)+'?kind='+kind);if(!current())return;
   if(String(data.id)!==recordId||data.host_id!==hostId)throw Error('History record identity differs; reopen the list.');
   panel.innerHTML='<a class="button" href="'+link(kind)+'">← Back to snapshot list</a><section class="card history-detail"><div class="history-detail-heading">'+PatchyUI.portrait()+'<div><h3>Snapshot detail</h3><p>'+esc(kind==='inventory'?'Inventory revision':'Process observation')+' · '+date(data.created||data.observed)+'</p></div></div>'+note+'<dl class="server-facts"><div><dt>Record ID</dt><dd>'+esc(data.id)+'</dd></div><div><dt>Server ID</dt><dd>'+esc(data.host_id)+'</dd></div></dl><h4>Stored '+(kind==='inventory'?'inventory':'process evidence')+'</h4><pre tabindex="0" aria-label="Stored snapshot data">'+esc(JSON.stringify(kind==='inventory'?data.inventory:data.evidence,null,2))+'</pre></section>';
  }catch(error){if(current())panel.innerHTML=PatchyUI.error('Unable to load snapshot',esc(error.message),'<a class="button" href="'+link(kind)+'">Back to snapshot list</a><button id="history-detail-retry">Retry snapshot</button>');const retry=panel.querySelector('#history-detail-retry');if(retry)retry.onclick=render;}
  return;
 }
 panel.innerHTML='<section class="card history-reading"><h3>'+(kind==='inventory'?'Inventory revisions':'Process observations')+'</h3>'+note+(host.enabled===false||host.deleted_at?'<p class="notice">Retained history only; management is inactive.</p>':'')+'<div id="snapshot-list"></div></section>';
 const list=panel.querySelector('#snapshot-list'),pager=panelPager(current);
 const load=async(offset)=>{
  const request=pager.begin();list.innerHTML=PatchyUI.loading();
  try{
   const rows=await api('/hosts/'+encodeURIComponent(hostId)+'/history?kind='+kind+'&offset='+offset+'&limit=20');if(!pager.live(request))return;
   state.offset=offset;
   list.innerHTML=rows.length?'<div class="snapshot-list">'+rows.map(row=>'<article><div><h4>'+date(row.created||row.observed)+'</h4><p class="help">Record '+esc(row.id)+'</p></div><a class="button" href="'+link(kind,String(row.id))+'">Open snapshot →</a></article>').join('')+'</div>':empty('No retained snapshots on this page','Try a previous page or check the collection and retention settings.');
   serverPagination(list,offset,rows.length===20,load,20);
  }catch(error){if(pager.live(request)){list.innerHTML=PatchyUI.error('Unable to load history',esc(error.message),'<button id="snapshot-list-retry">Retry history</button>');list.querySelector('button').onclick=()=>load(offset);}}
 };
 await load(state.offset);
}

async function serverMaintenance(revision,{root,hostId}){
 const [policy,window]=await Promise.all([api('/hosts/'+hostId+'/patch-policy'),api('/operations/'+hostId+'/window')]);
 if(!currentView(revision,'servers')||!root.isConnected)return;
 const h=hosts.find(item=>item.id===hostId);
 root.innerHTML=`<section class="card"><h3>Server actions</h3><p class="help">Actions apply to ${esc(h.name)}. Installation, trust and recovery approvals remain explicit.</p><div class="actions"><button id="server-manage">Installation &amp; repair actions</button><button data-action="refresh" data-operator data-id="${hostId}">Check repositories</button><button id="server-release">Distribution upgrade plans</button><a class="button" href="/api/hosts/${hostId}/sbom" download>Download SBOM</a></div></section>
 <div class="server-grid"><section class="card"><h3>Recovery policy</h3><form id="server-recovery-form"><label class="check"><input name="reboot" type="checkbox" ${policy.reboot?'checked':''}>Automatically reboot when required after approved patches</label><label class="check"><input name="rollback" type="checkbox" ${policy.rollback?'checked':''}>Automatically roll back failed patches</label><p class="help">Reboots interrupt services. Rollback requires a tested root-owned adapter and snapshot layout. Changing this policy invalidates previous patch approvals.</p><button>Save recovery policy</button><p class="help" role="status"></p></form></section>
 <section class="card"><h3>Maintenance windows (UTC)</h3><div id="server-window-summary">${serverWindowText(window.windows)}</div><form id="server-window-form"><label>Windows as JSON<textarea name="windows" required>${esc(JSON.stringify(window.windows,null,2))}</textarea></label><p class="help">Each window: {"days":[0,1,2,3,4],"start":120,"end":240}. Days 0–6 are Monday–Sunday; start/end are UTC minutes after midnight. An empty list removes this host restriction.</p><button>Save maintenance windows</button><p class="help" role="status"></p></form></section></div>
 <section class="card" id="server-freeze"></section>
 <section class="card" id="server-app-probes"></section>
 <section class="card" id="server-cert-watch"></section>
 <section class="card" id="server-health-trends"></section>
 <section class="card" id="server-health-gate"></section>
 <section class="card"><h3>Current recorded data</h3><p class="help">Latest stored inventory, process telemetry, managed-file hashes and enrollment baseline. Collection timestamps describe freshness; this does not contact the target.</p><button id="server-snapshot-load">Load current snapshot</button><div id="server-snapshot"></div></section>`;
 $('#server-manage').onclick=()=>inspect(hostId);$('#server-release').onclick=()=>releasePanel(hostId);
 AdminTools.serverFreeze(root.querySelector('#server-freeze'),hostId);
 AdminTools.applicationProbes(root.querySelector('#server-app-probes'),hostId);
 AdminTools.certificateWatch(root.querySelector('#server-cert-watch'),hostId);
 AdminTools.resourceTrends(root.querySelector('#server-health-trends'),hostId);
 AdminTools.healthGate(root.querySelector('#server-health-gate'),hostId);
 for(const [selector,path,body] of [['#server-recovery-form','/operations/'+hostId+'/recovery',f=>({reboot:f.has('reboot'),rollback:f.has('rollback')})],['#server-window-form','/operations/'+hostId+'/window',f=>({windows:JSON.parse(f.get('windows'))})]]){
  const form=$(selector);form.onsubmit=async event=>{event.preventDefault();const button=form.querySelector('button'),status=form.querySelector('[role=status]');button.disabled=true;try{const value=body(new FormData(form));await api(path,'PUT',value);if(root.isConnected){status.textContent='Saved for '+h.name+'.';if(value.windows)root.querySelector('#server-window-summary').innerHTML=serverWindowText(value.windows);}}catch(error){if(root.isConnected)status.textContent=error.message;}finally{if(root.isConnected)button.disabled=false;}};
 }
 $('#server-snapshot-load').onclick=async event=>{const button=event.target;button.disabled=true;try{const data=await api('/hosts/'+hostId+'/snapshot');if(!root.isConnected)return;$('#server-snapshot').innerHTML=Object.entries(data).map(([name,value])=>`<details class="source"><summary>${esc(name)}</summary><pre>${esc(JSON.stringify(value,null,2))}</pre></details>`).join('');}catch(error){if(root.isConnected)toast(error.message);}finally{if(root.isConnected)button.disabled=false;}};
}

function securitySignatureSummary(signatures){
 if(signatures?.basis==='signed_rule_validity_not_vendor_freshness')return '<p>YARA rule validity: '+esc(signatures.state)+' · Expires '+date(signatures.expires)+'</p><p class="help">Signed bundle validity is not proof of the newest rules or a clean host.</p>';
 const state=signatures?.state||'not_recorded';
 const labels={recent:'Recent',stale:'Stale',future:'Future timestamp — check clock',unknown:'Unknown',changed:'Changed during scan',not_recorded:'Not recorded in this scan'};
 return '<p class="security-signatures"><strong>Signature freshness: '+esc(labels[state]||'Unknown')+'</strong>'+(signatures?.built_at?' · Database built '+date(signatures.built_at):'')+'</p><p class="help">Daily database build age uses a seven-day limit. Stale, unknown, changed or future-dated signatures leave coverage incomplete. This is not proof of current vendor signatures or a clean host.</p>';
}

function pagedHistoryModal({title,intro='',body,bodyTag='pre',prev,next,prevLabel,nextLabel,url,render,current}){
 // One guarded pager for read-only history dialogs. A response or failure is
 // ignored once the panel, dialog or newer page request has replaced it.
 modal(title,intro+'<'+bodyTag+' id="'+body+'"></'+bodyTag+'><button id="'+prev+'">'+esc(prevLabel)+'</button><button id="'+next+'">'+esc(nextLabel)+'</button>');
 const revision=modalRevision,pager=panelPager(()=>current()&&revision===modalRevision);
 const history=async()=>{const request=pager.begin();try{const data=await api(url(pager.offset));if(!pager.live(request))return;const target=$('#'+body);if(render)render(target,data,revision);else target.textContent=JSON.stringify(data,null,2);$('#'+prev).disabled=pager.offset===0;$('#'+next).disabled=!data.more;}catch(error){if(pager.live(request))toast(error.message);}};
 $('#'+prev).onclick=()=>{pager.offset=Math.max(0,pager.offset-20);history();};$('#'+next).onclick=()=>{pager.offset+=20;history();};history();
 return revision;
}
function panelPager(current,step=20){
 // One guarded pager for paged server panels (#192). The latest page request
 // wins: a superseded or detached request neither renders nor reports failure.
 const pager={offset:0,ticket:0,
  begin:()=>++pager.ticket,
  live:request=>current()&&request===pager.ticket,
  run:(load,fail)=>{const task=load(),request=pager.ticket;return task.catch(error=>{if(pager.live(request))fail(error);});},
  bind:(scope,prefix,load)=>{const refresh=()=>pager.run(load,error=>toast(error.message));scope.querySelector('#'+prefix+'-prev').onclick=()=>{pager.offset=Math.max(0,pager.offset-step);refresh();};scope.querySelector('#'+prefix+'-next').onclick=()=>{pager.offset+=step;refresh();};scope.querySelector('#'+prefix+'-refresh').onclick=refresh;return refresh;}};
 return pager;
}
function panelError(target,title,error,retry){
 target.innerHTML='<h3>'+esc(title)+'</h3><p class="notice">Unable to load this panel: '+esc(error?.message||'Request failed')+'</p><button type="button" class="panel-retry">Retry</button>';
 target.querySelector('.panel-retry').onclick=retry;
}

function isolatedPanel(root,current,title,render,hostId){
 const wrap=document.createElement('div');wrap.style.display='contents';root.append(wrap);
 const run=async()=>{wrap.replaceChildren();try{await render(wrap,hostId,current);}catch(error){if(!current())return;wrap.replaceChildren();const card=document.createElement('section');card.className='card';wrap.append(card);panelError(card,title,error,run);}};
 return run();
}

// Restrict-only per-server malware automatic-response override (#940). It can only lower the fleet
// mode for this server and add exclusions; it never adds response authority and nothing enforces it yet.
const SERVER_MALWARE_CAP_LABELS={inherit:'Follow the fleet policy',monitor_only:'At most Monitor only',disabled:'Disabled for this server'};
const SERVER_MALWARE_MODE_LABELS={disabled:'Disabled',monitor_only:'Monitor only',enforce:'Enforce'};
function serverMalwareOverrideForm(data){
 const o=data.override,fleet=data.fleet_policy,eff=data.effective_policy,max=data.limits.max_exclusions;
 const mode=m=>esc(SERVER_MALWARE_MODE_LABELS[m]||m);
 const caps=data.mode_caps.map(c=>`<option value="${esc(c)}" ${c===o.mode_cap?'selected':''}>${esc(SERVER_MALWARE_CAP_LABELS[c]||c)}</option>`).join('');
 const count=(n,word)=>`${esc(n)} ${word}${n===1?'':'s'}`;
 return `<h3 id="server-malware-override-title">Automatic malware response for this server</h3>
<div class="notice" id="server-malware-enforcement-notice"><strong>Not enforced.</strong> No containment executor exists yet, so this override is recorded and audited but never quarantines a file or terminates a process.</div>
${data.stored_invalid?`<div class="notice" id="server-malware-invalid-notice" role="alert"><strong>The stored override is invalid, so this server is treated as Disabled.</strong> ${esc(data.stored_invalid_reason||'')}. Saving replaces it.</div>`:''}
${data.fleet_stored_invalid?'<div class="notice" role="alert">The stored fleet policy is invalid and is treated as Disabled. Fix it in <a href="#settings/malware">Settings → Malware response</a>.</div>':''}
<p class="help">Restrict-only: this override can lower the fleet mode for this server and add exclusions. It can never raise the mode, add actions, allow unknown-malware responses or relax thresholds. Edit the fleet policy in <a href="#settings/malware">Settings → Malware response</a>.</p>
<dl class="server-facts" id="server-malware-summary"><div><dt>Fleet mode</dt><dd id="server-malware-fleet-mode">${mode(fleet.mode)} · ${count(fleet.excluded_paths.length,'path exclusion')} · ${count(fleet.excluded_sha256.length,'hash exclusion')}</dd></div>
<div><dt>Effective for this server</dt><dd id="server-malware-effective">${mode(eff.mode)} · ${count(eff.excluded_paths.length,'path exclusion')} · ${count(eff.excluded_sha256.length,'hash exclusion')}${data.effective_invalid_reason?` <span class="notice" role="alert">Treated as Disabled: ${esc(data.effective_invalid_reason)}.</span>`:''}</dd></div></dl>
<form id="server-malware-override-form"><fieldset><label>Mode cap<select name="mode_cap">${caps}</select></label>
<label>Additional excluded paths · one absolute path per line<textarea name="excluded_paths" rows="3" spellcheck="false" autocomplete="off">${esc(o.excluded_paths.join('\n'))}</textarea></label>
<label>Additional excluded SHA-256 hashes · one per line<textarea name="excluded_sha256" rows="3" spellcheck="false" autocomplete="off">${esc(o.excluded_sha256.join('\n'))}</textarea></label>
<p class="help">These are added to the fleet exclusions. At most ${esc(max)} of each, counting the fleet's; if the combined lists exceed that, this server is treated as Disabled.</p>
<button type="submit" class="primary">Save server override</button></fieldset><p class="help" role="status" id="server-malware-override-result"></p></form>`;
}
async function serverMalwareOverride(revision,root,hostId){
 const target=root.querySelector('#server-malware-override');if(!target)return;
 const alive=()=>root.isConnected&&target.isConnected&&currentView(revision,'servers');
 const url='/hosts/'+encodeURIComponent(hostId)+'/malware-response';
 const lines=v=>String(v||'').split('\n').map(x=>x.trim()).filter(Boolean);
 const load=async()=>{
  target.innerHTML='<h3 id="server-malware-override-title">Automatic malware response for this server</h3>'+PatchyUI.loading();
  let data;try{data=await api(url);}catch(error){if(alive())panelError(target,'Automatic malware response for this server',error,load);return;}
  if(!alive())return;
  const render=message=>{
   target.innerHTML=serverMalwareOverrideForm(data);
   const form=target.querySelector('#server-malware-override-form'),result=target.querySelector('#server-malware-override-result');
   if(message)result.textContent=message;
   form.onsubmit=async event=>{
    event.preventDefault();const f=new FormData(form),fieldset=form.querySelector('fieldset');
    const override={mode_cap:f.get('mode_cap'),excluded_paths:lines(f.get('excluded_paths')),excluded_sha256:lines(f.get('excluded_sha256')).map(h=>h.toLowerCase())};
    fieldset.disabled=true;result.textContent='Saving…';
    try{data=await api(url,'PUT',{override,expected_revision:data.revision});if(alive())render('Server override saved. It is recorded only and not enforced.');}
    catch(error){if(alive()&&result.isConnected)result.textContent='Server override was not saved. '+error.message+(error.status===409&&/refresh/i.test(error.message)?' Your entries are still in the form; reload this tab to see the current saved override.':'');}
    finally{if(fieldset.isConnected)fieldset.disabled=false;}
   };
  };
  render('');
 };
 return load();
}
async function serverSecurity(revision,context){
 const {root,hostId}=context;let historyOffset=0;
 const alive=()=>root.isConnected&&currentView(revision,'servers');
 // Incident and scan-history pages share one request, so one guarded pager owns its ticket (#192).
 const pager=panelPager(alive);
 root.innerHTML=scannerRecordControls()+'<p class="notice">Security findings are evidence for investigation, not proof of compromise. Coverage gaps remain explicit. AI plans require review and are manual-only; approval does not execute actions.</p><section class="card"><form id="security-scan-form"><label>Absolute directories, one per line<textarea name="paths">/usr/local/bin\n/var/www\n/tmp</textarea></label><button>Queue security scan</button></form></section><section class="card"><form id="yara-scan-form"><h3>Authenticated YARA scan</h3><label>Offline signed rule bundle ID<input name="bundle_id" required pattern="[A-Za-z0-9_\\-]{1,64}" maxlength="64"></label><label>Absolute directories, one per line<textarea name="paths" required>/tmp</textarea></label><p class="help">Requires YARA on the target and independently trusted rule keys/bundle on the controller. Read-only, bounded file scanning; no automatic AI upload or remediation.</p><button>Queue YARA scan</button></form></section><section class="card"><form id="security-policy-form"><h3>Scheduled scanning</h3><label class="check"><input name="enabled" type="checkbox">Enable recurring scans</label><label>Interval in hours<input name="interval_hours" type="number" min="1" max="720" value="24"></label><label>Coverage notification grace in hours<input name="notify_grace_hours" type="number" min="1" max="168" value="1" aria-describedby="security-grace-help"></label><p class="help" id="security-grace-help">Administrators are notified when no scheduled scan completes, or one stays queued or running, for longer than the interval plus this grace.</p><label>Scheduled directories, one per line<textarea name="paths"></textarea></label><label class="check"><input name="auto_ai_plan" type="checkbox">Automatically request AI plans for new detections</label><p class="help">Sends scanner evidence to the configured AI provider. One automatic attempt per incident scan and one plan at a time per server. Shared AI start gates pace plan requests across the fleet. Plans remain manual-only.</p><div class="notice" id="auto-plan-status" role="status" aria-live="polite"><strong>Automatic AI plans</strong> · Loading…</div><button>Save scan policy</button><p class="help">Uses the same bounded scan limits. Incomplete scans are not proof of coverage. Pending scans are not duplicated.</p></form><div id="auto-plan-retry" class="notice" hidden></div></section>'+(isAdmin()?'<section class="card" id="server-malware-override" aria-labelledby="server-malware-override-title"></section>':'')+'<section class="card" id="execution-scan-panel"></section><div class="actions"><button id="security-refresh">Refresh security records</button></div><div id="security-latest"></div><section><h3>Incidents &amp; response plans</h3><div id="security-incidents"></div><div class="actions"><button id="incident-prev">Previous incidents</button><button id="incident-next">Next incidents</button></div></section><section><h3>Scan history</h3><div id="security-history"></div><div class="actions"><button id="scan-prev">Previous scans</button><button id="scan-next">Next scans</button></div></section>';
 root.querySelector('#scanner-record-export').onclick=()=>exportResponseRecord(hostId,null,()=>root.isConnected&&currentView(revision,'servers'),true);
 const policyForm=root.querySelector('#security-policy-form');
 const policyTemplate=policyForm.innerHTML,policyPager=panelPager(()=>policyCurrent());
 const policyCurrent=()=>root.isConnected&&policyForm.isConnected&&currentView(revision,'servers');
 // Read-only automatic AI plan status (#922): fixed codes, counts and times only. It never enqueues a plan
 // and never implies one will start; shared start gates, pause and holds still decide.
 const autoPlanStates={off:'Automatic AI plans are off for this server.',ai_disabled:'Central AI provider calls are disabled, so no automatic plan is requested.',
  not_configured:'A saved model and API key are required before automatic plans can be requested.',paused:'AI is paused for this server, so no automatic plan is requested.',
  held:'A response or quarantine hold is active on this server, so no automatic plan is requested.',inactive:'This server is disabled or removed, so no automatic plan is requested.',
  ready:'Automatic plans can be requested for new detections on this server.'};
 const loadAutoPlanStatus=async request=>{const target=policyForm.querySelector('#auto-plan-status');if(!target)return;let q;if(isAdmin())loadAutoPlanRetry(request);
  try{q=await api('/hosts/'+hostId+'/security/auto-plan-status');}catch{q=null;}
  if(!policyCurrent()||request!==policyPager.ticket||!target.isConnected)return;
  if(!q||!q.pacing||!Object.hasOwn(autoPlanStates,q.state)){target.innerHTML='<strong>Automatic AI plans</strong> · Status unavailable right now. This never means a plan will start; pause, holds and shared start gates still apply.';return;}
  const p=q.pacing,parts=[];
  if(q.awaiting||q.awaiting_truncated)parts.push(`${esc(q.awaiting)}${q.awaiting_truncated?' or more':''} open incident${q.awaiting===1&&!q.awaiting_truncated?'':'s'} awaiting an automatic attempt${q.oldest_awaiting_since?' (oldest updated '+esc(date(q.oldest_awaiting_since))+')':''}`);
  else parts.push('No open incidents await an automatic attempt');
  if(q.active_plan)parts.push(`A plan has been ${q.active_plan.state==='running'?'running':'queued'} for this server since ${esc(date(q.active_plan.created))}; the next one waits for it`);
  if(q.latest_automatic)parts.push(`Latest automatic attempt: ${esc(q.latest_automatic.state)} at ${esc(date(q.latest_automatic.created))}`);
  const pacing=esc(automaticPlanPacing(p.mode));
  target.innerHTML=`<strong>Automatic AI plans</strong> · ${esc(autoPlanStates[q.state])}<br>${parts.join(' · ')}.<br><span class="help">${pacing} Plans are proposals for review and never execute automatically.</span>${automaticPlanGateSlot(p.mode)}`;
  loadAutomaticPlanGates(target,p.mode,()=>policyCurrent()&&request===policyPager.ticket);
 };
 // Failed automatic attempts (#1036): admin-only count and release. Releasing sends no provider request; the
 // automatic schedule retries each incident once more through the same pause, hold and shared start gates.
 const loadAutoPlanRetry=async request=>{const box=root.querySelector('#auto-plan-retry');if(!box)return;let q;
  try{q=await api('/hosts/'+hostId+'/security/auto-plan-failed');}catch{q=null;}
  if(!policyCurrent()||request!==policyPager.ticket||!box.isConnected)return;
  const failed=q&&Number.isSafeInteger(q.failed)&&q.failed>0?q.failed:0;
  if(!failed){box.hidden=true;box.innerHTML='';return;}
  box.innerHTML=`<p><strong>${esc(failed)} open incident${failed===1?'':'s'}</strong> on this server ${failed===1?'had its':'had their'} automatic AI plan attempt fail and will not be tried again automatically.</p><p class="help">Fix the cause first, such as the saved key, model or provider quota; the failed operations in Activity show the error. Retrying sends no provider request now: it lets the automatic schedule try each incident once more, one plan at a time, and AI pause, response holds and the shared AI start gates still apply.</p><div class="actions"><button type="button" id="auto-plan-retry-run">Retry failed automatic plans</button></div>`;
  box.hidden=false;
  box.querySelector('#auto-plan-retry-run').onclick=async e=>{const b=e.currentTarget;b.disabled=true;
   try{const r=await api('/hosts/'+hostId+'/security/auto-plan-failed/retry','POST');if(!policyCurrent())return;
    const released=Number.isSafeInteger(r?.released)?r.released:0,left=Number.isSafeInteger(r?.remaining)?r.remaining:0;
    toast(released?`Released ${released} failed automatic plan attempt${released===1?'':'s'} for retry${left?`; ${left} still waiting, run it again`:''}`:'Nothing was released; this server may be disabled or the attempts changed');
    loadAutoPlanStatus(policyPager.ticket);}
   catch(error){if(policyCurrent())toast(error.message);}finally{if(b.isConnected)b.disabled=false;}};};
 const loadPolicy=async()=>{const request=policyPager.begin();
  policyForm.innerHTML=policyTemplate;policyForm.onsubmit=e=>e.preventDefault();policyForm.querySelector('button').disabled=true;
  try{const policy=await api('/hosts/'+hostId+'/security/policy');
   if(!policyCurrent()||request!==policyPager.ticket)return;
   loadAutoPlanStatus(request);
   policyForm.elements.enabled.checked=policy.enabled;policyForm.elements.auto_ai_plan.checked=!!policy.auto_ai_plan;policyForm.elements.interval_hours.value=policy.interval_hours;policyForm.elements.notify_grace_hours.value=Number.isInteger(policy.notify_grace_hours)&&policy.notify_grace_hours>=1&&policy.notify_grace_hours<=168?policy.notify_grace_hours:1;policyForm.elements.paths.value=policy.paths.join('\n');policyForm.querySelector('button').disabled=false;
   policyForm.onsubmit=async e=>{e.preventDefault();const b=policyForm.querySelector('button');b.disabled=true;try{const f=new FormData(policyForm);await api('/hosts/'+hostId+'/security/policy','PUT',{enabled:f.has('enabled'),auto_ai_plan:f.has('auto_ai_plan'),interval_hours:Number(f.get('interval_hours')),notify_grace_hours:Number(f.get('notify_grace_hours')),paths:f.get('paths').split('\n').map(x=>x.trim()).filter(Boolean)});if(policyCurrent()){toast('Scan policy saved');loadAutoPlanStatus(policyPager.ticket);}}catch(error){if(policyCurrent())toast(error.message);}finally{if(b.isConnected)b.disabled=false;}};
  }catch(error){if(policyCurrent()&&request===policyPager.ticket)panelError(policyForm,'Scheduled scanning',error,loadPolicy);}
 };
 const policyTask=loadPolicy();
 const malwareOverrideTask=isAdmin()?serverMalwareOverride(revision,root,hostId):null;
 const load=async()=>{const request=pager.begin();
 const [latest,items,history]=await Promise.all([api('/hosts/'+hostId+'/security'),api('/hosts/'+hostId+'/security/incidents?offset='+pager.offset),api('/hosts/'+hostId+'/security/history?offset='+historyOffset)]);
 if(!pager.live(request))return;
 root.querySelector('#security-latest').innerHTML='<section class="card"><h3>Latest scan coverage</h3><p>'+badge(latest.state)+' · '+(latest.scanned||0)+' scanned · '+(latest.skipped||0)+' skipped</p>'+securitySignatureSummary(latest.signatures)+'<details><summary>Coverage report</summary><pre>'+esc(JSON.stringify(latest,null,2))+'</pre></details></section>';
 const activeIncident=r=>['open','acknowledged'].includes(r.state);
 const incidentPlanAction=r=>activeIncident(r)?'<button data-plan-incident="'+esc(r.id)+'">Generate AI response plan</button>':'<p class="help">This incident is closed. Reopen it in Review incident and request a new plan. Earlier plans are historical.</p>';
 root.querySelector('#security-incidents').innerHTML=items.items.map(r=>'<article class="card"><h4>'+esc(r.evidence.path)+'</h4><p>'+badge(r.state)+' · Updated '+date(r.updated)+'</p><details><summary>Detection evidence</summary><pre>'+esc(JSON.stringify(r.evidence,null,2))+'</pre></details><div class="actions"><button data-incident-review="'+r.id+'">Review incident</button><button data-incident-case="'+r.id+'">Incident case</button><button data-incident-timeline="'+r.id+'">Incident timeline</button><button data-incident-matches="'+r.id+'">Find hash across fleet</button><button data-incident-related="'+r.id+'">Related evidence</button></div><div class="actions"><button data-preserve-incident="'+r.id+'">Prepare evidence copy</button>'+incidentPlanAction(r)+'</div>'+(r.plans||[]).map(p=>'<section class="card"><h4>Response plan · '+badge((p.state==='approved'&&p.expires<Date.now()/1000)||(p.state==='draft'&&Date.now()/1000-p.created>86400)?'expired':p.state)+'</h4><p>'+esc(p.content.summary)+'</p><p class="help">'+esc(p.content.uncertainty)+'</p><ol>'+p.content.steps.map(step=>'<li><strong>'+esc(step.action)+'</strong><p>'+esc(step.reason)+'</p><p>Impact: '+esc(step.impact)+'</p><p>Verify: '+esc(step.verification)+'</p><small>Evidence: '+esc(step.evidence_ids.join(', '))+'</small></li>').join('')+'</ol><p class="help">Manual execution only. Approval does not modify the target.</p>'+(p.content.evidence_scope?'<details><summary>Shared related evidence snapshot</summary><p class="help">Historical metadata shared with '+esc(p.content.evidence_scope.model)+'. Newer records are outside this snapshot. Review coverage gaps and source identities.</p><pre>'+esc(JSON.stringify(p.content.evidence_scope.snapshot,null,2))+'</pre></details>':'<p class="help">Evidence scope: scanner finding only.</p>')+''+(activeIncident(r)&&p.state==='draft'&&Date.now()/1000-p.created<=86400?'<button data-review-plan="'+p.id+'" data-digest="'+p.evidence_digest+'">Review approval</button>':'<p>Reviewer: '+esc(p.approved_by||'None')+' · Expires '+date(p.expires)+'</p>')+'</section>').join('')+'</article>').join('')||'<p>No stored incidents.</p>';
 root.querySelector('#security-history').innerHTML=history.items.map(r=>'<details class="card"><summary>'+date(r.created)+' · '+esc(r.report.state)+' · '+esc(r.id)+'</summary><pre>'+esc(JSON.stringify(r.report,null,2))+'</pre></details>').join('')||'<p>No durable scan receipts yet.</p>';
 for(const [id,disabled] of [['incident-prev',pager.offset===0],['incident-next',!items.more],['scan-prev',historyOffset===0],['scan-next',!history.more]])root.querySelector('#'+id).disabled=disabled;
 serverIncidentActions(root,hostId,items.items,load);
 root.querySelectorAll('[data-preserve-incident]').forEach(b=>b.onclick=async()=>{b.disabled=true;try{await api('/hosts/'+hostId+'/security/incidents/'+b.dataset.preserveIncident+'/preservation','POST',{});toast('Evidence preparation queued. Refresh evidence copies after the job completes.');}catch(e){toast(e.message);}finally{if(b.isConnected)b.disabled=false;}});
 root.querySelectorAll('[data-plan-incident]').forEach(b=>b.onclick=()=>{
  modal('Review AI evidence sharing','<p>Send scanner evidence to the configured AI provider for an advisory response plan?</p><form id="security-ai-scope"><label class="check"><input type="checkbox" name="include_related">Include related execution and integrity evidence</label><p class="help">Optional: sends matching metadata from the newest 50 receipts per source, up to 64 KiB. Includes paths, hashes, process IDs, observation times and coverage gaps. No command arguments, environment, file contents or raw logs are added. Review Related evidence first. Identity matches do not establish compromise; this is a bounded historical snapshot.</p><p>Global and per-server AI controls apply when the job runs. Approval remains manual-only.</p><button class="primary">Queue advisory AI plan</button></form>');
  const modalTicket=modalRevision,session=sessionRevision;$('#security-ai-scope').onsubmit=async e=>{e.preventDefault();const form=e.currentTarget,button=form.querySelector('button');button.disabled=true;try{await api('/hosts/'+hostId+'/security/incidents/'+b.dataset.planIncident+'/plan','POST',{include_related:form.elements.include_related.checked});if(session!==sessionRevision||modalTicket!==modalRevision||!root.isConnected)return;$('#modal').close();toast('AI plan queued. Refresh after the operation completes.');}catch(e){if(session===sessionRevision&&modalTicket===modalRevision)toast(e.message);}finally{if(button.isConnected)button.disabled=false;}};
 });
 root.querySelectorAll('[data-review-plan]').forEach(b=>b.onclick=()=>{modal('Approve manual response plan','<p>Record your review of this evidence-bound plan? Approval expires in one hour. No quarantine, isolation, deletion or other target action will run.</p><button id="approve-security-plan">Approve for manual response</button>');const ticket=modalRevision,session=sessionRevision,active=()=>ticket===modalRevision&&session===sessionRevision;$('#approve-security-plan').onclick=async event=>{const button=event.target;button.disabled=true;try{await api('/hosts/'+hostId+'/security/plans/'+b.dataset.reviewPlan+'/approve','POST',{evidence_digest:b.dataset.digest});if(active())$('#modal').close();if(session===sessionRevision&&root.isConnected)await load();}catch(e){if(active()){toast(e.message);button.disabled=false;}}};});
 };
 const reload=()=>pager.run(load,error=>toast(error.message));
 root.querySelector('#security-refresh').onclick=reload;
 for(const [id,change] of [['incident-prev',()=>pager.offset=Math.max(0,pager.offset-20)],['incident-next',()=>pager.offset+=20],['scan-prev',()=>historyOffset=Math.max(0,historyOffset-20)],['scan-next',()=>historyOffset+=20]])root.querySelector('#'+id).onclick=()=>{change();reload();};
 root.querySelector('form').onsubmit=async e=>{e.preventDefault();const b=e.target.querySelector('button');b.disabled=true;try{await api('/hosts/'+hostId+'/security','POST',{paths:new FormData(e.target).get('paths').split('\n').map(x=>x.trim()).filter(Boolean)});toast('Security scan queued. Refresh after the operation completes.');}catch(error){toast(error.message);}finally{if(b.isConnected)b.disabled=false;}};
 root.querySelector('#yara-scan-form').onsubmit=async e=>{e.preventDefault();const button=e.target.querySelector('button'),values=new FormData(e.target);button.disabled=true;try{await api('/hosts/'+hostId+'/security/yara','POST',{bundle_id:values.get('bundle_id').trim(),paths:values.get('paths').split('\n').map(x=>x.trim()).filter(Boolean)});toast('YARA scan queued. Review the job log and refresh scan history.');}catch(error){toast(error.message);}finally{if(button.isConnected)button.disabled=false;}};
 const latest=root.querySelector('#security-latest');
 // A failure renders only while its request still owns the panel, so a stale initial failure never overwrites a newer refresh.
 const first=()=>pager.run(load,error=>panelError(latest,'Latest scan coverage and incidents',error,first));
 const panels=[policyTask,...(malwareOverrideTask?[malwareOverrideTask]:[]),first(),renderExecutionScans(root,hostId,alive)];
 for(const [title,render] of [['Evidence copies',renderEvidenceVault],['Evidence archives',renderEvidenceArchives],['Quarantines',renderQuarantines],['Process responses',renderProcessResponses],['Repair preparations',renderRepairPreparations],['Repair stages',renderRepairStages],['Repair publications',renderRepairPublications]])panels.push(isolatedPanel(root,alive,title,render,hostId));
 await Promise.allSettled(panels);
}

function serverIncidentActions(root,hostId,rows,reload){
 const byId=new Map(rows.map(r=>[r.id,r]));
 root.querySelectorAll('[data-incident-review]').forEach(button=>button.onclick=()=>{
  const row=byId.get(button.dataset.incidentReview);
  modal('Review incident',`<p>${esc(row.evidence.path)}</p><p class="help">This records your assessment, not an automatic cleanup. Resolved means you manually verified recovery. False positive does not suppress future detections. A new detection reopens the incident. Changing status supersedes current response plans and cancels queued manual plan requests. Request a new plan after reopening.</p><form id="incident-review-form"><label>Status<select name="state">${['open','acknowledged','false_positive','resolved'].map(state=>`<option value="${state}" ${state===row.state?'selected':''}>${state.replace('_',' ')}</option>`).join('')}</select></label><label>Reason and verification performed<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>Save incident review</button></form>`);
  const form=$('#incident-review-form'),reviewRevision=modalRevision;form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{const data=new FormData(form);await api('/hosts/'+hostId+'/security/incidents/'+row.id,'PUT',{state:data.get('state'),reason:data.get('reason'),expected_updated:row.updated});if(reviewRevision!==modalRevision||!root.isConnected)return;$('#modal').close();if(root.isConnected)await reload();}catch(error){toast(error.message);}finally{if(save.isConnected)save.disabled=false;}};
 });
 const records=(title,url,format,description)=>{
  modal(title,'<p class="help">'+esc(description)+'</p><div id="incident-records"></div><div class="actions"><button id="incident-records-prev">Previous</button><button id="incident-records-next">Next</button></div>');
  const target=$('#incident-records'),previous=$('#incident-records-prev'),next=$('#incident-records-next'),revision=modalRevision;
  const pager=panelPager(()=>root.isConnected&&target.isConnected&&modalRevision===revision,50);
  const load=async()=>{const request=pager.begin();previous.disabled=true;next.disabled=true;try{const data=await api(url+'?offset='+pager.offset);if(!pager.live(request))return;target.innerHTML=data.items.map(format).join('')||'<p>No recorded matches or events.</p>';previous.disabled=pager.offset===0;next.disabled=!data.more;}catch(error){if(pager.live(request)){target.textContent=error.message;previous.disabled=pager.offset===0;}}};
  previous.onclick=()=>{pager.offset=Math.max(0,pager.offset-50);load();};next.onclick=()=>{pager.offset+=50;load();};load();
 };
 root.querySelectorAll('[data-incident-case]').forEach(button=>button.onclick=()=>AdminTools.incidentCase(hostId,byId.get(button.dataset.incidentCase),reload));
 root.querySelectorAll('[data-incident-related]').forEach(button=>button.onclick=()=>incidentRelatedEvidence(root,hostId,button.dataset.incidentRelated));
 root.querySelectorAll('[data-incident-timeline]').forEach(button=>button.onclick=()=>records('Incident timeline','/hosts/'+hostId+'/security/incidents/'+button.dataset.incidentTimeline+'/timeline',e=>'<article><h3>'+esc(e.kind)+' · '+date(e.created)+'</h3><p>'+esc(e.actor)+'</p><pre>'+esc(JSON.stringify(e.details,null,2))+'</pre></article>','Timeline recording begins with this version. Older scan receipts and plans remain available.'));
 root.querySelectorAll('[data-incident-matches]').forEach(button=>button.onclick=()=>{const row=byId.get(button.dataset.incidentMatches);records('Matching file hashes','/security/indicators/'+encodeURIComponent(row.evidence.sha256),r=>'<article class="card"><a href="'+serverLink(r.host_id,'security')+'">'+esc(hostName(r.host_id))+'</a><p>'+esc(r.path)+' · '+badge(r.state)+'</p><small>Updated '+date(r.updated)+'</small></article>','Matches are recorded detections, not a new scan or proof that other servers are clean. Identical hashes do not establish malicious intent.');});
}

async function serverConnection(revision,{root,hostId}){
 let saved=await api('/hosts/'+hostId+'/connection');
 const current=()=>currentView(revision,'servers')&&root.isConnected;
 if(!current())return;
 root.innerHTML=`<section class="card"><form id="server-connection-form"><div class="form-grid">
 <label>Connection mode<select name="transport"><option value="direct">Direct SSH</option><option value="gcp_iap">Google Cloud IAP</option></select></label>
 <label>SSH address / hostname<input name="address" required maxlength="253" value="${esc(saved.address)}"></label>
 <label>SSH port<input name="port" type="number" min="1" max="65535" required value="${saved.port}"></label>
 </div><div id="iap-fields" class="form-grid">
 <label>GCP project ID<input name="project" maxlength="63" value="${esc(saved.project)}"></label>
 <label>Zone<input name="zone" placeholder="us-central1-a" maxlength="63" value="${esc(saved.zone)}"></label>
 <label>Instance name<input name="instance" maxlength="63" value="${esc(saved.instance)}"></label>
 </div><p class="help">IAP uses the project, zone and instance instead of the saved address. Install Google Cloud CLI and configure its identity in the Mr Patchy runtime first. Grant IAP tunnel access and instance read permissions, and allow the IAP source range to reach the VM’s SSH port. See docs/GCP.md for deployment instructions.</p>
 <p class="help">The pinned host fingerprint and restricted drpatch key remain required in both modes. A changed VM identity requires verification from a trusted console.</p>
 <button class="primary" type="submit">Save connection</button> <button type="button" id="server-connection-test">Test saved connection</button><p id="connection-result" role="status"></p></form></section>
 <section class="card" id="server-recovery"><h3>Host identity &amp; recovery</h3><p>Pinned SSH fingerprint: <code id="pinned-fingerprint"></code></p>
 <form id="server-fingerprint-form"><label>Verified SHA256 fingerprint<input name="fingerprint" required pattern="SHA256:[A-Za-z0-9+\\/]{43}" maxlength="50" autocomplete="off" placeholder="SHA256:…"></label><p class="help">Read it on the target’s trusted console, using this command.</p><pre>ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256</pre><p class="help">Never copy a key offered by the connection being repaired. Replacing an existing pin is audited and requires confirmation.</p><label class="check" id="replace-pin-row"><input type="checkbox" name="replace_existing">I verified the new fingerprint on the trusted console and want to replace the current pin</label><button id="server-fingerprint-save">Pin fingerprint</button><p id="fingerprint-result" role="status"></p></form>
 <div class="actions"><a class="button" id="server-recovery-installer" href="/api/hosts/${esc(hostId)}/installer" download>↓ Download / rerun installer</a><button type="button" id="server-recovery-finish">Finish / verify installation</button></div><p class="help">The installer is personalized for this server and keeps its record, identity and history. Run it from a trusted console if the SSH route is broken, then switch the connection mode above if needed and test the saved connection.</p></section>
 <section class="card"><h3>GCP connection checks</h3><p>For direct SSH, use a reachable private address or reserved static external IP. Ephemeral external IPs can change after stop/start. A stopped or preempted VM cannot respond to polling.</p><p>Keep drpatch separate from metadata-managed and OS Login users. After an SSH policy change, verify the local account and rerun this server’s installer if needed. IAP provides network access; it does not repair guest SSH authentication or install keys.</p></section>`;
 const form=root.querySelector('form'),mode=form.elements.transport,fields=root.querySelector('#iap-fields'),result=root.querySelector('#connection-result');
 mode.value=saved.transport;
 mode.onchange=()=>{fields.classList.toggle('hidden',mode.value!=='gcp_iap');for(const name of ['project','zone','instance'])form.elements[name].required=mode.value==='gcp_iap';};mode.onchange();
 const pinForm=root.querySelector('#server-fingerprint-form'),pinned=root.querySelector('#pinned-fingerprint'),pinResult=root.querySelector('#fingerprint-result');
 const host=()=>hosts.find(item=>item.id===hostId);
 const showPin=()=>{const fingerprint=host()?.fingerprint||'';pinned.textContent=fingerprint||'Unpinned';pinForm.querySelector('#replace-pin-row').hidden=!fingerprint;pinForm.elements.replace_existing.checked=false;pinForm.querySelector('button').textContent=fingerprint?'Replace pinned fingerprint':'Pin fingerprint';};showPin();
 pinForm.onsubmit=async event=>{event.preventDefault();const button=pinForm.querySelector('button');button.disabled=true;const fingerprint=pinForm.elements.fingerprint.value.trim();
  try{await api('/hosts/'+hostId+'/fingerprint','PUT',{fingerprint,replace_existing:pinForm.elements.replace_existing.checked});if(host())host().fingerprint=fingerprint;if(current()){pinForm.elements.fingerprint.value='';showPin();pinResult.textContent='Fingerprint saved. Test the saved connection to verify it.';}}
  catch(error){if(current())pinResult.textContent=error.message;}finally{if(button.isConnected)button.disabled=false;}
 };
 root.querySelector('#server-recovery-finish').onclick=()=>finishServer(hostId);
 const inactive=hosts.find(item=>item.id===hostId)?.enabled===false;
 const busy=value=>{for(const button of form.querySelectorAll('button'))button.disabled=value||(inactive&&button.id==='server-connection-test');};busy(false);
 form.onsubmit=async event=>{event.preventDefault();busy(true);const connection=Object.fromEntries(new FormData(form));connection.port=+connection.port;
  try{const updated=await api('/hosts/'+hostId+'/connection','PUT',{connection,expected:saved});if(current()){saved=updated;result.textContent='Connection saved. Test it below or wait for normal polling.';}}
  catch(error){if(current())result.textContent=error.message;}finally{if(current())busy(false);}
 };
 root.querySelector('#server-connection-test').onclick=async()=>{busy(true);result.textContent='Testing saved connection…';
  try{const response=await api('/hosts/'+hostId+'/connection/test','POST',{});if(current())result.textContent=response.message;}
  catch(error){if(current())result.textContent=error.message;}finally{if(current())busy(false);}
 };
}

function packageInspectionFindings(pkg){
 const findings=pkg.findings||[];
 return `<details><summary>${esc(pkg.package)} · ${esc(pkg.state)} · ${findings.length} discrepancies</summary>
 <p>${esc(pkg.installed_identity||'Identity unavailable')}</p><ul>${(pkg.gaps||[]).map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul>
 <div class="table-wrap"><table><thead><tr><th>Path</th><th>Result</th><th>Checks</th><th>Configuration</th></tr></thead>
 <tbody>${findings.map(f=>`<tr><td>${esc(f.path)}</td><td>${esc(f.status)}</td><td>${esc(f.checks)}</td><td>${f.configuration_file?'Yes':'No'}</td></tr>`).join('')}</tbody></table></div></details>`;
}

function vendorInspectionFindings(report){
 const vendor=report.vendor_verification;
 return vendor?`<details open><summary>Vendor comparison · ${esc(vendor.state)}</summary><pre>${esc(JSON.stringify(vendor,null,2))}</pre></details>`:'';
}

async function serverIntegrityFindings(revision,{root,hostId}){
 const endpoint='/hosts/'+encodeURIComponent(hostId);
 const current=()=>root.isConnected&&currentView(revision,'servers');
 const findings=items=>`<div class="table-wrap"><table class="integrity-findings-table"><thead><tr><th>Path or source</th><th>Finding</th></tr></thead>
 <tbody>${items.map(item=>`<tr><td>${esc(item.path||'Collector')}</td><td>${esc(item.issue||'No detail recorded')}</td></tr>`).join('')}</tbody></table></div>`;
 const result=await api(endpoint+'/integrity-findings');
 if(!current())return;
 const now=Date.now()/1000;
 const observationTime=(timestamp,maxAge)=>{
  if(!Number.isFinite(timestamp)||timestamp<=0)return 'Not reported';
  const age=now-timestamp;
  return date(timestamp)+(age<0?' · future-dated':age>maxAge?' · stale':'');
 };
 const alert=result.resolved_alert;
 root.innerHTML=`<section class="card"><h3>Latest stored findings</h3>
 <dl class="server-facts">${serverFact('Last server contact',observationTime(result.last_seen,120))}${serverFact('Telemetry collected',observationTime(result.collected,120))}${serverFact('Last hash sweep',observationTime(result.hashed_at,360))}</dl>
 ${result.inactive?'<p class="help">Management is inactive. This is retained telemetry.</p>':''}
 ${result.items.length?findings(result.items):'<p>No findings in the latest stored snapshot. Missing or stale observations cannot verify integrity.</p>'}</section>
 ${alert?`<section class="card"><h3>Last resolved integrity alert</h3><p class="help">Opened ${date(alert.opened_at)}. The alert stores the most recent report from that episode.</p>
 ${alert.complete?findings(alert.items):'<p>The retained alert did not contain a complete list of findings.</p>'}</section>`:''}
 ${isAdmin()?`<section class="card"><h3>Recorded inspection findings</h3><p class="help">Browse retained package and vendor verification results. Periodic collector snapshots are replaced when new readings arrive.</p>
 <div id="integrity-inspection-results">${PatchyUI.loading()}</div></section>`:''}`;
 if(!isAdmin())return;
 const results=root.querySelector('#integrity-inspection-results');
 const load=async offset=>{
  const page=await api(endpoint+'/security/inspections?offset='+offset);
  if(!current())return;
  results.innerHTML=page.items.map(({created,report})=>`<article><h4>${date(created)} · ${badge(report.state)}</h4>
  ${vendorInspectionFindings(report)}${(report.packages||[]).map(packageInspectionFindings).join('')}
  ${!report.vendor_verification&&!report.packages?.length?'<p class="help">This receipt has no package or vendor comparison.</p>':''}</article>`).join('')||'<p>No retained inspections on this page.</p>';
  if(offset||page.more)serverPagination(results,offset,page.more,load,6);
 };
 const initialLoad=async()=>{
  try{await load(0);}catch(error){if(current())panelError(results,'Inspection findings',error,initialLoad);}
 };
 await initialLoad();
}

async function serverIntegrity(revision,{root,hostId}){
 const current=()=>root.isConnected&&currentView(revision,'servers');
 const pager=panelPager(current,6);
 root.innerHTML=`<p class="notice">Package verification compares files with this server’s local package database. It does not independently verify vendor signatures or prove malware. Startup entries and configuration changes need review.</p>
 <section class="card"><form id="security-inspection-form"><label>Installed package names, one per line (maximum 16)<textarea name="packages" placeholder="openssh-server
coreutils"></textarea></label><label class="check"><input type="checkbox" name="persistence" checked>Inventory startup and custom locations</label><label>Additional files or directories, one absolute path per line (maximum 16)<textarea name="custom_paths" placeholder="/srv/myapp/config.json"></textarea></label><p class="help">Custom scope shares the reviewed startup baseline. Scope changes require a fresh complete inventory and baseline review. No file contents are collected.</p><p class="help">Read-only: no package scripts, repairs, quarantine or AI uploads. Inventory records paths, ownership, permissions, symlink targets and hashes, without file contents. User home directories require explicit selection; runtime-only persistence is outside this inventory.</p><button class="primary">Queue inspection</button></form></section>
 <section class="card"><h3>Verify against an authenticated vendor package</h3><form id="vendor-inspection-form"><label>Offline bundle ID<input name="bundle_id" required pattern="[A-Za-z0-9_\\-]{1,64}" maxlength="64"></label><p class="help">An administrator must provision this bundle and a trusted signing key on the controller. Debian/Ubuntu or RPM regular-file bytes only; exact installed version, epoch and architecture required. Read-only; no scripts or repairs. Authentication failures appear in the job log.</p><button>Queue vendor verification</button></form></section>
 <section id="persistence-baseline" class="card"></section><section id="persistence-monitor" class="card"></section><section id="persistence-incidents" class="card"></section><div class="actions"><button id="inspection-refresh">Refresh inspections</button></div><div id="inspection-reports"></div><div class="actions"><button id="inspection-prev">Previous inspections</button><button id="inspection-next">Next inspections</button></div>`;
 const load=async()=>{const request=pager.begin();const [result,baseline]=await Promise.all([api('/hosts/'+hostId+'/security/inspections?offset='+pager.offset),api('/hosts/'+hostId+'/security/baseline')]);if(!pager.live(request))return;
 renderPersistenceBaseline(root,hostId,baseline,load,current);
 root.querySelector('#inspection-reports').innerHTML=result.items.map(item=>{const report=item.report,inventory=report.persistence;return '<section class="card"><h3>'+date(item.created)+' · '+badge(report.state)+'</h3><p>Trust basis: '+esc(report.trust_basis==='controller_authenticated_rpm_artifact'?'controller-authenticated RPM artifact':report.trust_basis==='controller_authenticated_debian_artifact'?'controller-authenticated Debian artifact':'local package database')+'</p>'+vendorInspectionFindings(report)+report.packages.map(packageInspectionFindings).join('')+(inventory?'<button data-compare-inspection="'+esc(item.id)+'">Compare startup inventory</button><div class="inspection-comparison"></div><details><summary>Startup inventory · '+inventory.entries.length+' entries · '+esc(inventory.state)+'</summary><pre>'+esc(JSON.stringify(inventory,null,2))+'</pre></details>':'')+'<details><summary>Full inspection receipt and coverage</summary><pre>'+esc(JSON.stringify(report,null,2))+'</pre></details></section>';}).join('')||'<p>No inspection receipts yet. Queue an inspection and refresh when its job completes.</p>';
 root.querySelectorAll('[data-compare-inspection]').forEach(button=>{button.onclick=async()=>{button.disabled=true;const output=button.nextElementSibling;try{const comparison=await api('/hosts/'+hostId+'/security/inspections/'+encodeURIComponent(button.dataset.compareInspection)+'/comparison');if(!current()||!button.isConnected)return;output.innerHTML='<p>'+esc(comparison.note)+'</p><p>Previous inventory: '+(comparison.previous_created?date(comparison.previous_created):'None')+'</p><pre>'+esc(JSON.stringify(comparison.changes,null,2))+'</pre>';}catch(error){if(current()&&button.isConnected)output.textContent=error.message;}finally{if(button.isConnected)button.disabled=false;}};});
 root.querySelector('#inspection-prev').disabled=pager.offset===0;root.querySelector('#inspection-next').disabled=!result.more;
 };
 pager.bind(root,'inspection',load);
 root.querySelector('#vendor-inspection-form').onsubmit=async event=>{event.preventDefault();const form=event.target,button=form.querySelector('button');button.disabled=true;
 try{await api('/hosts/'+hostId+'/security/vendor-inspections','POST',{bundle_id:new FormData(form).get('bundle_id').trim()});if(current())toast('Vendor verification queued. Review its job log and refresh inspections.');}
 catch(error){if(current())toast(error.message);}finally{if(current())button.disabled=false;}
 };
 root.querySelector('#security-inspection-form [name=custom_paths]').oninput=e=>e.target.dataset.edited='true';
 root.querySelector('form').onsubmit=async event=>{event.preventDefault();const form=event.target,button=form.querySelector('button');button.disabled=true;const values=new FormData(form);
 try{await api('/hosts/'+hostId+'/security/inspections','POST',{packages:values.get('packages').split('\n').map(x=>x.trim()).filter(Boolean),persistence:values.has('persistence'),custom_paths:values.get('custom_paths').split('\n').map(x=>x.trim()).filter(Boolean)});if(current())toast('Inspection queued. Refresh after the job completes.');}
 catch(error){if(current())toast(error.message);}finally{if(current())button.disabled=false;}
 };
 const inspections=()=>pager.run(load,error=>panelError(root.querySelector('#inspection-reports'),'Inspection receipts and startup baseline',error,inspections));
 await Promise.allSettled([inspections(),renderPersistenceMonitoring(root,hostId,current)]);
}


async function serverAgent(revision,{root,hostId}){
 const data=await api('/hosts/'+hostId+'/security/agent');if(!currentView(revision,'servers')||!root.isConnected)return;
 const status=data.status;
 root.innerHTML=`<section class="card"><h3>Agent health ${badge(status.state)}</h3>${data.enrolled_outdated?'<p>The enrolled helper version differs from this controller release. Live verification is required before upgrading.</p>':''}<p>Last live verification: ${date(status.checked)}${status.stale?' · verification is stale':''}</p><p class="help">Checks compare the installed helpers with the enrolled baseline and this controller release. Unexpected changes are suspected tampering or configuration drift, not proof of malware. A compromised root/kernel cannot be independently attested through this agent.</p><ul>${(status.issues||[]).map(i=>`<li>${esc(i.path)}: ${esc(i.kind)}</li>`).join('')}</ul><div class="actions"><button id="agent-check">Check agent now</button><button id="agent-update">Upgrade / repair agent</button><button id="agent-refresh">Refresh status</button></div></section>
 ${agentPolicyCard(data)}<section class="card" id="server-spool-limit"></section><section class="card"><h3>Verification receipt</h3><pre>${esc(JSON.stringify(status.report||{},null,2))}</pre></section>`;
 AdminTools.spoolBatchLimit(root.querySelector('#server-spool-limit'),hostId);
 {const buttons=['check','update'].map(a=>root.querySelector('#agent-'+a));let pending=false;
 const submit=async(action,done)=>{if(pending)return;pending=true;buttons.forEach(b=>b.disabled=true);try{await api('/hosts/'+hostId+'/security/agent/'+action,'POST',{});if(done)done();toast('Agent '+action+' queued');}catch(e){toast(e.message);}finally{pending=false;buttons.forEach(b=>{if(b.isConnected)b.disabled=false;});}};
 root.querySelector('#agent-check').onclick=()=>submit('check');
 root.querySelector('#agent-update').onclick=()=>{modal('Review agent upgrade','<p>Redeploy the root-owned collector and helper files and restart the agent service on this server? Live verification runs first, and only one agent job can run at a time.</p><p class="help">No operating-system packages are changed. Review the result in Activity.</p><button class="primary" id="confirm-agent-update">Upgrade / repair agent</button>');const revision=modalRevision;$('#confirm-agent-update').onclick=async e=>{e.currentTarget.disabled=true;await submit('update',()=>{if(revision===modalRevision)$('#modal').close();});if(revision===modalRevision&&$('#modal').open&&$('#confirm-agent-update'))$('#confirm-agent-update').disabled=false;};};}
 root.querySelector('#agent-refresh').onclick=()=>serverAgent(revision,{root,hostId});
 root.querySelector('#agent-policy').onsubmit=async e=>{e.preventDefault();const f=e.currentTarget,button=f.querySelector('button[type=submit]');const choice=key=>({inherit:null,on:true,off:false})[f.elements[key].value];
  button.disabled=true;try{await api('/hosts/'+hostId+'/security/agent','PUT',{auto_upgrade:choice('auto_upgrade'),auto_repair:choice('auto_repair'),expected:data.policy});toast('Agent policy saved');if(currentView(revision,'servers')&&root.isConnected)await serverAgent(revision,{root,hostId});}catch(error){toast(error.message);}finally{if(button.isConnected)button.disabled=false;}};
}
/* Per-server choice for each Agent health option (#621): inherit the fleet
 default, or hold an explicit On/Off override. "Use global default" removes the
 override so the server follows later default changes. */
function agentPolicyCard(data){
 const policy=data.policy||{},sources=data.sources||{},global=data.global||null;
 const state=value=>value===true?'On':'Off';
 const options=[['auto_upgrade','Automatically upgrade outdated enrolled helpers'],['auto_repair','Automatically repair collector/helper drift and inactive services']];
 const rows=options.map(([key,label])=>{
  const inherited=sources[key]==='inherited',effective=policy[key]===true;
  const globalText=global&&typeof global[key]==='boolean'?state(global[key]):'unavailable';
  const selected=inherited?'inherit':effective?'on':'off';
  const opt=(value,text)=>`<option value="${value}" ${selected===value?'selected':''}>${esc(text)}</option>`;
  const status=inherited?`<span class="badge">Inherited</span> Uses the global default, currently ${esc(globalText)}.`:`<span class="badge warning">Override</span> This server is set to ${esc(state(effective))}; the global default is ${esc(globalText)}.`;
  return `<div class="agent-policy-option" data-option="${key}" data-source="${inherited?'inherited':'override'}"><label>${esc(label)}<select name="${key}">${opt('inherit','Use global default ('+globalText+')')}${opt('on','On for this server')}${opt('off','Off for this server')}</select></label><p class="help agent-policy-effective">Effective: <strong>${esc(state(effective))}</strong> · ${status}</p></div>`;
 }).join('');
 return `<section class="card"><h3>Automatic maintenance</h3><form id="agent-policy">${rows}<p class="help">Fleet defaults are in <a href="#settings/agents">Settings → Agent maintenance</a>. Changing a default updates inheriting servers only. Off by default. Checks run about every five minutes when the server is idle. Automatic updates are limited to two attempts per day, at least one hour apart. Active patch/recovery operations block maintenance. Changing SSH keys, sudo policy, bridge identity, unsafe directories or unexpected systemd overrides requires trusted-console recovery. No operating-system packages, cloud permissions or malware quarantine are changed.</p><button type="submit" class="primary">Save agent policy</button></form></section>`;
}


function renderPersistenceBaseline(root,hostId,data,reload,current){
 const panel=root.querySelector('#persistence-baseline');
 panel.innerHTML='<h3>Reviewed startup baseline · '+badge(data.state)+'</h3><div class="actions"><button id="browse-startup-files">Browse startup files</button></div><p>Compare future inspections with an administrator-reviewed inventory. Matches describe observed metadata, not a clean-host verdict. Queue inspections regularly; observations expire after 24 hours.</p>'+(data.baseline?'<p>Approved by '+esc(data.baseline.actor)+' · '+date(data.baseline.created)+'</p><p>'+esc(data.baseline.reason)+'</p>':'<p>No baseline has been approved.</p>')+'<details><summary>File provenance and assessment order</summary><pre>'+esc(JSON.stringify(data.file_review||{note:'File assessment unavailable; refresh before review.'},null,2))+'</pre></details><details><summary>Baseline differences and coverage</summary><pre>'+esc(JSON.stringify(data.comparison,null,2))+'</pre></details><button id="review-startup-baseline" '+(!data.eligible?'disabled':'')+'>Review latest as baseline</button><button id="startup-baseline-history">Baseline review history</button><div id="startup-baseline-history-output"></div>';
 panel.querySelector('#browse-startup-files').onclick=()=>browseStartupFiles(hostId,current);
 {const historyPager=panelPager(current);const loadHistory=async()=>{const request=historyPager.begin(),offset=historyPager.offset;try{const result=await api('/hosts/'+hostId+'/security/baseline/history?offset='+offset);if(!historyPager.live(request))return;const out=panel.querySelector('#startup-baseline-history-output');out.innerHTML='<ul class="baseline-history">'+(result.items.map(row=>'<li><strong>'+esc(row.actor)+'</strong> · '+date(row.created)+'<br>'+esc(row.reason)+'</li>').join('')||'<li>No baseline reviews recorded.</li>')+'</ul><div class="actions"><button id="startup-baseline-history-prev" '+(!offset?'disabled':'')+'>Previous reviews</button><button id="startup-baseline-history-next" '+(!result.more?'disabled':'')+'>Next reviews</button></div>';out.querySelector('#startup-baseline-history-prev').onclick=()=>{historyPager.offset=Math.max(0,offset-20);loadHistory();};out.querySelector('#startup-baseline-history-next').onclick=()=>{historyPager.offset=offset+20;loadHistory();};}catch(e){if(historyPager.live(request))toast(e.message);}};panel.querySelector('#startup-baseline-history').onclick=()=>{historyPager.offset=0;loadHistory();};}
 panel.querySelector('#review-startup-baseline').onclick=()=>{
  modal('Review startup baseline','<p>Approve the entire displayed scope, including missing roots. This replaces the active comparison baseline and can acknowledge existing changes. It does not repair files or certify that they are safe.</p><p>Observed '+date(data.latest.created)+'</p><h4>File provenance before baseline approval</h4><pre>'+esc(JSON.stringify(data.file_review||{note:'File assessment unavailable; refresh before review.'},null,2))+'</pre><h4>Observed inventory</h4><pre>'+esc(JSON.stringify(data.latest.inventory,null,2))+'</pre><form id="startup-baseline-approval"><label>Review reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>Approve startup baseline</button></form>');
  const revision=modalRevision;
  $('#startup-baseline-approval').onsubmit=async e=>{e.preventDefault();const button=e.currentTarget.querySelector('button');button.disabled=true;try{await api('/hosts/'+hostId+'/security/baseline','POST',{inspection_id:data.latest.id,evidence_digest:data.latest.digest,review_digest:data.review_digest,expected:data.baseline?.id||'',reason:new FormData(e.currentTarget).get('reason')});if(!current()||revision!==modalRevision)return;$('#modal').close();await reload();}catch(error){if(current()&&revision===modalRevision)toast(error.message);}finally{if(button.isConnected)button.disabled=false;}};
 };
}


async function renderPersistenceMonitoring(root,hostId,current){
 const base='/hosts/'+hostId+'/security';const panel=root.querySelector('#persistence-monitor'),container=root.querySelector('#persistence-incidents');
 // Policy and incident panels load and retry independently: a slow or failed policy never delays incidents, and policy Retry never resets incident pagination.
 const policyPager=panelPager(current);
 const loadPolicy=async()=>{const request=policyPager.begin();let policy;try{policy=await api(base+'/persistence-monitor');}catch(error){if(current()&&request===policyPager.ticket)panelError(panel,'Recurring startup inspections',error,loadPolicy);return;}
 if(!current()||request!==policyPager.ticket)return;
 panel.innerHTML='<h3>Recurring startup inspections</h3><form id="persistence-monitor-form"><label class="check"><input name="enabled" type="checkbox">Enable scheduled inspections</label><label>Interval in hours<input name="interval_hours" type="number" min="1" max="168"></label><label>Additional monitored files or directories, one absolute path per line (maximum 16)<textarea name="custom_paths" placeholder="/srv/myapp/config.json"></textarea></label><p class="help">Custom scope is included alongside startup paths. Changing scope requires a fresh complete inventory and baseline review. Keep manual inspection scope consistent with this policy.</p><label class="check"><input name="link_incidents" type="checkbox">Record startup-change incidents against the approved baseline</label><p class="help">Both options are off by default. Scheduled inspections are read-only and wait for idle servers. Incident recording also applies to manual inspections. Incomplete coverage never becomes a removal detection. No AI upload or remediation is enabled.</p><button>Save startup monitoring</button></form>';
 const form=panel.querySelector('form');for(const key of ['enabled','link_incidents'])form.elements[key].checked=policy[key];form.elements.interval_hours.value=policy.interval_hours;form.elements.custom_paths.value=(policy.custom_paths||[]).join('\n');const manual=root.querySelector('#security-inspection-form [name=custom_paths]');if(!manual.dataset.edited)manual.value=form.elements.custom_paths.value;
 form.onsubmit=async e=>{e.preventDefault();const button=form.querySelector('button');button.disabled=true;try{policy=await api(base+'/persistence-monitor','PUT',{enabled:form.elements.enabled.checked,interval_hours:Number(form.elements.interval_hours.value),link_incidents:form.elements.link_incidents.checked,custom_paths:form.elements.custom_paths.value.split('\n').map(x=>x.trim()).filter(Boolean),expected_revision:policy.revision});if(current())toast('Startup monitoring saved');}catch(e){if(current())toast(e.message);}finally{if(button.isConnected)button.disabled=false;}};
 };
 const pager=panelPager(current,10);
 const load=async()=>{const request=pager.begin(),result=await api(base+'/persistence-incidents?offset='+pager.offset);if(!pager.live(request))return;
 container.innerHTML='<h3>Startup-change incidents</h3><p>Changes require investigation; these are not malware verdicts. Resolving an incident does not change files or the approved baseline. A repeated detection reopens it.</p>'+result.items.map(row=>'<article class="card"><h4>'+badge(row.state)+' · '+date(row.updated)+'</h4><p>Baseline '+esc(row.baseline_id)+'</p><details><summary>Change evidence</summary><pre>'+esc(JSON.stringify(row.evidence,null,2))+'</pre></details><button data-startup-plan="'+esc(row.id)+'">Request startup AI plan</button><button data-startup-review="'+esc(row.id)+'">Review startup incident</button><button data-startup-history="'+esc(row.id)+'">Linked inspections and reviews</button>'+(row.plans||[]).map(plan=>'<section class="card"><h4>Advisory AI plan · '+badge(plan.state)+'</h4><p>'+esc(plan.content.summary)+'</p><p>'+esc(plan.content.uncertainty)+'</p><details><summary>Plan steps and evidence references</summary><pre>'+esc(JSON.stringify(plan.content,null,2))+'</pre></details><p>Manual tasks only. No action is executed by approval.</p>'+(plan.state==='draft'?'<button data-startup-approve="'+esc(plan.id)+'" data-incident="'+esc(row.id)+'" data-digest="'+esc(plan.evidence_digest)+'">Review startup plan approval</button>':'<p>Reviewer: '+esc(plan.approved_by||'None')+'</p>')+'</section>').join('')+'</article>').join('')+'<div class="actions"><button id="startup-prev" '+(!pager.offset?'disabled':'')+'>Previous startup incidents</button><button id="startup-next" '+(!result.more?'disabled':'')+'>Next startup incidents</button><button id="startup-refresh">Refresh startup incidents</button></div>';
 pager.bind(container,'startup',load);
 container.querySelectorAll('[data-startup-plan]').forEach(button=>button.onclick=()=>{const row=result.items.find(r=>r.id===button.dataset.startupPlan);modal('Request startup AI plan','<p>This sends bounded startup paths, hashes, ownership, permissions, link targets, local package origin labels, IPsec hook types and account flags, cloud-init frequency, order and visibility flags, TCP wrappers command types, line numbers, scope and reachability flags, libwrap presence, fail2ban action types and template coverage, baseline references and coverage metadata to your configured AI provider. It may incur API charges. No file contents are sent. The resulting plan is advisory and requires manual review.</p><button id="send-startup-ai">Send metadata and request plan</button>');const revision=modalRevision;$('#send-startup-ai').onclick=async e=>{const save=e.currentTarget;save.disabled=true;try{await api(base+'/persistence-incidents/'+row.id+'/plan','POST',{expected_updated:row.updated});if(current()&&revision===modalRevision){$('#modal').close();toast('Startup AI plan queued. Refresh after it completes.');}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};});
 container.querySelectorAll('[data-startup-approve]').forEach(button=>button.onclick=()=>{modal('Approve advisory startup plan','<p>Record your manual review of this evidence-bound plan? Approval expires after one hour and executes no target actions.</p><button id="approve-startup-ai">Approve for manual startup response</button>');const revision=modalRevision;$('#approve-startup-ai').onclick=async e=>{const save=e.currentTarget;save.disabled=true;try{await api(base+'/persistence-incidents/'+button.dataset.incident+'/plans/'+button.dataset.startupApprove+'/approve','POST',{evidence_digest:button.dataset.digest});if(current()&&revision===modalRevision){$('#modal').close();await load();}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};});
 container.querySelectorAll('[data-startup-review]').forEach(button=>button.onclick=()=>{const row=result.items.find(r=>r.id===button.dataset.startupReview);modal('Review startup incident','<form id="startup-review-form"><label>State<select name="state"><option value="open">Open</option><option value="acknowledged">Acknowledged</option><option value="false_positive">False positive</option><option value="resolved">Resolved manually</option></select></label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>Save startup review</button></form>');const revision=modalRevision;const form=$('#startup-review-form');form.elements.state.value=row.state;form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api(base+'/persistence-incidents/'+row.id,'PUT',{state:form.elements.state.value,reason:form.elements.reason.value,expected_updated:row.updated});if(current()&&revision===modalRevision){$('#modal').close();await load();}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};});
 container.querySelectorAll('[data-startup-history]').forEach(button=>button.onclick=()=>{pagedHistoryModal({title:'Linked startup evidence',body:'startup-evidence',prev:'startup-evidence-prev',next:'startup-evidence-next',prevLabel:'Previous evidence',nextLabel:'Next evidence',url:page=>base+'/persistence-incidents/'+button.dataset.startupHistory+'/history?offset='+page,current});});
 };
 const incidentsLoad=()=>pager.run(load,error=>panelError(container,'Startup-change incidents',error,incidentsLoad));
 await Promise.allSettled([loadPolicy(),incidentsLoad()]);
}

async function renderEvidenceVault(root,hostId,current){
 const panel=document.createElement('section');panel.className='card';root.append(panel);const pager=panelPager(current);
 const base='/hosts/'+hostId+'/security/evidence-copies';
 const load=async()=>{const request=pager.begin();const result=await api(base+'?offset='+pager.offset);if(!pager.live(request))return;
 panel.innerHTML='<h3>Evidence preservation vault</h3><p>Approved copies preserve bytes for investigation. The original stays in place; this does not quarantine a file, stop a process or resolve an incident. Preserved bytes can be acquired to the controller with a separate approval.</p>'+result.items.map(row=>'<article class="card"><h4>'+esc(row.id)+' · '+badge(row.state)+'</h4><p>'+esc(row.snapshot.path||'')+' · '+date(row.created)+'</p><details><summary>Review identity, approval and receipt</summary><pre>'+esc(JSON.stringify(row,null,2))+'</pre></details>'+(row.state==='prepared'?'<button data-copy-approve="'+esc(row.id)+'">Review preservation approval</button>':'<button data-copy-status="'+esc(row.id)+'">Verify vault status</button>')+(row.state==='preserved'?'<button data-copy-acquire="'+esc(row.id)+'">Review controller acquisition</button>':'')+'</article>').join('')+'<div class="actions"><button id="vault-prev" '+(!pager.offset?'disabled':'')+'>Previous evidence copies</button><button id="vault-next" '+(!result.more?'disabled':'')+'>Next evidence copies</button><button id="vault-refresh">Refresh evidence copies</button></div>';
 pager.bind(panel,'vault',load);
 panel.querySelectorAll('[data-copy-status]').forEach(button=>button.onclick=async()=>{button.disabled=true;try{await api(base+'/'+button.dataset.copyStatus+'/status','POST',{});if(current())toast('Read-only vault verification queued; refresh after completion.');}catch(e){if(current())toast(e.message);}finally{if(button.isConnected)button.disabled=false;}});
 panel.querySelectorAll('[data-copy-acquire]').forEach(button=>button.onclick=()=>{const row=result.items.find(r=>r.id===button.dataset.copyAcquire);modal('Acquire preserved evidence','<p>Transfer the preserved file contents to private storage on this controller? Evidence can contain malware and sensitive information. This does not send contents to AI, quarantine the original or resolve the incident. Each approval creates a separate retained copy; storage is not automatically cleaned up. Approval expires after five minutes.</p><pre>'+esc(JSON.stringify(row.snapshot,null,2))+'</pre><form id="archive-approval"><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type ACQUIRE<input name="confirmation" required pattern="ACQUIRE"></label><button>Acquire evidence to controller</button></form>');const revision=modalRevision;const form=$('#archive-approval');form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/acquire','POST',{reason:form.elements.reason.value,confirmation:form.elements.confirmation.value,snapshot_digest:row.snapshot_digest});if(current()&&revision===modalRevision){$('#modal').close();toast('Evidence acquisition queued. Refresh controller evidence after completion.');}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};});
 panel.querySelectorAll('[data-copy-approve]').forEach(button=>button.onclick=()=>{const row=result.items.find(r=>r.id===button.dataset.copyApprove);modal('Approve evidence preservation','<p>Copy this detected file into the root-only evidence vault? The original will remain in place and may still execute. Preparation expires after 15 minutes; execution approval after five minutes.</p><pre>'+esc(JSON.stringify(row.snapshot,null,2))+'</pre><form id="copy-approval"><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type PRESERVE<input name="confirmation" required pattern="PRESERVE"></label><button>Execute approved evidence copy</button></form>');const revision=modalRevision;const form=$('#copy-approval');form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/execute','POST',{reason:form.elements.reason.value,confirmation:form.elements.confirmation.value,snapshot_digest:row.snapshot_digest});if(current()&&revision===modalRevision){$('#modal').close();toast('Approved evidence copy queued. Refresh after completion.');await load();}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};});
 };await load();
}

async function renderEvidenceArchives(root,hostId,current){
 const panel=document.createElement('section');panel.className='card';root.append(panel);const pager=panelPager(current);
 const base='/hosts/'+hostId+'/security/evidence-archives';
 const load=async()=>{const request=pager.begin();const result=await api(base+'?offset='+pager.offset);if(!pager.live(request))return;
 panel.innerHTML='<h3>Controller evidence archive</h3><p>Verified means the retained bytes matched their approved hash at the last check. Private copies and custody records require separate protected backups. Files may contain malware or sensitive data; inspect them only through a controlled forensic workflow. No automatic retention or deletion runs.</p>'+result.items.map(row=>'<article class="card"><h4>'+esc(row.id)+' · '+badge(row.state)+'</h4><p>'+esc(row.snapshot.path||'')+' · Approved '+date(row.created)+' · Last observation '+date(row.last_observation?.created)+'</p><details><summary>Acquisition approval and identity</summary><pre>'+esc(JSON.stringify(row,null,2))+'</pre></details><button data-archive-status="'+esc(row.id)+'">Verify controller copy</button><button data-archive-history="'+esc(row.id)+'">Acquisition custody history</button>'+(row.state==='verified'?'<button data-quarantine-prepare="'+esc(row.id)+'">Prepare file quarantine</button>':'')+'</article>').join('')+'<div class="actions"><button id="archive-prev" '+(!pager.offset?'disabled':'')+'>Previous acquisitions</button><button id="archive-next" '+(!result.more?'disabled':'')+'>Next acquisitions</button><button id="archive-refresh">Refresh controller evidence</button></div>';
 pager.bind(panel,'archive',load);
 panel.querySelectorAll('[data-quarantine-prepare]').forEach(button=>button.onclick=async()=>{button.disabled=true;try{await api(base+'/'+button.dataset.quarantinePrepare+'/quarantine','POST',{});if(current())toast('Read-only quarantine preparation queued. Refresh file responses after completion.');}catch(e){if(current())toast(e.message);}finally{if(button.isConnected)button.disabled=false;}});
 panel.querySelectorAll('[data-archive-status]').forEach(button=>button.onclick=async()=>{button.disabled=true;try{await api(base+'/'+button.dataset.archiveStatus+'/status','POST',{});if(current())toast('Controller evidence verification queued; no target connection is required.');}catch(e){if(current())toast(e.message);}finally{if(button.isConnected)button.disabled=false;}});
 panel.querySelectorAll('[data-archive-history]').forEach(button=>button.onclick=()=>{pagedHistoryModal({title:'Acquisition custody history',body:'archive-history',prev:'archive-history-prev',next:'archive-history-next',prevLabel:'Previous custody records',nextLabel:'Next custody records',url:page=>base+'/'+button.dataset.archiveHistory+'/history?offset='+page,current});});
 };await load();
}

async function renderQuarantines(root,hostId,current){
 const panel=document.createElement('section');panel.className='card';root.append(panel);const pager=panelPager(current);
 const base='/hosts/'+hostId+'/security/quarantines';
 const load=async()=>{const request=pager.begin();const [result,monitor,serviceStatus]=await Promise.all([api(base+'?offset='+pager.offset),api('/hosts/'+hostId+'/security/response-monitor'),api('/hosts/'+hostId+'/security/service-monitor')]);if(!pager.live(request))return;
 panel.innerHTML='<h3>Retained response monitoring</h3><p>One response is checked per server interval, starting with the least recently attempted. Checks read evidence and the original path without moving or restoring files. No contents are sent to AI.</p><form id="response-monitor-policy"><label class="inline-check"><input type="checkbox" name="enabled" '+(monitor.policy.enabled?'checked':'')+'>Automatically verify retained responses</label><label>Minutes between server checks<input type="number" name="interval_minutes" min="5" max="1440" value="'+monitor.policy.interval_minutes+'"></label><label class="inline-check"><input type="checkbox" name="pause_on_problem" '+(monitor.policy.pause_on_problem?'checked':'')+'>Pause other server changes when a check reports a problem</label><p>Pausing also applies to unavailable helpers, connection failures and missing evidence. Turning monitoring off or retiring a watch does not release a server pause.</p><button>Save response monitoring</button></form><p>'+monitor.watched+' watched · '+monitor.problem_count+' problems · '+monitor.overdue_count+' overdue · Estimated full rotation: '+monitor.rotation_minutes+' minutes</p>'+((monitor.problems||[]).length?'<ul>'+monitor.problems.map(problem=>'<li>'+esc(problem.id)+' · '+esc(problem.state.replaceAll('_',' '))+'</li>').join('')+'</ul>':'')+(monitor.scope_limited?'<div class="notice">The 500-response monitoring scope limit was reached. Review retained responses and coverage.</div>':'')+(monitor.pending?'<p>Verification job '+esc(monitor.pending.id)+' · '+badge(monitor.pending.state)+'</p>':'')+'<h3>Recurring service coverage</h3><p>'+serviceStatus.watched+' watches · '+serviceStatus.problem_count+' problems · '+serviceStatus.overdue_count+' overdue · Minimum server rotation: '+serviceStatus.rotation_minutes+' minutes. Queued work and server pauses defer automatic checks. Configure each response below.</p>'+(serviceStatus.scope_limited?'<div class="notice">The 500-service-watch scope limit was reached. Review coverage.</div>':'')+'<h3>Reviewed file responses</h3><p>Quarantine moves an approved file out of its original path and restricts it to root-only reads and writes without execute permission. It can break an application. Running processes and already-open files are not contained. Scope is limited to protected root-owned files under /srv and /opt; a verified controller evidence copy is required. AI-plan approval never executes these actions.</p>'+result.items.map(row=>'<article class="card"><h4>'+badge(row.state)+' · '+esc(row.plan.file.path)+'</h4><p>'+esc(row.id)+' · Prepared '+date(row.created)+' · Last observation '+date(row.observed)+'</p>'+(row.hold?'<div class="notice">Other server changes are paused. Verify this response, restore the file, or review the pause after checking the target and affected services. Interrupted running jobs must first be reconciled in Activity.</div>':'')+'<details><summary>Review response evidence and receipt</summary><pre>'+esc(JSON.stringify(row,null,2))+'</pre></details>'+(row.state==='prepared'?'<button data-response-approve="'+esc(row.id)+'">Review quarantine approval</button>':'<button data-response-status="'+esc(row.id)+'">Verify file response</button>')+((['quarantined','uncertain'].includes(row.state)&&row.receipt.restore_ready&&!row.receipt.restore_attempted)?'<button data-response-restore="'+esc(row.id)+'">Review restoration approval</button>':'')+(row.hold&&!row.publication_id?'<button data-response-release="'+esc(row.id)+'">Review server pause</button>':'')+'<p>Last recorded service observation: '+esc(row.service_observation?.state||'Not checked')+' · '+date(row.service_observation?.created)+'</p><button data-response-services="'+esc(row.id)+'">Check service health</button><button data-response-service-history="'+esc(row.id)+'">Service health history</button><p>Recurring services: '+(row.service_watch?.enabled?'Enabled':'Off')+' · Last automatic state: '+esc(row.service_watch?.last_state||'Not checked')+'</p>'+(row.service_watch?.hold?'<div class="notice">A separate service pause blocks other server changes. Run a manual service check, then review this pause.</div><button data-service-pause-review="'+esc(row.id)+'">Review service pause</button>':'')+'<button data-service-watch-config="'+esc(row.id)+'">Configure service watch</button><button data-response-export="'+esc(row.id)+'">Export response record</button><button data-response-history="'+esc(row.id)+'">File response history</button><p>Automatic watch: '+(row.monitor?.watch.enabled?'Included':'Retired')+' · Last automatic observation: '+esc(row.monitor?.last_check?.state||'Not recorded')+' · '+date(row.monitor?.last_check?.created)+'</p>'+(!['prepared','rejected'].includes(row.state)?'<button data-response-watch="'+esc(row.id)+'">Review automatic watch</button>':'')+'<button data-response-checks="'+esc(row.id)+'">Verification check history</button><p>Process references: '+esc((row.process_observation?.state||'Not checked').replaceAll('_',' '))+' · '+date(row.process_observation?.created)+'</p>'+(['quarantined','uncertain','not_found','console_recovered','replaced','replacement_uncertain'].includes(row.state)?'<button data-response-processes="'+esc(row.id)+'">Inspect process references</button>':'')+'<button data-response-process-history="'+esc(row.id)+'">Process reference history</button>'+(['quarantined','uncertain','not_found','console_recovered','not_moved'].includes(row.state)?'<button data-repair-prepare="'+esc(row.id)+'">Prepare trusted replacement</button>':'')+'</article>').join('')+'<div class="actions"><button id="response-prev" '+(!pager.offset?'disabled':'')+'>Previous file responses</button><button id="response-next" '+(!result.more?'disabled':'')+'>Next file responses</button><button id="response-refresh">Refresh file responses</button></div>';
 pager.bind(panel,'response',load);
 panel.querySelectorAll('[data-repair-prepare]').forEach(button=>button.onclick=()=>{const row=result.items.find(r=>r.id===button.dataset.repairPrepare);modal('Prepare trusted replacement','<p>Authenticate offline replacement bytes and inspect this retained response, package ownership and empty protected destination. This queues read-only checks. It does not transfer replacement bytes to the target, publish a file, execute package scripts, approve repair, signal a process or release a pause.</p><p>'+esc(row.plan.file.path)+'</p><p>The operator-managed bundle must include its signed package authentication chain and a regular file named replacement containing the selected vendor bytes. Existing trusted publisher keys are required. Root ownership, supported original permissions and no extended attributes are required by this preparation policy.</p><form id="trusted-repair-request"><label>Offline vendor bundle ID<input name="bundle_id" required pattern="[A-Za-z0-9_\\-]{1,64}" maxlength="64"></label><button>Queue trusted replacement preparation</button></form>');const revision=modalRevision;const form=$('#trusted-repair-request');form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/repair-preparations','POST',{bundle_id:form.elements.bundle_id.value.trim(),plan_digest:row.plan_digest});if(current()&&revision===modalRevision){$('#modal').close();toast('Read-only trusted replacement preparation queued. Refresh repair preparations after completion.');}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};});

 panel.querySelectorAll('[data-response-processes]').forEach(button=>button.onclick=async()=>{const row=result.items.find(r=>r.id===button.dataset.responseProcesses);button.disabled=true;try{await api(base+'/'+row.id+'/processes','POST',{plan_digest:row.plan_digest});if(current())toast('Read-only process reference inspection queued. Refresh file responses and open Process reference history after completion.');}catch(e){if(current())toast(e.message);}finally{if(button.isConnected)button.disabled=false;}});
 panel.querySelectorAll('[data-response-process-history]').forEach(button=>button.onclick=()=>{
  pagedHistoryModal({title:'Process reference history',intro:'<p>These observations compare the retained original inode with visible process executables, open file descriptors and file mappings. They do not stop processes. No references observed does not establish containment or a clean server. Restricted procfs, nonleader threads with private descriptors, other PID namespaces and changes between reads can hide references. Counts and inspection gaps are retained below.</p>',bodyTag:'div',body:'response-process-history',prev:'response-process-prev',next:'response-process-next',prevLabel:'Previous process observations',nextLabel:'Next process observations',current,
   url:page=>base+'/'+button.dataset.responseProcessHistory+'/processes?offset='+page,
   render:(target,data,revision)=>{target.innerHTML=data.items.map(record=>{const observation=record.report.observation;return '<article class="card"><h4>'+badge(record.state)+' · '+date(record.created)+'</h4><p>Requested by '+esc(record.actor)+(record.report.scope_current?'':' · Response scope changed; this observation is historical')+'</p>'+(observation?'<p>'+observation.processes_examined+' process leaders examined · '+observation.entries_examined+' entries · '+observation.matches.length+' matching process leaders</p><p>Inspection gaps: '+esc(Object.entries(observation.gaps).map(([name,count])=>name.replaceAll('_',' ')+': '+count).join(', ')||'None recorded; this remains a bounded observation')+'</p>'+observation.matches.map(match=>'<p>PID '+match.pid+' · Start ticks '+match.start_ticks+' · '+esc(Object.entries(match.references).map(([kind,count])=>kind.replaceAll('_',' ')+': '+count).join(', '))+'</p>'+((match.references.executable===1&&record.report.scope_current&&Date.now()/1000-record.created>=0&&Date.now()/1000-record.created<=300)?'<button data-process-prepare="'+match.pid+'" data-observation="'+esc(record.id)+'">Prepare process suspension</button>':'')).join(''):'<p>Process references could not be assessed.</p>')+'<details><summary>Observation identity and receipt</summary><pre>'+esc(JSON.stringify(record,null,2))+'</pre></details></article>';}).join('')||'<p>No process reference observations recorded.</p>';
   target.querySelectorAll('[data-process-prepare]').forEach(prepare=>prepare.onclick=async()=>{const file=result.items.find(r=>r.id===button.dataset.responseProcessHistory);prepare.disabled=true;try{await api(base+'/'+file.id+'/process-preparations','POST',{observation_id:prepare.dataset.observation,pid:Number(prepare.dataset.processPrepare),plan_digest:file.plan_digest});if(current()&&revision===modalRevision){$('#modal').close();toast('Read-only process preparation queued. Refresh process responses after completion.');}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(prepare.isConnected)prepare.disabled=false;}});
  }});
 });
 const policyForm=panel.querySelector('#response-monitor-policy');policyForm.onsubmit=async e=>{e.preventDefault();const save=policyForm.querySelector('button');save.disabled=true;try{await api('/hosts/'+hostId+'/security/response-monitor','PUT',{enabled:policyForm.elements.enabled.checked,interval_minutes:Number(policyForm.elements.interval_minutes.value),pause_on_problem:policyForm.elements.pause_on_problem.checked,expected_revision:monitor.policy.revision});if(current()){toast('Response monitoring saved.');await load();}}catch(e){if(current())toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};
 panel.querySelectorAll('[data-response-watch]').forEach(button=>button.onclick=()=>{const row=result.items.find(r=>r.id===button.dataset.responseWatch);modal('Review automatic response watch','<p>'+esc(row.plan.file.path)+' · '+esc(row.id)+'</p><p>Retiring a watch stops future automatic verification and acknowledges its monitoring alerts after your review. It does not delete evidence, resolve the incident or release a server pause. Restored responses leave the retained-response scope; use File integrity to monitor restored files.</p><form id="response-watch-review"><label class="inline-check"><input type="checkbox" name="enabled" '+(row.monitor.watch.enabled?'checked':'')+'>Include this retained response in automatic checks</label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>Save watch review</button></form>');const revision=modalRevision;const form=$('#response-watch-review');form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/watch','PUT',{enabled:form.elements.enabled.checked,expected_revision:row.monitor.watch.revision,plan_digest:row.plan_digest,reason:form.elements.reason.value});if(current()&&revision===modalRevision){$('#modal').close();await load();}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};});
 panel.querySelectorAll('[data-response-checks]').forEach(button=>button.onclick=()=>{pagedHistoryModal({title:'Verification check history',body:'response-check-history',prev:'response-check-prev',next:'response-check-next',prevLabel:'Previous verification checks',nextLabel:'Next verification checks',url:page=>base+'/'+button.dataset.responseChecks+'/checks?offset='+page,current});});
 panel.querySelectorAll('[data-response-status]').forEach(button=>button.onclick=async()=>{button.disabled=true;try{await api(base+'/'+button.dataset.responseStatus+'/status','POST',{});if(current())toast('Read-only file response verification queued. Refresh after completion.');}catch(e){if(current())toast(e.message);}finally{if(button.isConnected)button.disabled=false;}});
 const approve=(row,restore)=>{const word=restore?'RESTORE':'QUARANTINE';modal(restore?'Approve original-file restoration':'Approve file quarantine','<p>'+(restore?'Move the original captured file back to its approved path and restore its permissions? This may reintroduce malware. This is recovery of the original file, not restoration from a trusted vendor. An existing destination is never overwritten.':'Move this file to private quarantine storage? Removing it may stop an application from working. Other server changes remain paused until you verify and review the impact or restore the file.')+' Approval expires after five minutes. No process is stopped or incident resolved.</p><pre>'+esc(JSON.stringify(row.plan,null,2))+'</pre><form id="response-approval"><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type '+word+'<input name="confirmation" required pattern="'+word+'"></label><button>'+(restore?'Restore approved original file':'Quarantine approved file')+'</button></form>');const revision=modalRevision;const form=$('#response-approval');form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+(restore?'/restore':'/execute'),'POST',{plan_digest:row.plan_digest,receipt_digest:row.receipt_digest,reason:form.elements.reason.value,confirmation:form.elements.confirmation.value});if(current()&&revision===modalRevision){$('#modal').close();toast('Approved file response queued. Refresh after completion.');await load();}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};};
 panel.querySelectorAll('[data-response-approve]').forEach(button=>button.onclick=()=>approve(result.items.find(r=>r.id===button.dataset.responseApprove),false));
 panel.querySelectorAll('[data-response-restore]').forEach(button=>button.onclick=()=>approve(result.items.find(r=>r.id===button.dataset.responseRestore),true));
 panel.querySelectorAll('[data-response-release]').forEach(button=>button.onclick=()=>{const row=result.items.find(r=>r.id===button.dataset.responseRelease);modal('Review server pause','<p>Review the target and affected services before allowing other Mr Patchy jobs to run. Keeping a verified file quarantined does not contain running processes. Recording console recovery is your manual assessment and can release an uncertain response; it does not verify a clean server or resolve the incident.</p><form id="response-release"><label>Review<select name="confirmation">'+(row.state==='quarantined'?'<option>KEEP QUARANTINED</option>':'')+'<option>CONSOLE RECOVERED</option></select></label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type the selected review phrase<input name="typed" required></label><button>Release reviewed server pause</button></form>');const revision=modalRevision;const form=$('#response-release');form.onsubmit=async e=>{e.preventDefault();if(form.elements.typed.value!==form.elements.confirmation.value){toast('Type the selected review phrase exactly.');return;}const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/release','POST',{plan_digest:row.plan_digest,receipt_digest:row.receipt_digest,reason:form.elements.reason.value,confirmation:form.elements.typed.value});if(current()&&revision===modalRevision){$('#modal').close();await load();}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};});
 panel.querySelectorAll('[data-service-watch-config]').forEach(button=>button.onclick=async()=>{
  const row=result.items.find(item=>item.id===button.dataset.serviceWatchConfig),opening=modalRevision;button.disabled=true;
  try{
   const [policy,history]=await Promise.all([api(base+'/'+row.id+'/service-watch'),api(base+'/'+row.id+'/service-health')]);if(!current()||opening!==modalRevision)return;
   const choices=history.items.filter(item=>item.state==='healthy'&&item.report.scope_current&&!item.report.scheduled&&Date.now()/1000-item.created>=0&&Date.now()/1000-item.created<=300);
   modal('Configure recurring service checks','<p>Opt in to read-only checks of the exact units from a fresh healthy manual observation. Changed file/publication scope requires a new review. Server pauses and queued work defer automatic checks; one service watch runs per server at most every five minutes. Disabling checks does not clear a service pause.</p><form id="service-watch-policy"><label class="inline-check"><input type="checkbox" name="enabled" '+(policy.enabled?'checked':'')+'>Enable recurring service checks</label><label>Healthy manual baseline<select name="baseline_id"><option value="">Select a check from the last five minutes</option>'+choices.map(item=>'<option value="'+esc(item.id)+'" '+(policy.baseline_id===item.id?'selected':'')+'>'+esc(date(item.created)+' · '+item.report.units.join(', '))+'</option>').join('')+'</select></label><label>Minimum minutes between checks<input name="interval_minutes" type="number" min="5" max="1440" value="'+policy.interval_minutes+'" required></label><label class="inline-check"><input type="checkbox" name="pause_on_problem" '+(policy.pause_on_problem?'checked':'')+'>Add a separate server pause on failed or unavailable service checks</label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>Save service watch</button></form>');
   const revision=modalRevision,form=$('#service-watch-policy');
   form.onsubmit=async event=>{event.preventDefault();const baseline=choices.find(item=>item.id===form.elements.baseline_id.value);if(form.elements.enabled.checked&&!baseline){toast('Select a fresh healthy manual service check.');return;}const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/service-watch','PUT',{expected_revision:policy.revision,plan_digest:row.plan_digest,enabled:form.elements.enabled.checked,interval_minutes:Number(form.elements.interval_minutes.value),pause_on_problem:form.elements.pause_on_problem.checked,baseline_id:baseline?.id||'',report_digest:baseline?.report_digest||'',reason:form.elements.reason.value});if(current()&&revision===modalRevision){$('#modal').close();await load();if(current())toast('Service watch saved. Existing pauses remain until reviewed.');}}catch(error){if(current()&&revision===modalRevision)toast(error.message);}finally{if(save.isConnected)save.disabled=false;}};
  }catch(error){if(current()&&opening===modalRevision)toast(error.message);}finally{if(button.isConnected)button.disabled=false;}
 });
 panel.querySelectorAll('[data-service-pause-review]').forEach(button=>button.onclick=async()=>{
  const row=result.items.find(item=>item.id===button.dataset.servicePauseReview),opening=modalRevision;button.disabled=true;
  try{
   const [policy,history]=await Promise.all([api(base+'/'+row.id+'/service-watch'),api(base+'/'+row.id+'/service-health')]);if(!current()||opening!==modalRevision)return;
   const choices=history.items.filter(item=>item.state==='healthy'&&item.report.scope_current&&!item.report.scheduled&&JSON.stringify(item.report.units)===JSON.stringify(policy.units)&&Date.now()/1000-item.created>=0&&Date.now()/1000-item.created<=300).filter(item=>!history.items.some(other=>other.id!==item.id&&other.created>=item.created&&['problem','unavailable'].includes(other.state)&&other.report.scope_current&&JSON.stringify(other.report.units)===JSON.stringify(policy.units)));
   modal('Review service pause','<p>Release only this service watch’s pause after reviewing affected services. ACCEPT HEALTHY SERVICES requires a current healthy manual check of these exact units. CONSOLE REVIEWED records your separate trusted-console assessment. File, publication, process and other response pauses remain independent. No service is restarted and no incident is resolved.</p><form id="service-pause-review"><label>Review<select name="confirmation">'+(choices.length?'<option>ACCEPT HEALTHY SERVICES</option>':'')+'<option>CONSOLE REVIEWED</option></select></label><label>Healthy manual observation<select name="observation_id"><option value="">No observation selected</option>'+choices.map(item=>'<option value="'+esc(item.id)+'">'+esc(date(item.created)+' · '+item.id)+'</option>').join('')+'</select></label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type the selected phrase<input name="typed" required></label><button>Release reviewed service pause</button></form>');
   const revision=modalRevision,form=$('#service-pause-review');form.onsubmit=async event=>{event.preventDefault();if(form.elements.typed.value!==form.elements.confirmation.value){toast('Type the selected review phrase exactly.');return;}const observation=choices.find(item=>item.id===form.elements.observation_id.value);if(form.elements.confirmation.value==='ACCEPT HEALTHY SERVICES'&&!observation){toast('Select a fresh healthy manual observation.');return;}const save=form.querySelector('button');save.disabled=true;try{const result=await api(base+'/'+row.id+'/service-watch/release','POST',{expected_revision:policy.revision,confirmation:form.elements.typed.value,observation_id:observation?.id||'',report_digest:observation?.report_digest||'',reason:form.elements.reason.value});if(current()&&revision===modalRevision){$('#modal').close();await load();if(current())toast(result.server_changes_paused?'Service pause reviewed. Other server pauses remain active.':'Service pause reviewed.');}}catch(error){if(current()&&revision===modalRevision)toast(error.message);}finally{if(save.isConnected)save.disabled=false;}};
  }catch(error){if(current()&&opening===modalRevision)toast(error.message);}finally{if(button.isConnected)button.disabled=false;}
 });
 panel.querySelectorAll('[data-response-services]').forEach(button=>button.onclick=async()=>{
  const row=result.items.find(r=>r.id===button.dataset.responseServices),opening=modalRevision;button.disabled=true;
  try{
   const previous=await api(base+'/'+row.id+'/service-health');if(!current()||opening!==modalRevision)return;
   const baselines=previous.items.filter(item=>['healthy','problem'].includes(item.state)&&item.report.scope_current&&item.report.target);
   modal('Check response service health','<p>Read selected systemd service properties twice. Every selected service is expected to be loaded, active and successful. These checks do not test application endpoints, determine which services use the file, restart anything, release pauses or establish that a server is clean. Choose only the services you need to review.</p><form id="response-service-health"><label>Compare with<select name="baseline_id"><option value="">No baseline comparison</option>'+baselines.map(item=>'<option value="'+esc(item.id)+'">'+esc(date(item.created)+' · '+item.state+' · '+item.id)+'</option>').join('')+'</select></label><label>Service unit names, one per line<textarea name="units" required rows="4" placeholder="example.service"></textarea></label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>Queue read-only service check</button></form>');
   const revision=modalRevision,form=$('#response-service-health');
   form.elements.baseline_id.onchange=()=>{const baseline=baselines.find(item=>item.id===form.elements.baseline_id.value);if(baseline)form.elements.units.value=baseline.report.units.join('\n');form.elements.units.readOnly=Boolean(baseline);};
   form.onsubmit=async event=>{event.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/service-health','POST',{plan_digest:row.plan_digest,units:form.elements.units.value.split(/\r?\n/).map(unit=>unit.trim()).filter(Boolean),reason:form.elements.reason.value,baseline_id:form.elements.baseline_id.value});if(current()&&revision===modalRevision){$('#modal').close();toast('Read-only service check queued. Review Service health history after completion.');}}catch(error){if(current()&&revision===modalRevision)toast(error.message);}finally{if(save.isConnected)save.disabled=false;}};
  }catch(error){if(current()&&opening===modalRevision)toast(error.message);}finally{if(button.isConnected)button.disabled=false;}
 });
 panel.querySelectorAll('[data-response-service-history]').forEach(button=>button.onclick=()=>{
  pagedHistoryModal({title:'Response service health history',intro:'<p>Point-in-time systemd observations for explicitly selected units. Healthy means only that the sampled properties met the check at that time. Historical or skipped observations cannot authorize file trust, service restart or pause release.</p>',bodyTag:'div',body:'response-service-history',prev:'response-service-prev',next:'response-service-next',prevLabel:'Previous service observations',nextLabel:'Next service observations',current,
   url:page=>base+'/'+button.dataset.responseServiceHistory+'/service-health?offset='+page,
   render:(target,data)=>{target.innerHTML=data.items.map(item=>'<article class="card"><h4>'+badge(item.state)+' · '+date(item.created)+'</h4><p>'+esc(item.actor)+' · '+(item.report.scheduled?'Scheduled watch':'Manual check')+' · '+esc(item.reason)+'</p><p>Captured response state: '+esc(item.report.response_state||'Unknown')+' · Publication: '+esc(item.report.publication_id||'None at capture')+' · '+(item.report.scope_current?'Scope agreed at observation':'Scope or policy changed; historical only')+'</p>'+(item.report.target?'<ul>'+item.report.target.services.map(service=>'<li>'+esc(service.unit)+' · '+esc(service.state)+' · '+esc(service.after?service.after.Id+' · '+service.after.ActiveState+'/'+service.after.SubState+' · '+service.after.Result:'Properties unavailable')+'</li>').join('')+'</ul><p>Coverage gaps: '+esc(item.report.target.gaps.join(', ')||'None recorded')+'</p>':'<p>Service properties unavailable.</p>')+'<p>Baseline comparison: '+esc(item.report.comparison.state)+' · '+esc(item.report.comparison.changes.length)+' changed units'+(item.report.comparison.boot_changed?' · Boot identity changed':'')+'</p><details><summary>Service properties, comparison and binding</summary><pre>'+esc(JSON.stringify(item,null,2))+'</pre></details></article>').join('')||'<p>No service health observations recorded.</p>';
  }});
 });
 panel.querySelectorAll('[data-response-export]').forEach(button=>button.onclick=()=>exportResponseRecord(hostId,result.items.find(row=>row.id===button.dataset.responseExport),current));
 panel.querySelectorAll('[data-response-history]').forEach(button=>button.onclick=()=>{pagedHistoryModal({title:'File response history',body:'response-history',prev:'response-history-prev',next:'response-history-next',prevLabel:'Previous response records',nextLabel:'Next response records',url:page=>base+'/'+button.dataset.responseHistory+'/history?offset='+page,current});});
 };await load();
}

async function renderProcessResponses(root,hostId,current){
 const panel=document.createElement('section');panel.className='card';root.append(panel);const pager=panelPager(current);
 const base='/hosts/'+hostId+'/security/process-responses';
 const load=async()=>{const request=pager.begin();const data=await api(base+'?offset='+pager.offset);if(!pager.live(request))return;
 panel.innerHTML='<h3>Reviewed process responses</h3><p>Prepare a suspension from a fresh executable match in Process reference history. A separate SUSPEND approval can stop that root-owned process leader and its threads. Its children and other processes remain outside this response. This can interrupt services and leave locks held. Recovery requires a separate RESUME approval and may resume malicious execution. No process is automatically signalled or incident resolved.</p>'+data.items.map(row=>'<article class="card"><h4>PID '+row.plan.process.pid+' · '+badge(row.state)+'</h4><p>'+esc(row.id)+' · Prepared '+date(row.created)+' · Observed '+date(row.observed)+'</p>'+(row.hold?'<div class="notice">Process response holds other server changes. Verify and review recovery or record trusted-console recovery. The file response pause is independent.</div>':'')+'<details><summary>Process identity, plan and receipt</summary><pre>'+esc(JSON.stringify(row,null,2))+'</pre></details>'+(row.state==='prepared'?'<button data-process-suspend="'+esc(row.id)+'">Review process suspension</button>':(!['rejected'].includes(row.state)?'<button data-process-verify="'+esc(row.id)+'">Verify process response</button>':''))+(row.state==='suspended'&&row.receipt.resume_ready&&!row.receipt.resume_attempted?'<button data-process-resume="'+esc(row.id)+'">Review process recovery</button>':'')+(row.hold?'<button data-process-release="'+esc(row.id)+'">Review process pause</button>':'')+'<button data-process-events="'+esc(row.id)+'">Process response history</button></article>').join('')+'<div class="actions"><button id="process-prev" '+(!pager.offset?'disabled':'')+'>Previous process responses</button><button id="process-next" '+(!data.more?'disabled':'')+'>Next process responses</button><button id="process-refresh">Refresh process responses</button></div>';
 pager.bind(panel,'process',load);
 const approve=(row,resume)=>{const word=resume?'RESUME':'SUSPEND';modal(resume?'Approve process recovery':'Approve process suspension','<p>'+(resume?'Resume the stopped original process? It may continue executing malware. This does not restore the file or release its independent pause.':'Stop this exact prepared process and its threads? Services may stop responding and locks can remain held. Child processes and other references are not contained. The process may execute a different image between inspection and signal; its identity stays bound and post-action checks can require console recovery.')+' Approval expires in five minutes. No automatic retry or recovery runs after an interruption.</p><pre>'+esc(JSON.stringify(row.plan.process,null,2))+'</pre><form id="process-approval"><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type '+word+'<input name="confirmation" required pattern="'+word+'"></label><button>'+(resume?'Resume approved process':'Suspend approved process')+'</button></form>');const revision=modalRevision;const form=$('#process-approval');form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/actions/'+(resume?'resume':'suspend'),'POST',{plan_digest:row.plan_digest,receipt_digest:row.receipt_digest,reason:form.elements.reason.value,confirmation:form.elements.confirmation.value});if(current()&&revision===modalRevision){$('#modal').close();toast('Approved process response queued. Refresh after completion.');await load();}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};};
 panel.querySelectorAll('[data-process-suspend]').forEach(button=>button.onclick=()=>approve(data.items.find(r=>r.id===button.dataset.processSuspend),false));
 panel.querySelectorAll('[data-process-resume]').forEach(button=>button.onclick=()=>approve(data.items.find(r=>r.id===button.dataset.processResume),true));
 panel.querySelectorAll('[data-process-verify]').forEach(button=>button.onclick=async()=>{button.disabled=true;try{await api(base+'/'+button.dataset.processVerify+'/verify','POST',{});if(current())toast('Read-only process response verification queued. Refresh after completion.');}catch(e){if(current())toast(e.message);}finally{if(button.isConnected)button.disabled=false;}});
 panel.querySelectorAll('[data-process-release]').forEach(button=>button.onclick=()=>{const row=data.items.find(r=>r.id===button.dataset.processRelease);modal('Review process response pause','<p>Check the process and affected services through a trusted console before releasing this pause. ACCEPT PROCESS EXIT requires fresh observed exit. CONSOLE RECOVERED records your manual assertion and can release uncertain state; it sends no signal and proves no malware eradication. Review deferred jobs before releasing any server pause.</p><form id="process-release"><label>Review<select name="confirmation">'+(row.state==='exited'?'<option>ACCEPT PROCESS EXIT</option>':'')+'<option>CONSOLE RECOVERED</option></select></label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type the selected phrase<input name="typed" required></label><button>Release reviewed process pause</button></form>');const revision=modalRevision;const form=$('#process-release');form.onsubmit=async e=>{e.preventDefault();if(form.elements.typed.value!==form.elements.confirmation.value){toast('Type the selected review phrase exactly.');return;}const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/actions/release','POST',{plan_digest:row.plan_digest,receipt_digest:row.receipt_digest,reason:form.elements.reason.value,confirmation:form.elements.typed.value});if(current()&&revision===modalRevision){$('#modal').close();await load();}}catch(e){if(current()&&revision===modalRevision)toast(e.message);}finally{if(save.isConnected)save.disabled=false;}};});
 panel.querySelectorAll('[data-process-events]').forEach(button=>button.onclick=()=>{pagedHistoryModal({title:'Process response history',body:'process-response-history',prev:'process-event-prev',next:'process-event-next',prevLabel:'Previous process records',nextLabel:'Next process records',url:page=>base+'/'+button.dataset.processEvents+'/history?offset='+page,current});});
 };await load();
}

async function renderRepairPreparations(root,hostId,current){
 const panel=document.createElement('section');panel.className='card';panel.id='repair-preparation-panel';root.append(panel);const pager=panelPager(current);
 const load=async()=>{const request=pager.begin();const data=await api('/hosts/'+hostId+'/security/repair-preparations?offset='+pager.offset);if(!pager.live(request))return;
 panel.innerHTML='<h3>Trusted replacement preparations</h3><p>Read-only observations authenticate the selected vendor bytes and check package identity, ownership, retained evidence and destination readiness. Ready means those checks agreed at observation time. It is not execution approval, a clean-host verdict or a continuing guarantee. Use a separate STAGE approval to retain authenticated bytes privately on the target. Live-file publication remains a separate future step.</p>'+data.items.map(row=>'<article class="card"><h4>'+badge(row.state)+' · '+esc(row.path)+'</h4><p>Bundle '+esc(row.bundle_id)+' · Requested by '+esc(row.actor)+' · Observed '+date(row.finished)+'</p>'+(row.report.target?'<p>Observed replacement mode: '+(row.report.target.replacement_mode===null?'Unsupported':'0'+Number(row.report.target.replacement_mode).toString(8))+' · Owner/group policy: root/root. This reuses reviewed original permissions, not authenticated vendor permissions.</p><p>Readiness gaps: '+esc(row.report.target.gaps.map(code=>code.replaceAll('_',' ')).join(', ')||'None recorded')+'</p><ul>'+Object.entries(row.report.target.facts).map(([name,value])=>'<li>'+esc(name.replaceAll('_',' '))+': '+esc(value===null?'Unavailable':value?'Yes':'No')+'</li>').join('')+'</ul>':'')+(row.report.failure?'<p>Preparation unavailable during '+esc(row.report.failure.stage.replaceAll('_',' '))+' · '+esc(row.report.failure.type)+'</p>':'')+'<details><summary>Review replacement authentication and readiness receipt</summary><pre>'+esc(JSON.stringify(row,null,2))+'</pre></details>'+(row.state==='ready'&&row.report.scope_current&&!row.stage_id?'<button data-stage-approve="'+esc(row.id)+'">Review replacement staging</button>':'')+(row.stage_id?'<p>Staging approval: '+esc(row.stage_id)+'. Review its transfer and verification history below.</p>':'')+'</article>').join('')+'<div class="actions"><button id="repair-preparation-prev" '+(!pager.offset?'disabled':'')+'>Previous repair preparations</button><button id="repair-preparation-next" '+(!data.more?'disabled':'')+'>Next repair preparations</button><button id="repair-preparation-refresh">Refresh repair preparations</button></div>';
 pager.bind(panel,'repair-preparation',load);
 panel.querySelectorAll('[data-stage-approve]').forEach(button=>button.onclick=()=>{const row=data.items.find(r=>r.id===button.dataset.stageApprove);modal('Approve private replacement staging','<p>Transfer the authenticated selected file into private, non-executable storage on this server? This retains up to 32 MiB and does not put it into the live pathname. Existing file and process pauses remain active. Approval expires in five minutes. Interrupted transfers are reviewed without an automatic retry. Each server retains at most eight staging operations until an administrator reviews storage through the console.</p><pre>'+esc(JSON.stringify({path:row.path,bundle:row.bundle_id,manifest:row.report.manifest,authentication:row.report.authentication},null,2))+'</pre><form id="replacement-stage-approval"><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type STAGE<input name="confirmation" required pattern="STAGE"></label><button>Stage approved replacement</button></form>');const revision=modalRevision;const form=$('#replacement-stage-approval');form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api('/hosts/'+hostId+'/security/repair-preparations/'+row.id+'/stage','POST',{report_digest:row.report_digest,reason:form.elements.reason.value,confirmation:form.elements.confirmation.value});if(current()&&revision===modalRevision){$('#modal').close();toast('Approved private staging queued. Review Activity and refresh staging after completion.');await load();if(current())root.querySelector('#repair-stage-refresh')?.click();}}catch(error){if(current()&&revision===modalRevision)toast(error.message);}finally{if(save.isConnected)save.disabled=false;}};});
 };await load();
}

async function renderRepairStages(root,hostId,current){
 const panel=document.createElement('section');panel.className='card';panel.id='repair-stage-panel';root.append(panel);const pager=panelPager(current);
 const base='/hosts/'+hostId+'/security/repair-stages';
 const load=async()=>{const request=pager.begin();const data=await api(base+'?offset='+pager.offset);if(!pager.live(request))return;
 panel.innerHTML='<h3>Trusted replacement staging</h3><p>STAGE retains approved vendor bytes privately on the target. A staged receipt proves retained bytes at observation time, not live-file repair, current trust or service health. The original evidence and independent file/process pauses remain intact. Use a separate PUBLISH approval below to put a verified staged file into its live pathname. An uncertain record can also mean a transfer is active; review Activity before verifying it.</p>'+data.items.map(row=>'<article class="card"><h4>'+badge(row.state)+' · '+esc(row.plan.manifest.entries[0].path)+'</h4><p>'+esc(row.id)+' · Approved by '+esc(row.actor)+' · '+date(row.created)+' · Last observation '+date(row.observed)+'</p><p>Approval reason: '+esc(row.reason)+'</p>'+(row.state==='capacity_reached'?'<div class="notice">Target staging capacity reached. Review retained operations and backups through the trusted console. Verification does not free storage.</div>':'')+'<p>Approved payload: '+row.plan.manifest.entries[0].size+' bytes · Private mode 0600 · Approval deadline '+date(row.expires)+'</p>'+(row.report.target?'<p>Retained transfer progress: '+row.report.target.received+' bytes · Payload verified: '+(row.report.target.facts.payload_verified?'Yes':'No')+'</p>':'')+'<p>Scope current at observation: '+(row.report.scope_current?'Yes':'No')+' · Vendor trust rechecked successfully: '+(row.report.trust_current?'Yes':'No')+'</p>'+(row.report.failure?'<p>Observation failed during '+esc(row.report.failure.stage.replaceAll('_',' '))+' · '+esc(row.report.failure.type)+'</p>':'')+'<details><summary>Review staging approval and receipt</summary><pre>'+esc(JSON.stringify(row,null,2))+'</pre></details>'+(row.publication_id?'<p>Publication record: '+esc(row.publication_id)+'. Use its verification and pause review below.</p>':'<button data-stage-status="'+esc(row.id)+'" '+(row.state==='queued'?'disabled':'')+'>Verify staged replacement</button>')+(row.state==='staged'&&row.report.scope_current&&row.report.trust_current&&!row.publication_id?'<button data-publish-approve="'+esc(row.id)+'">Review replacement publication</button>':'')+'<button data-stage-history="'+esc(row.id)+'">Replacement staging history</button></article>').join('')+'<div class="actions"><button id="repair-stage-prev" '+(!pager.offset?'disabled':'')+'>Previous staging records</button><button id="repair-stage-next" '+(!data.more?'disabled':'')+'>Next staging records</button><button id="repair-stage-refresh">Refresh replacement staging</button></div>';
 pager.bind(panel,'repair-stage',load);
 panel.querySelectorAll('[data-publish-approve]').forEach(button=>button.onclick=()=>{const row=data.items.find(r=>r.id===button.dataset.publishApprove);modal('Approve live replacement publication','<p>Move this exact authenticated staged inode into its empty live pathname? Programs or service supervisors may start using it immediately, including execution when its reviewed permissions allow it. This reuses the original root/root permission policy, not authenticated vendor permissions. Same-version vendor bytes can still be vulnerable. The original stays quarantined and any paused original processes stay paused. Publication creates its own server pause; verify the result and review service impact before releasing it. Approval expires in five minutes and interrupted moves are never automatically retried.</p><pre>'+esc(JSON.stringify(row.plan,null,2))+'</pre><form id="publication-approval"><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type PUBLISH<input name="confirmation" required pattern="PUBLISH"></label><button>Publish approved replacement</button></form>');const revision=modalRevision;const form=$('#publication-approval');form.onsubmit=async e=>{e.preventDefault();const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/publish','POST',{report_digest:row.report_digest,reason:form.elements.reason.value,confirmation:form.elements.confirmation.value});if(current()&&revision===modalRevision){$('#modal').close();toast('Approved publication queued. Server changes remain paused pending verification and review.');await load();if(current())root.querySelector('#publication-refresh')?.click();}}catch(error){if(current()&&revision===modalRevision)toast(error.message);}finally{if(save.isConnected)save.disabled=false;}};});
 panel.querySelectorAll('[data-stage-status]').forEach(button=>button.onclick=async()=>{button.disabled=true;try{await api(base+'/'+button.dataset.stageStatus+'/status','POST',{});if(current())toast('Read-only staging verification queued. Refresh after completion.');}catch(error){if(current())toast(error.message);}finally{if(button.isConnected)button.disabled=false;}});
 panel.querySelectorAll('[data-stage-history]').forEach(button=>button.onclick=()=>{pagedHistoryModal({title:'Replacement staging history',body:'repair-stage-history',prev:'repair-stage-event-prev',next:'repair-stage-event-next',prevLabel:'Previous staging events',nextLabel:'Next staging events',url:page=>base+'/'+button.dataset.stageHistory+'/history?offset='+page,current});});
 };await load();
}

async function renderRepairPublications(root,hostId,current){
 const panel=document.createElement('section');panel.className='card';panel.id='publication-panel';root.append(panel);const pager=panelPager(current);
 const base='/hosts/'+hostId+'/security/repair-publications';
 const load=async()=>{const request=pager.begin();const data=await api(base+'?offset='+pager.offset);if(!pager.live(request))return;
 panel.innerHTML='<h3>Reviewed replacement publications</h3><p>PUBLISH makes one staged file live without overwriting an existing destination. Verification checks the approved live inode and retained original; it does not establish service health or a clean host. Review service impact separately before releasing the publication and file pauses. Process pauses remain independent. Monitoring uses the retained-response policy to verify both files after publication.</p>'+data.items.map(row=>'<article class="card"><h4>'+badge(row.state)+' · '+esc(row.plan.stage_plan.manifest.entries[0].path)+'</h4><p>'+esc(row.id)+' · Approved by '+esc(row.actor)+' · '+date(row.created)+' · Observed '+date(row.observed)+'</p><p>Reason: '+esc(row.reason)+' · Published permission policy: 0'+Number(row.plan.stage_plan.replacement_mode).toString(8)+' root/root</p>'+(row.hold?'<div class="notice">Publication pause is active. Verify and review service impact, or record trusted-console recovery. File and process pauses are tracked independently.</div>':'')+'<p>Controller scope current at observation: '+(row.report.scope_current?'Yes':'No')+' · Approved vendor trust rechecked: '+(row.report.trust_current?'Yes':'No')+'</p>'+(row.receipt.facts?'<ul>'+Object.entries(row.receipt.facts).map(([name,value])=>'<li>'+esc(name.replaceAll('_',' '))+': '+(value?'Yes':'No')+'</li>').join('')+'</ul><p>Verification gaps: '+esc((row.receipt.gaps||[]).map(code=>code.replaceAll('_',' ')).join(', ')||'None recorded')+'</p>':'')+'<details><summary>Publication approval and receipt</summary><pre>'+esc(JSON.stringify(row,null,2))+'</pre></details><button data-publication-status="'+esc(row.id)+'" '+(['queued','rejected','console_recovered'].includes(row.state)?'disabled':'')+'>Verify replacement publication</button>'+((row.hold||row.file_hold)&&!['queued','rejected','console_recovered'].includes(row.state)?'<button data-publication-release="'+esc(row.id)+'">Review publication pause</button>':'')+'<button data-publication-history="'+esc(row.id)+'">Replacement publication history</button></article>').join('')+'<div class="actions"><button id="publication-prev" '+(!pager.offset?'disabled':'')+'>Previous publications</button><button id="publication-next" '+(!data.more?'disabled':'')+'>Next publications</button><button id="publication-refresh">Refresh replacement publications</button></div>';
 pager.bind(panel,'publication',load);
 panel.querySelectorAll('[data-publication-status]').forEach(button=>button.onclick=async()=>{button.disabled=true;try{await api(base+'/'+button.dataset.publicationStatus+'/status','POST',{});if(current())toast('Read-only publication verification queued. Refresh after completion.');}catch(error){if(current())toast(error.message);}finally{if(button.isConnected)button.disabled=false;}});
 panel.querySelectorAll('[data-publication-release]').forEach(button=>button.onclick=()=>{const row=data.items.find(r=>r.id===button.dataset.publicationRelease);modal('Review replacement publication pause','<p>Verify the file and affected services before allowing deferred work. KEEP REPLACEMENT requires a fresh verified publication and approved vendor trust; it releases this publication pause and its owning file pause, while process and unrelated pauses remain active. CONSOLE RECOVERED records your trusted-console assessment and releases only this publication pause. Any remaining file pause requires its separate review. No process is resumed and no incident resolved.</p><form id="publication-release"><label>Review<select name="confirmation">'+(row.state==='published'&&row.report.scope_current&&row.report.trust_current?'<option>KEEP REPLACEMENT</option>':'')+'<option>CONSOLE RECOVERED</option></select></label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><label>Type the selected phrase<input name="typed" required></label><button>Release reviewed publication pause</button></form>');const revision=modalRevision;const form=$('#publication-release');form.onsubmit=async e=>{e.preventDefault();if(form.elements.typed.value!==form.elements.confirmation.value){toast('Type the selected review phrase exactly.');return;}const save=form.querySelector('button');save.disabled=true;try{await api(base+'/'+row.id+'/release','POST',{plan_digest:row.plan_digest,receipt_digest:row.receipt_digest,reason:form.elements.reason.value,confirmation:form.elements.typed.value});if(current()&&revision===modalRevision){$('#modal').close();await load();if(current())root.querySelector('#response-refresh')?.click();}}catch(error){if(current()&&revision===modalRevision)toast(error.message);}finally{if(save.isConnected)save.disabled=false;}};});
 panel.querySelectorAll('[data-publication-history]').forEach(button=>button.onclick=()=>{pagedHistoryModal({title:'Replacement publication history',body:'publication-history',prev:'publication-event-prev',next:'publication-event-next',prevLabel:'Previous publication events',nextLabel:'Next publication events',url:page=>base+'/'+button.dataset.publicationHistory+'/history?offset='+page,current});});
 };await load();
}

async function editHostLifecycle(host,deleting=false){
 if(!isAdmin())return;
 const action=deleting?'Delete':(host.enabled===false?'Enable':'Disable');
 modal(action+' server · '+host.name,(deleting?'<p>Remove this server from the managed fleet and remove its local SSH keys, saved repository credentials and enrollment links. Read-only inventory, audit and security records remain under Deleted servers. The remote agent/account is left installed; remove it separately from a trusted console if required. Re-enrollment creates a new server identity. Active work and unresolved response/recovery holds block deletion.</p>':host.enabled===false?'<p>Resume polling and approved future automation. Cancelled jobs are retained in history and will not resume.</p>':'<p>Stop polling, queued operations, scheduled work and host-specific AI requests. Queued work is cancelled and pending enrollment links are revoked. Remote agents, services and already-started target processes are not stopped. Active operations must finish before disabling.</p>')+'<form id="host-lifecycle-form"><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label>'+(deleting?'<label>Type the server name exactly<input name="confirmation" required autocomplete="off"></label>':'')+'<button>'+action+' this server</button></form>');
 const revision=modalRevision,form=$('#host-lifecycle-form');form.onsubmit=async event=>{event.preventDefault();if(deleting&&form.elements.confirmation.value!==host.name){toast('Type the server name exactly.');return;}const save=form.querySelector('button');save.disabled=true;try{
  const body={expected_revision:host.lifecycle_revision||'',reason:form.elements.reason.value};if(deleting)body.confirmation=form.elements.confirmation.value;else body.enabled=host.enabled===false;
  const data=await api('/hosts/'+host.id+(deleting?'':'/lifecycle'),deleting?'DELETE':'PUT',body);
  if(revision!==modalRevision)return;$('#modal').close();if(deleting){await navigateWithToast('#servers','Server deleted from management. Retained history is available under Deleted servers.');}else{await render();toast(action==='Disable'?'Server disabled. '+data.cancelled_jobs+' queued job(s) cancelled.':'Server enabled. Fresh polling will resume.');}
 }catch(error){if(revision===modalRevision)toast(error.message);}finally{if(save.isConnected)save.disabled=false;}};
}

document.addEventListener('click',event=>{
 const serverMenu=document.querySelector('.server-command[open]');
 if(serverMenu&&(!serverMenu.contains(event.target)||event.target.closest('button')))serverMenu.open=false;
 const control=event.target.closest('[data-host-lifecycle],[data-host-delete]');if(!control||!isAdmin())return;
 const id=control.dataset.hostLifecycle||control.dataset.hostDelete,host=hosts.find(item=>item.id===id);
 if(host)editHostLifecycle(host,Boolean(control.dataset.hostDelete));
});

async function deletedServers(revision){
 const root=$('#content');if(!isAdmin()){root.innerHTML=PatchyUI.error('Administrator access required','Deleted server records are retained for administrator review.');return;}
 const rows=await api('/hosts?deleted=true');if(!currentView(revision,'servers'))return;
 root.innerHTML=heading('Deleted servers','Management and local credentials have been removed. Historical records are retained.','<a class="button" href="#servers">← Managed servers</a>')+'<section class="card">'+(rows.length?'<div class="table-wrap"><table><thead><tr><th>Server</th><th>Deleted</th><th></th></tr></thead><tbody>'+rows.map(host=>'<tr><td>'+esc(host.name)+'<small>'+esc(host.address)+'</small></td><td>'+date(host.deleted_at)+'</td><td><a class="button" href="'+serverLink(host.id)+'">View retained records</a></td></tr>').join('')+'</tbody></table></div>':'<p>No deleted servers.</p>')+'</section>';
}

async function retainedSecurity(revision,{root,hostId}){
 const collections=[['history','Scan history'],['execution-scans','Execution scan triggers'],['incidents','Incidents and plans'],['evidence-copies','Preserved evidence metadata'],['evidence-archives','Controller evidence metadata'],['quarantines','File responses'],['repair-preparations','Replacement preparations'],['repair-stages','Staging history'],['repair-publications','Published replacements'],['process-responses','Process responses']];
 root.innerHTML=scannerRecordControls()+'<section class="card"><h3>Retained security records</h3><p>Management is inactive. These are stored records; no target connection or new action runs.</p><label>Records<select id="retained-security-kind">'+collections.map(([key,label])=>'<option value="'+key+'">'+label+'</option>').join('')+'</select></label><div id="retained-security-data"></div><div class="actions"><button id="retained-security-prev">Previous records</button><button id="retained-security-next">Next records</button><button id="retained-security-refresh">Refresh records</button></div></section>';
 const current=()=>currentView(revision,'servers')&&root.isConnected,pager=panelPager(current);
 root.querySelector('#scanner-record-export').onclick=()=>exportResponseRecord(hostId,null,current,true);
 const load=async()=>{const request=pager.begin(),kind=root.querySelector('select').value;const data=await api('/hosts/'+hostId+'/security/'+kind+'?offset='+pager.offset);if(!pager.live(request))return;root.querySelector('#retained-security-data').innerHTML=(data.items||[]).map(item=>'<details><summary>'+esc(item.id||'Record')+' · '+esc(item.state||'')+'</summary><pre>'+esc(JSON.stringify(item,null,2))+'</pre></details>'+(kind==='quarantines'?'<button data-retained-export="'+esc(item.id)+'">Export response record</button>':'')).join('')||'<p>No stored records in this category.</p>';root.querySelectorAll('[data-retained-export]').forEach(button=>button.onclick=()=>exportResponseRecord(hostId,data.items.find(item=>item.id===button.dataset.retainedExport),current));root.querySelector('#retained-security-prev').disabled=!pager.offset;root.querySelector('#retained-security-next').disabled=!data.more;};
 const refresh=pager.bind(root,'retained-security',load);root.querySelector('select').onchange=()=>{pager.offset=0;refresh();};await refresh();
}

function scannerRecordControls(){
 return '<section class="card"><h3>Retain scanner evidence</h3><p class="help">Download stored scan receipts, incidents, reviews and advisory plans for independent retention. No quarantine is required. Other security sources and file-response custody are separate records.</p><button id="scanner-record-export">Export scanner record</button></section>';
}

function exportResponseRecord(hostId,row,current,scanner=false){
 const kind=scanner?'scanner':'response',label=scanner?'Scanner':'Response';
 const base='/hosts/'+hostId+'/security/quarantines';
  modal(scanner?'Export scanner record':'Export response record',(scanner?'<p>Download projected stored scanner receipts, incidents, reviews and advisory plans for this server. Includes sensitive paths and advisory text. Excludes raw scanner output, acquired file bytes, configuration, startup/package inspection and file-response custody. No deletion, target verification or immutable storage is performed. Limits refuse the entire export rather than truncating history. Protect the JSON and retain its checksum independently.</p>':'<p>Download this file response’s stored approvals, custody, receipts, process actions, replacement history and monitoring checks. The JSON contains sensitive paths and investigation metadata. It excludes preserved file bytes and credentials, and does not verify current server state. Keep the file and its checksum in protected independent storage.</p>')+'<form id="response-record-export"><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>Download '+kind+' record</button></form>');
  const revision=modalRevision,session=sessionRevision,form=$('#response-record-export');
  form.onsubmit=async event=>{event.preventDefault();const save=form.querySelector('button');save.disabled=true;
   try{
    const response=await fetch(scanner?'/api/hosts/'+hostId+'/security/export':'/api'+base+'/'+row.id+'/export',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({...(!scanner?{plan_digest:row.plan_digest}:{}),reason:form.elements.reason.value})});
    if(session!==sessionRevision||!current()||revision!==modalRevision)return;
    if(!response.ok){const error=await response.json();if(response.status===401)showLogin();throw Error(typeof error.detail==='string'?error.detail:'Response export failed');}
    const digest=response.headers.get('X-'+label+'-Record-SHA256')||'',disposition=response.headers.get('Content-Disposition')||'';
    const filename=disposition.match(new RegExp('filename="(mrpatchy-'+kind+'-[a-f0-9-]{36}\\.json)"'))?.[1];
    if(!/^[a-f0-9]{64}$/.test(digest)||!filename)throw Error(label+' export integrity headers are missing');
    const bytes=await response.arrayBuffer();
    if(bytes.byteLength>16*1024*1024)throw Error(label+' export exceeds 16 MiB');
    if(globalThis.crypto?.subtle){const hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),v=>v.toString(16).padStart(2,'0')).join('');if(hash!==digest)throw Error(label+' export checksum mismatch');}
    if(session!==sessionRevision||!current()||revision!==modalRevision)return;
    const download=(blob,name)=>{const url=URL.createObjectURL(blob),link=document.createElement('a');link.href=url;link.download=name;document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);};
    // Preserve raw bytes: parsing through JS would round 64-bit inode/timestamp values.
    download(new Blob([bytes],{type:'application/json'}),filename);
    modal(label+' record exported','<p>'+label+' record downloaded. Retain its checksum independently. Hashes detect changes against a trusted digest; they do not authenticate the controller or establish a clean host.</p><pre id="response-record-checksum"></pre><button id="response-record-checksum-download">Download checksum</button>');
    const checksum=digest+'  '+filename+'\n';$('#response-record-checksum').textContent=checksum;
    $('#response-record-checksum-download').onclick=()=>download(new Blob([checksum],{type:'text/plain'}),filename+'.sha256');
   }catch(error){if(session===sessionRevision&&current()&&revision===modalRevision)toast(error.message);}
   finally{if(save.isConnected)save.disabled=false;}
  };
}


async function renderExecutionScans(root,hostId,current){
 const panel=root.querySelector('#execution-scan-panel'),base='/hosts/'+hostId+'/security/execution-scans',pager=panelPager(current);
 panel.innerHTML='<h3>Execution-triggered scans</h3><p>Loading execution scan policy…</p>';
 const load=async()=>{const request=pager.begin();
  const data=await api(base+'?offset='+pager.offset);if(!pager.live(request))return;
  const p=data.policy;
  panel.innerHTML='<h3>Execution-triggered scans</h3><p>'+badge(data.state)+' · '+esc(Object.entries(data.counts||{}).map(([state,count])=>count+' '+state).join(' · ')||'No triggers recorded')+'</p><p class="help">Opt-in ClamAV directory scans prompted by new, fresh, verified eBPF executable identities. Sampling, short-lived or unverified processes, lost events and files that are never executed are outside this trigger coverage. A trigger does not prove that the observed executable or its earlier bytes were scanned. Keep recurring scans enabled where needed.</p>'+
  '<form id="execution-scan-form"><label class="check"><input type="checkbox" name="enabled">Enable scans on verified executions</label><label>Scan directories, one per line<textarea name="paths" required></textarea></label><div class="form-grid"><label>Debounce in seconds<input name="debounce_seconds" type="number" min="15" max="300" required></label><label>Minimum minutes between scans<input name="cooldown_minutes" type="number" min="5" max="60" required></label><label>Maximum scans per hour<input name="max_per_hour" type="number" min="1" max="12" required></label></div><label>Policy review reason<textarea name="reason" minlength="10" maxlength="4000" required></textarea></label><p class="help">Only future eligible spool events are considered. The same path and hash prompts at most one attempt per policy revision. Saving cancels old queued work; running scans must finish first. Existing automatic AI incident-plan settings apply to any detections. This setting does not enable AI or remediation.</p><button>Save execution scan policy</button></form>'+
  '<details><summary>Coverage and collector limitations</summary><pre>'+esc(JSON.stringify({coverage:data.coverage,last_contact:data.last_seen,collector_issues:data.collector_issues},null,2))+'</pre></details><h4>Execution trigger history</h4><div id="execution-scan-history">'+(data.items.map(row=>'<details><summary>'+badge(row.state)+' · '+esc(row.evidence.executable)+' · '+date(row.created)+'</summary><pre>'+esc(JSON.stringify(row,null,2))+'</pre></details>').join('')||'<p>No eligible executions recorded. This is not evidence of a clean server.</p>')+'</div><div class="actions"><button id="execution-scan-prev" '+(!pager.offset?'disabled':'')+'>Previous execution triggers</button><button id="execution-scan-next" '+(!data.more?'disabled':'')+'>Next execution triggers</button><button id="execution-scan-refresh">Refresh execution triggers</button></div>';
  const form=panel.querySelector('form');form.elements.enabled.checked=p.enabled;form.elements.paths.value=p.paths.join('\n');for(const key of ['debounce_seconds','cooldown_minutes','max_per_hour'])form.elements[key].value=p[key];
  form.onsubmit=async event=>{event.preventDefault();const save=form.querySelector('button');save.disabled=true;try{const values=new FormData(form);await api(base,'PUT',{enabled:values.has('enabled'),paths:values.get('paths').split('\n').map(x=>x.trim()).filter(Boolean),debounce_seconds:Number(values.get('debounce_seconds')),cooldown_minutes:Number(values.get('cooldown_minutes')),max_per_hour:Number(values.get('max_per_hour')),reason:values.get('reason'),expected_revision:p.revision});if(current()){toast('Execution scan policy saved');await refresh();}}catch(error){if(current())toast(error.message);}finally{if(save.isConnected)save.disabled=false;}};
  const refresh=pager.bind(panel,'execution-scan',load);
 };
 await pager.run(load,error=>{panel.innerHTML=PatchyUI.error('Unable to load execution-triggered scans',esc(error.message));});
}


function incidentRelatedEvidence(root,hostId,incidentId){
 modal('Related security evidence',`<p class="notice">Exact file hashes and paths connect stored records on this server. Matches do not establish causation or malicious intent. Different hashes at one path represent different recorded bytes.</p><div class="actions related-navigation"><button id="related-prev">Newer records</button><button id="related-next">Older records</button><button id="related-retry">Refresh page</button></div><div id="related-summary" role="status"></div><div id="related-items"></div><p class="help">Each page examines up to 50 receipts per source; empty pages do not prove absence. Historical collection gaps and normal observation retention apply. No target contact, AI upload or response authorization occurs.</p>`);
 const target=$('#related-items'),summary=$('#related-summary'),previous=$('#related-prev'),next=$('#related-next'),retry=$('#related-retry'),revision=modalRevision;
 const pager=panelPager(()=>root.isConnected&&target.isConnected&&modalRevision===revision,50);let boundary=null,digest='';
 const labels={scans:'Scanner findings',executions:'Execution observations',inspections:'File integrity / startup'};
 const relations={path_and_hash:'Same path and SHA-256',hash:'Same SHA-256 at another path',path_different_hash:'Same path · different SHA-256',path_only:'Same path · hash unavailable'};
 const load=async()=>{
  const request=pager.begin(),offset=pager.offset;previous.disabled=true;next.disabled=true;retry.disabled=true;summary.textContent='Searching stored evidence…';
  try{
   const query=new URLSearchParams({offset:String(offset)});if(boundary!==null){query.set('as_of',boundary);query.set('expected_digest',digest);}
   const data=await api('/hosts/'+hostId+'/security/incidents/'+incidentId+'/related?'+query);
   if(!pager.live(request))return;
   boundary=data.as_of;digest=data.evidence_digest;
   summary.innerHTML=`<p class="related-identity"><strong>${esc(data.path)}</strong><code>${esc(data.sha256)}</code></p><p class="help">Records ${offset+1}–${offset+data.page_size} per source · Received by ${date(data.as_of)}</p><div class="related-sources">${Object.entries(data.sources).map(([name,source])=>`<span>${esc(labels[name]||name)}: ${source.examined} examined${source.more?' · older records available':''}${source.limited_receipts?' · '+source.limited_receipts+' receipts with gaps/incomplete metadata':''}${source.entries_omitted?' · '+source.entries_omitted+' entries or package groups outside search budget':''}</span>`).join('')}</div>`;
   target.innerHTML=data.items.map(row=>`<article class="card related-record"><h3>${esc(labels[row.source]||row.source)} · ${date(row.received)}</h3><p class="help">Receipt: ${esc(row.id)} · ${esc(row.state)}${row.observed?' · Target observation '+date(row.observed):''}</p>${row.matches.map(match=>`<section><p class="help">${esc(match.kind)}</p><strong>${esc(relations[match.relation]||match.relation)}</strong><p>${esc(match.path)}</p><code>${esc(match.sha256||'No recorded SHA-256')}</code>${row.source==='executions'?`<p class="help">${match.identity_verified?'Identity reported verified':'Identity not verified'} · Capture: ${esc(match.capture)}${match.uid!==undefined?' · UID '+match.uid:''}</p>`:''}</section>`).join('')}${row.matches_omitted?`<p class="help">${row.matches_omitted} additional matches in this receipt omitted.</p>`:''}${row.gaps.length?`<p class="notice">Receipt gaps: ${row.gaps.map(esc).join(' · ')+(row.gaps_omitted?' · '+row.gaps_omitted+' more gaps in receipt':'')}</p>`:''}<a class="button" href="${serverLink(hostId,row.source==='scans'?'security':row.source==='executions'?'history':'integrity')}" data-related-open>Open source history →</a></article>`).join('')||'<p class="notice">No matching records in this page. Review source coverage and search older pages where available.</p>';
   target.querySelectorAll('[data-related-open]').forEach(a=>a.onclick=()=>$('#modal').close());
   previous.disabled=offset===0;next.disabled=!data.more;
  }catch(error){if(pager.live(request)){summary.textContent=error.message;target.replaceChildren();previous.disabled=offset===0;}}
  finally{if(pager.live(request))retry.disabled=false;}
 };
 previous.onclick=()=>{pager.offset=Math.max(0,pager.offset-50);load();};next.onclick=()=>{pager.offset+=50;load();};retry.onclick=load;load();
}


async function renderServerAIPolicy(panel,hostId,deleted=false){
 const base='/hosts/'+hostId+'/security/ai-policy';let policy=await api(base);
 const saveDone=async(saved,revision,message)=>{
  if(modalRevision!==revision)return;
  policy=saved;$('#modal').close();
  if(!panel.isConnected){
   // A background refresh replaced this panel and started its own policy GET, which may
   // have been read before this save. Swap in a fresh node so that older render (result or
   // error) fails its isConnected guard, then show the saved response here directly.
   const live=$('#server-ai-policy');
   if(live&&live!==panel){const fresh=live.cloneNode(false);live.replaceWith(fresh);panel=fresh;}
  }
  show();toast(message);
 };
 const show=()=>{
  if(!panel.isConnected)return;
  const limit=Number.isSafeInteger(policy.concurrency_limit)?policy.concurrency_limit:2;
  const minimum=Number.isSafeInteger(policy.concurrency_limit_min)?policy.concurrency_limit_min:1;
  const maximum=Number.isSafeInteger(policy.concurrency_limit_max)?policy.concurrency_limit_max:4;
  const needsRepair=policy.needs_repair===true;
  const heading=needsRepair?'Paused for repair':policy.paused?'Paused':policy.workspace_paused?'Workspace paused':policy.global_enabled?'Eligible':'Server AI disabled';
  const toggleLabel=needsRepair?'Repair AI policy':policy.paused?'Resume AI':'Pause AI';
  const repairHelp=needsRepair?'<p class="help">The saved policy is malformed. Repair saves a valid policy and keeps AI paused.</p>':'';
  const occupied=policy.active_lease_count,expiry=policy.earliest_lease_expires_at;
  const occupancy=Number.isSafeInteger(occupied)&&occupied>=0
   ? `<p class="help">${occupied} active investigation lease${occupied===1?'':'s'} at last refresh.${Number.isFinite(expiry)&&expiry>0?' Earliest expiry if not renewed: '+date(expiry)+'.':''} This snapshot does not guarantee global capacity.</p>`
   : '';
  const capacityButton=needsRepair?'':'<button id="server-ai-capacity">Change AI capacity</button>';
  panel.innerHTML=`<div class="toolbar"><div><h3>AI integration · ${heading}</h3>${repairHelp}<p class="help">Applies only to this server. Inventory, patching, schedules, scanning and monitoring continue. Historical AI results remain available.</p></div>${deleted?'':`<div class="actions">${capacityButton}<button id="server-ai-toggle">${toggleLabel}</button></div>`}</div><p><strong>${limit} process investigation slot${limit===1?'':'s'}</strong></p>${occupancy}<p class="help">This limit applies to new investigations. Lowering it leaves active leases in place. Supported range: ${minimum}–${maximum}. ${policy.paused?'New provider calls, including queued proposals, are blocked.':policy.global_enabled?'Processing remains subject to global configuration, eligibility and quotas.':policy.workspace_paused?'Resume AI in Settings → AI &amp; models → Usage limits.':'<a href="#settings/ai/limits">Enable AI in Usage limits</a> to allow enabled use cases, including release planning.'} ${policy.updated?'Last changed '+date(policy.updated)+' by '+esc(policy.actor)+'.':''}</p>`;
  if(deleted)return;
  panel.querySelector('#server-ai-toggle').onclick=()=>{
   const title=needsRepair?'Repair server AI policy':policy.paused?'Resume server AI':'Pause server AI';
   const description=needsRepair?'Replace the malformed policy with a valid paused policy. You can review and resume AI separately after saving.':'Change AI processing for this server only? Historical results are retained. A request already in flight must finish before this change can be saved. Resume respects global settings and existing retry limits.';
   modal(title,`<p>${description}</p><form id="server-ai-form"><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>${needsRepair?'Save repaired policy':'Save AI state'}</button></form>`);
   const form=$('#server-ai-form'),revision=modalRevision;
   form.onsubmit=async e=>{e.preventDefault();const button=form.querySelector('button');button.disabled=true;try{
    const saved=await api(base,'PUT',{paused:needsRepair||!policy.paused,concurrency_limit:limit,expected_revision:policy.revision,reason:new FormData(form).get('reason')});
    await saveDone(saved,revision,needsRepair?'Server AI policy repaired. AI remains paused.':'Server AI state saved');
   }catch(error){toast(error.message);}finally{if(button.isConnected)button.disabled=false;}};
  };
  if(needsRepair)return;
  panel.querySelector('#server-ai-capacity').onclick=()=>{
   modal('Change server AI capacity',`<p>Choose how many independent process investigations this server may occupy. Global concurrency, pause, rate and spend controls still apply. Lowering the value does not cancel work already sent.</p><form id="server-ai-capacity-form"><label>Process investigation slots<select name="limit">${Array.from({length:maximum-minimum+1},(_,index)=>minimum+index).map(value=>`<option value="${value}" ${value===limit?'selected':''}>${value}</option>`).join('')}</select></label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>Save AI capacity</button></form>`);
   const form=$('#server-ai-capacity-form'),revision=modalRevision;
   form.onsubmit=async event=>{event.preventDefault();const button=form.querySelector('button');button.disabled=true;try{
    const data=new FormData(form);const saved=await api(base,'PUT',{paused:policy.paused,concurrency_limit:Number(data.get('limit')),expected_revision:policy.revision,reason:data.get('reason')});
    await saveDone(saved,revision,'Server AI capacity saved');
   }catch(error){toast(error.message);}finally{if(button.isConnected)button.disabled=false;}};
  };
 };show();
}


function startupAtJob(row){
 if(row.at_state==='not_reported')return '<p class="help">at job: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 const at=row.at;if(!at)return '';
 const when=Number.isFinite(at.scheduled_at)?date(at.scheduled_at):'Unknown';
 const owner=at.account?esc(at.account)+(at.uid===null?'':' · UID '+esc(at.uid)):at.uid===null?'Unknown':'UID '+esc(at.uid);
 const notes=[at.environment?at.environment+' exported environment assignments (values not stored)':'',at.redacted?'Credentials redacted':'',at.truncated?'Command limit reached; later or longer lines omitted':''].filter(Boolean).join(' · ');
 const commands=!at.parsed?'<p class="help">The job script layout was not recognized, so no commands are shown. Nothing was guessed.</p>':at.commands.length?`<pre class="ai-run-message startup-at-commands">${esc(at.commands.join('\n'))}</pre>`:'<p class="help">No commands found in this job.</p>';
 return `<h4>at job ${esc(at.job)}${at.running?' · running':''}</h4><dl class="ai-run-facts startup-at-job"><div><dt>Queue</dt><dd>${esc(at.queue)}</dd></div><div><dt>Scheduled</dt><dd>${when}</dd></div><div><dt>Runs as</dt><dd>${owner}</dd></div></dl>${commands}${notes?`<p class="help">${esc(notes)}</p>`:''}`;
}

function browseStartupFiles(hostId,current){
 if(!current())return;$('#modal').close();location.hash=serverLink(hostId,'startup/files');
}

function startupCronLoading(row){
 const loading=row.cron_loading;if(!loading||!['eligible','skipped','unknown'].includes(loading.state))return '';
 const reasons=Array.isArray(loading.reasons)?loading.reasons.map(reason=>`<li>${esc(reason&&reason.detail)}</li>`).join(''):'';
 if(loading.state==='skipped')return `<div class="notice warning startup-cron-loading" role="note"><strong>Cron would skip this file</strong> under the default ${loading.family==='rpm'?'cronie':'Debian cron'} rules, so its jobs are not expected to run if this host runs that daemon with default options. The installed cron implementation is not detected.<ul>${reasons}</ul></div>`;
 if(loading.state==='unknown')return `<p class="help startup-cron-loading">Cron loading: not assessed.${reasons?`</p><ul class="help">${reasons}</ul>`:'</p>'}`;
 return `<p class="help startup-cron-loading">Cron loading: no default ${loading.family==='rpm'?'cronie':'Debian cron'} name, owner or mode rule rejects this file. Whether the cron daemon runs is not evaluated.</p>`;
}

function startupAnacronJobs(row){
 if(row.anacron_state==='not_reported')return '<p class="help">anacron jobs: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 const tab=row.anacron;if(!tab)return '';
 if(!tab.parsed)return '<h4>anacron jobs</h4><p class="help">The file was too large, not UTF-8 or contained NUL bytes, so no jobs are shown. Nothing was guessed.</p>';
 const hours=tab.settings.start_hours_range,delay=tab.settings.random_delay;
 const settings=`<dl class="ai-run-facts startup-anacron-settings"><div><dt>Start hours</dt><dd>${hours?esc(hours.start)+':00–'+esc(hours.end)+':00':'Not set or invalid (anacron default)'}</dd></div><div><dt>Random delay</dt><dd>${delay===null?'Not set or invalid':esc(delay)+' min maximum'}</dd></div></dl>`;
 const period=job=>job.period_name?'@'+esc(job.period_name):esc(job.period_days)+' day'+(job.period_days===1?'':'s');
 const notes=[tab.unparsed?tab.unparsed+' unparsed lines':'',tab.environment?tab.environment+' environment assignments (only the two scheduling values are stored)':'',tab.truncated?'Job limit reached; later jobs omitted':''].filter(Boolean).join(' · ');
 return `<h4>anacron jobs (${esc(tab.jobs.length)})</h4>${settings}${tab.jobs.length?`<div class="table-wrap"><table class="startup-anacron-jobs"><thead><tr><th>Line</th><th>Period</th><th>Delay</th><th>Job</th><th>Command</th></tr></thead><tbody>${tab.jobs.map(job=>`<tr><td>${esc(job.line)}</td><td>${period(job)}</td><td>${esc(job.delay_minutes)} min</td><td><code>${esc(job.identifier)}</code>${job.duplicate_of_line?`<br><small>Shares a timestamp with line ${esc(job.duplicate_of_line)}</small>`:''}</td><td><code>${esc(job.command)}</code>${job.redacted||job.command_truncated?`<br><small>${[job.redacted?'Credentials redacted':'',job.command_truncated?'Truncated':''].filter(Boolean).join(' · ')}</small>`:''}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No jobs found in this file.</p>'}${notes?`<p class="help">${esc(notes)}</p>`:''}`;
}

function startupTcpWrappers(row){
 if(row.tcp_wrappers_state==='not_reported')return '<p class="help">TCP wrappers commands: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 const tab=row.tcp_wrappers;if(!tab)return '';
 const host=tab.libwrap?`<p class="help startup-libwrap">Processes with libwrap mapped · ${esc(tab.libwrap.executables.join(', ')||'none observed')}${tab.libwrap.limited?' (partial scan)':''}. A snapshot can miss processes. A mapping alone cannot confirm rule use.</p>`:'<p class="help">Library use was not observed by this agent.</p>';
 if(!tab.parsed)return host+'<h4>TCP wrappers commands</h4><p class="help">The file was too large, not UTF-8 or contained NUL bytes, so no commands are shown. Nothing was guessed.</p>';
 const effect={spawn:'Forked and waited for; output discarded',twist:'Replaces the daemon; talks to the client',aclexec:'Forked and waited for; a non-zero exit unmatches the entry'};
 const reach=item=>item.reachability==='shadowed'?`Shadowed by ${esc(item.shadowed_by.path)} line ${esc(item.shadowed_by.line)}`:item.reachability==='unknown'?'Unknown':'Reachable';
 const notes=[tab.reachability_unknown?'Reachability unknown: '+tab.reachability_unknown:'',tab.error_line?'libwrap stops reading this file at line '+tab.error_line+' (missing newline or line too long)'+(row.path==='/etc/hosts.deny'?' and denies the request':''):'',tab.skipped?tab.skipped+' entries without a colon are skipped':'',tab.option_errors?tab.option_errors+' entries stop at an invalid option; options before it still run':'',tab.truncated?'Command, daemon or client limit reached; later values omitted':''].filter(Boolean).join(' · ');
 const details=item=>[item.redacted?'Credentials redacted':'',item.command_truncated?'Truncated':'',item.identity_options_ignored.length?item.identity_options_ignored.join(' and ')+' option ignored by this libwrap build':'',item.after_runtime_checks.length?'Runs only if '+item.after_runtime_checks.join(', ')+' succeed first':''].filter(Boolean).join(' · ');
 return `${host}<h4>TCP wrappers commands (${esc(tab.commands.length)} · ${esc(tab.reachable)} reachable)</h4><p class="help">Each command runs through /bin/sh -c as the daemon process user (often root) when a libwrap-linked daemon matches the entry.</p>${tab.commands.length?`<div class="table-wrap"><table class="startup-tcp-wrappers"><thead><tr><th>Line</th><th>Option</th><th>Daemons</th><th>Clients</th><th>Command</th><th>Reachability</th></tr></thead><tbody>${tab.commands.map(item=>`<tr><td>${esc(item.line)}</td><td>${esc(item.option)}<br><small>${esc(effect[item.option])}</small></td><td><code>${esc(item.daemons.join(' '))}</code></td><td><code>${esc(item.clients.join(' '))}</code>${item.matches_every_request?'<br><small>Matches every request</small>':''}</td><td><code>${esc(item.command)}</code>${details(item)?`<br><small>${esc(details(item))}</small>`:''}</td><td>${reach(item)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No spawn, twist or aclexec commands found in this file.</p>'}${notes?`<p class="help">${esc(notes)}</p>`:''}`;
}

function startupCloudInit(tab){
 if(!tab)return '';
 const h=tab.host;
 const host=h?`<p>Package · ${esc(h.package.replace(/_/g,' '))} &nbsp; Disable marker · ${esc(h.disabled)} &nbsp; Boot-finished marker · ${esc(h.finished)}</p>
 <p class="help">Run markers · per-instance ${esc(h.instance)} · per-once ${esc(h.once)}. Markers can be stale and do not prove a script ran.</p>`:'';
 const link=s=>s.link_target?` → <code>${esc(s.link_target)}</code>`:'';
 const item=s=>`<li><code>${esc(s.name)}</code>${link(s)}${s.hidden_name?' · hidden name':''}${s.mount_unobserved?' · mount unknown':''}
 <br><small>${s.package_origin?esc(startupPackageOrigin(s.package_origin)):'Origin unknown'}</small></li>`;
 const directory=d=>`<details ${d.scripts.length?'open':''}><summary>${esc(d.directory.split('/').pop())} · ${esc(d.scripts.length)} eligible · ${esc(d.skipped.length)} skipped${d.complete?'':' · incomplete'}</summary>
 <p class="help"><code>${esc(d.directory)}</code> · ${esc(d.frequency_detail)}${d.state!=='listed'?' · '+esc((d.state||'unobserved').replace(/_/g,' ')):''}</p>
 ${d.scripts.length?`<ol>${d.scripts.map(item).join('')}</ol>`:''}
 ${d.skipped.length?`<details><summary>Skipped and unresolved entries</summary><ul>${d.skipped.map(s=>`<li><code>${esc(s.name)}</code>${link(s)} · ${esc(s.reason_detail)}</li>`).join('')}</ul></details>`:''}</details>`;
 return `<article class="card startup-file startup-cloud-init"><h3>cloud-init scripts · ${esc(tab.scripts.length)} eligible${tab.complete?'':' · incomplete listing'}</h3>
 ${host}<p class="help">If the corresponding final module runs, cloud-init starts eligible files directly as root in the order shown. Hidden and backup names count. Package records cannot establish safety.</p>
 ${tab.directories.map(directory).join('')}
 ${tab.gaps.length?`<details><summary>Collection gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(g=>`<li>${esc(g.path||'')} · ${esc(g.detail||g.code)}</li>`).join('')}</ul></details>`:''}
 <details><summary>Coverage limits</summary><ul>${tab.not_observed.map(n=>`<li>${esc(n)}</li>`).join('')}</ul></details></article>`;
}

function startupRunitBoot(b){
 if(!b)return '';
 const state={masked:'Masked: the recorded local unit links to /dev/null',linked:'Enablement link recorded',no_link_observed:'No enablement link recorded in this directory',not_observed:'Not observed: this directory was not completely recorded'};
 const more=(n,what)=>n?`<li><small>${esc(n)} more ${what} not listed</small></li>`:'';
 const links=b.links?.length?`<ul>${b.links.map(l=>`<li><code>${esc(l.path)}</code>${l.target!==undefined?` <small>→ <code>${esc(l.target)}</code></small>`:` <small>${esc(l.kind)}</small>`}</li>`).join('')}${more(b.links_omitted,'links')}</ul>`:'';
 const local=b.local_unit==='fragment'?'<li>A local unit file replaces the packaged one; its ExecStart is not read.</li>':b.local_unit==='link'?`<li>The local unit name links to <code>${esc(b.local_target)}</code>.</li>`:'';
 const dropins=b.dropins?.length?`<li>Drop-ins that may change how it starts: ${b.dropins.map(d=>`<code>${esc(d)}</code>`).join(', ')}${b.dropins_omitted?` <small>(${esc(b.dropins_omitted)} more not listed)</small>`:''}</li>`:'';
 const notes=local||dropins?`<ul>${local}${dropins}</ul>`:'';
 const m=b.manager;
 const manager=m?`<p>Systemd reports <strong>${esc(m.active)}</strong> · Unit file ${esc(m.enabled)} · Load state ${esc(m.load)} · Source ${esc(m.origin)}</p>`:'';
 const environment=({empty:'Empty',path_only:'PATH only',other:'Other variables present'})[b.runtime?.initial_environment];
 const env=environment?`<br>Initial supervisor environment · ${esc(environment)}. Child processes can change it.`:'';
 const uid=b.runtime?.service_uid;
 const runtime=b.runtime?`<p>PID 1 · ${esc(b.runtime.pid1||'Unknown')}<br>runsvdir for /etc/service · ${uid===0?'root':Number.isInteger(uid)?'UID '+esc(uid):'Unknown'}${env}</p><p class="help">Observed at inspection time in the agent’s view of the system. Program behavior is inferred from metadata.</p>`:'';
 return `<div class="startup-runit-boot">${runtime}${manager}<p><strong>Boot: <code>${esc(b.unit)}</code></strong> in <code>${esc(b.directory)}</code> · <span class="startup-runit-boot-state">${esc(state[b.state]||b.state)}</span></p>${links}${notes}<p class="help">${esc(b.not_evaluated)}</p></div>`;
}

function startupDbusSystem(row){
 const tab=row.dbus_system;if(!tab)return '';
 const codes={service_dirs_not_observed:'<servicedir> list not observed',daemon_not_observed:'dbus-daemon not observed',collection_incomplete:'Collection incomplete',unobserved_directory:'Directory order not reported',unobserved_file:'File keys not reported',input_limit:'File limit',exec_redacted:'Exec redacted',display_truncated:'Display limit'};
 const reasons={systemd_connects_itself:'systemd claims this name itself',no_user_in_daemon_entry:'No User= in the loaded file, so the daemon refuses activation',helper_file_unobserved:'The helper\'s file is not observed',helper_missing_name:'The helper\'s file has no Name=',helper_name_mismatch:'The helper\'s file names a different service',helper_missing_exec:'The helper\'s file has no Exec=',helper_missing_user:'The helper\'s file has no User=',exec_not_parsable:'The helper cannot parse Exec=',helper_file_not_found:'The helper finds no <Name>.service file'};
 const skip={load_error:'Not loaded',missing_name:'No Name=',missing_exec:'No Exec=',name_already_loaded:'Name already loaded from'};
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${g.path?` <small><code>${esc(g.path)}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const route=s=>s.route==='systemd_unit'?`Hands off to systemd unit <code>${esc(s.unit)}</code><br><small>Account set by the unit (not evaluated)</small>`:s.route==='waits_for_systemd'?'<small>Waits for systemd</small>':s.runs===true?`Runs <code>${esc(s.argv.join(' '))}</code> as <strong>${esc(s.run_as)}</strong><br><small>Through <code>${esc(tab.helper)}</code> from <code>${esc(s.helper_file)}</code>${s.differs_from_daemon_entry?' (not the file the daemon loaded)':''}${s.executable_absolute===false?' · relative executable':''}</small>`:`<small>${s.runs===false?'Does not run: ':'Unknown: '}${esc(reasons[s.reason]||s.reason)}</small>`;
 const service=s=>`<tr><td><code>${esc(s.name)}</code><br><small>${esc(s.daemon_entry.path)}${s.daemon_entry.canonical_file_name?'':' · file name differs from Name='}</small></td><td>${route(s)}</td></tr>`;
 const total=tab.service_count??tab.services.length;
 const omitted=tab.services_omitted||tab.skipped_omitted?`<p class="help startup-dbus-omitted">Showing ${esc(tab.services.length)} of ${esc(total)} activatable name${total===1?'':'s'} and ${esc(tab.skipped_files.length)} of ${esc(tab.skipped_count)} skipped file${tab.skipped_count===1?'':'s'} (display limits ${esc(tab.limits.services)} and ${esc(tab.limits.skipped_files)}); ${esc(tab.runs-tab.runs_listed)} unlisted name${tab.runs-tab.runs_listed===1?'':'s'} start a program.</p>`:'';
 const skipped=tab.skipped_files.length?`<details class="startup-dbus-skipped"><summary>Files dbus-daemon skips (${esc(tab.skipped_count)})</summary><ul>${tab.skipped_files.map(x=>`<li><code>${esc(x.path)}</code> <small>${esc(skip[x.reason]||x.reason)}${x.reason==='name_already_loaded'?` <code>${esc(x.winner)}</code>`:''}${x.detail?' · '+esc(x.detail):''}</small></li>`).join('')}</ul></details>`:'';
 const gapsOmitted=tab.gaps_omitted?`<li>${esc(tab.gaps_omitted)} more gap${tab.gaps_omitted===1?'':'s'} not listed (display limit ${esc(tab.limits.gaps)})</li>`:'';
 return `<h4>D-Bus system activation (${esc(total)} name${total===1?'':'s'} · ${esc(tab.runs)} start a program)</h4><p class="help">When any client asks the system bus for one of these names before it is owned, dbus-daemon starts it on demand: it hands off to the SystemdService= unit, or the setuid-root launch helper runs the Exec= command as User=. Evaluated from the reduced keys agents report, in the directory order ${tab.service_dirs.map(d=>`<code>${esc(d)}</code>`).join(', ')}, assuming the packaged defaults. Whether the account exists, bus policy and the programs themselves are not evaluated. This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''} and is not a safety verdict.</p>${omitted}${tab.services.length?`<div class="table-wrap"><table class="startup-dbus-services"><thead><tr><th>Name</th><th>On activation</th></tr></thead><tbody>${tab.services.map(service).join('')}</tbody></table></div>`:'<p class="help">No activatable names were evaluated.</p>'}${skipped}${tab.gaps.length?`<details class="startup-dbus-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}${gapsOmitted}</ul></details>`:''}`;
}

function startupRunit(row){
 const tab=row.runit;if(!tab)return '';
 const codes={supervisor_not_observed:'runsvdir not observed',mount_flags_unobserved:'Mount flags not observed',empty_directories_not_recorded:'Empty directories not recorded',runit_directories_truncated:'Directory metadata limit',collection_incomplete:'Collection incomplete',scan_directory_not_observed:'Service directory not observed',symlink_target_unobserved:'Link target not observed',metadata_missing:'Metadata not observed',special_file:'Special file',service_not_observed:'Service directory not observed',control_not_observed:'control directory not observed',too_many_services:'Service limit',too_many_entries:'Entry limit',gaps_truncated:'Gap list truncated',input_malformed:'Malformed metadata',display_truncated:'Display limit'};
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${g.path?` <small><code>${esc(g.path)}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const outcome={runs:'Runs',not_executable:'No: not executable',not_plain_file:'No: not a plain file',no_owner_execute:'No: owner execute bit not set',noexec_mount:'No: noexec mount',never_consulted:'Never run',unresolved:'Unknown'};
 const origin=p=>{
  const o=p.package_origin;
  if(!o)return '';
  const status=({package_db_digest_match:'Matches local package record',package_db_digest_differs:'Differs from local package record',no_owning_package:'No package owner'})[o.basis]||'Package comparison unavailable';
  const owner=o.owner?o.owner.package+' '+o.owner.version+' · ':'';
  return `<br><small class="runit-origin">${esc(o.path)} · ${esc(owner)}${esc(status)}</small>`;
 };
 const when=p=>p.role==='control'&&p.letter!=='u'?'Only on an sv command or shutdown':p.automatic===true?'Automatically':p.automatic===false?'Not automatically':'Unknown: runsvdir not observed';
 const service=s=>`<tr><td><code>${esc(s.name)}</code>${s.outcome!=='supervised'?`<br><small>${esc(s.reason)}</small>`:s.wanted_down?'<br><small>Wanted down</small>':''}${s.has_log===true?'<br><small>Log directory observed</small>':''}${s.control_state==='listed'?'<br><small>Control directory observed</small>':''}</td><td>${s.programs.length?s.programs.map(p=>`<code>${esc(p.path)}</code> <small>${esc(outcome[p.outcome]||p.outcome)}${p.outcome==='runs'?' · '+esc(when(p)):''}</small>${origin(p)}`).join('<br>'):'<small>No programs</small>'}${s.programs_omitted?`<br><small class="startup-runit-omitted">${esc(s.programs_omitted)} more program${s.programs_omitted===1?'':'s'} not listed (display limit ${esc(tab.limits?.programs_per_service??s.programs.length)})</small>`:''}</td></tr>`;
 const total=tab.service_count??tab.services.length;
 const omitted=(tab.services_omitted||0)+(tab.programs_omitted||0)?`<p class="help startup-runit-omitted">Showing ${esc(tab.services.length)} of ${esc(total)} service entr${total===1?'y':'ies'} (display limit ${esc(tab.limits?.services??tab.services.length)} services, ${esc(tab.limits?.programs_per_service??'')} programs each); ${esc(tab.programs_omitted||0)} program${tab.programs_omitted===1?'':'s'} and ${esc(tab.services_omitted||0)} service entr${tab.services_omitted===1?'y':'ies'} are counted but not listed${tab.runs_listed!==undefined?`, ${esc(tab.runs-tab.runs_listed)} of them runnable`:''}.</p>`:'';
 const boot=startupRunitBoot(tab.boot);
 const gapsOmitted=tab.gaps_omitted?`<li>${esc(tab.gaps_omitted)} more gap${tab.gaps_omitted===1?'':'s'} not listed (display limit ${esc(tab.limits?.gaps??tab.gaps.length)})</li>`:'';
 return `<h4>runit service programs (${esc(total)} entr${total===1?'y':'ies'} · ${esc(tab.runs)} runnable)</h4><p class="help">runsvdir starts runsv for each directory in <code>${esc(tab.directory)}</code>${tab.resolved_directory&&tab.resolved_directory!==tab.directory?` (recorded links lead to <code>${esc(tab.resolved_directory)}</code>)`:''}; runsv execs <code>./run</code>, then <code>./finish</code> after it exits, <code>log/run</code> and executable <code>control</code> programs, with the supervisor’s account. The agent checks metadata without reading scripts for privilege changes. A noexec result describes the mount seen by the agent. The supervisor may see a different mount. Package comparisons use local Debian records where available. A match does not authenticate the program. This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''} and is not a safety verdict.</p>${boot}${omitted}${tab.services.length?`<div class="table-wrap"><table class="startup-runit-services"><thead><tr><th>Service</th><th>Programs</th></tr></thead><tbody>${tab.services.map(service).join('')}</tbody></table></div>`:'<p class="help">No service entries were evaluated.</p>'}${tab.gaps.length?`<details class="startup-runit-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}${gapsOmitted}</ul></details>`:''}`;
}

function startupLighttpd(row){
 if(row.lighttpd_state==='not_reported')return '<p class="help">lighttpd tokens: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 if(row.lighttpd_state==='unparsed')return '<p class="help">lighttpd tokens: the file was over 1 MiB, was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.</p>';
 if(row.lighttpd_state!=='parsed')return '';
 const tab=row.lighttpd;
 if(!tab)return `<p class="help">lighttpd tokens: ${esc(row.lighttpd_tokens)} parsed. Keys, references and integers are kept; strings only where command evaluation reads them, others are dropped. Commands are evaluated from lighttpd.conf.</p>`;
 const codes={environment_assumed:'Service environment assumed',statements_truncated:'Token or value limit reached',value_not_retained:'Uses a value the agent does not retain',unobserved_file:'Included file not observed',unobserved_glob:'Include glob not observed',include_not_found:'Included file missing (configuration rejected)',include_shell_output_not_captured:'include_shell output not captured',parse_error:'lighttpd rejects this configuration',input_over_limit:'Input limit reached',unresolved_value:'Value not resolved',unresolved_reference:'Reference not resolved',shell_choice_not_verified:'Shell use not verified',no_privilege_drop:'No server.username: the daemon keeps root',passwd_not_captured:'/etc/passwd not captured',group_not_captured:'/etc/group not captured',unknown_user:'lighttpd rejects server.username: NSS has no such user',unknown_group:'lighttpd rejects server.groupname: NSS has no such group',account_not_reported:'Account not looked up by this agent version',account_incomplete:'Account lookup incomplete',account_lookup_conflict:'Conflicting account lookups',account_not_looked_up:'Account built at evaluation time, not looked up',unrecognized_boolean:'Unrecognized boolean'};
 const where=g=>[g.path||g.source?`${g.path||g.source}${g.line?':'+g.line:''}`:'',g.pattern||'',g.name||g.key||g.user||g.group||'',g.command||''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}${g.message?` <small>${esc(g.message)}</small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const kinds={include_shell:'include_shell',piped_logger:'Piped logger',fastcgi:'FastCGI backend',scgi:'SCGI backend'};
 const when=c=>c.runs==='config_parse'?'While parsing the configuration, before the privilege drop':'At daemon start'+(c.condition?' (conditional block)':'');
 const account=c=>!c.starts?'No: lighttpd rejects this configuration':c.account==='invoking_user'?'Invoking account (root at service start)':c.uid===null||c.uid===undefined?`${c.account} (UID not observed)`:`${c.account} (UID ${c.uid}${c.gid===null||c.gid===undefined?'':`, GID ${c.gid}`})`;
 const origins=tab.provenance;
 const attribution=(command,index)=>{
  const evidence=origins?.commands?.[index];
  if(!evidence||evidence.index!==index||evidence.source!==command.source||evidence.line!==command.line)return '<br><small>Package evidence unavailable</small>';
  const label=startupPackageOrigin({provenance:evidence.file_provenance,basis:evidence.file_basis});
  return `<br><small>${esc(label)}</small>${evidence.defined_in!==command.source?`<br><small>Defined in <code>${esc(evidence.defined_in)}</code></small>`:''}`;
 };
 const coverage=origins?.state==='evaluated'?'Source file labels compare local package records. A match cannot establish safety.':'Package records unavailable. Command evaluation uses the stored configuration.';
 return `<h4>lighttpd commands (${esc(tab.commands.length)} found · ${esc(tab.root_commands.length)} may run as root)</h4><p class="help">include_shell commands run through <code>$SHELL -c</code> as root while the configuration is parsed, and their output becomes configuration. Piped loggers run through the shell and FastCGI/SCGI <code>bin-path</code> backends run directly, both as <code>server.username</code>. Evaluated from ${esc(tab.files.length)} file${tab.files.length===1?'':'s'} starting at <code>${esc(tab.config_path)}</code>. This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''} and is not a safety verdict.</p><p class="help">${coverage}</p>${tab.commands.length?`<div class="table-wrap"><table class="startup-lighttpd-commands"><thead><tr><th>Kind</th><th>Command</th><th>Runs</th><th>Account</th><th>Source</th></tr></thead><tbody>${tab.commands.map((c,index)=>`<tr><td>${esc(kinds[c.kind]||c.kind)}${c.key?`<br><small><code>${esc(c.key)}</code>${c.extension!==null&&c.extension!==undefined?` · <code>${esc(c.extension)}</code>`:''}</small>`:''}</td><td><code>${esc(c.command)}</code>${c.argv[0]!==c.command?`<br><small>argv: <code>${esc(c.argv.join(' · '))}</code></small>`:''}</td><td>${esc(when(c))}${c.condition?`<br><small><code>${esc(c.condition)}</code></small>`:''}</td><td>${esc(account(c))}</td><td><code>${esc(c.source)}:${esc(c.line)}</code>${attribution(c,index)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No include_shell, piped-logger or bin-path command found in the evaluated files.</p>'}${tab.gaps.length?`<details class="startup-lighttpd-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupIpsecHost(host){
 if(!host)return '';
 const label={starter:'strongSwan starter observed',pluto:'Pluto observed · possible Libreswan',mixed:'Starter and Pluto both observed',unknown:'Implementation unresolved'};
 return `<p class="help startup-ipsec-host">${esc(label[host.implementation])}${host.limited?' · partial process scan':''} · ${host.uid==null?'charon account unconfirmed':`charon effective UID ${esc(host.uid)}`} · ${host.addresses_observed?'Configured addresses checked locally':'Local address match unavailable'}. A snapshot cannot confirm which settings are loaded.</p>`;
}

function startupIpsecConf(row){
 if(row.ipsec_conf_state==='not_reported')return '<p class="help">ipsec.conf statements: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 if(row.ipsec_conf_state==='unparsed')return '<p class="help">ipsec.conf statements: the file was over 1 MiB, was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.</p>';
 if(row.ipsec_conf_state!=='parsed')return '';
 const tab=row.ipsec_conf;
 if(!tab)return `<p class="help">ipsec.conf statements: ${esc(row.ipsec_conf_statements)} parsed. Only section names, include patterns, setting names and the auto, also, left, right, firewall and updown values are kept; other values, including secrets, are dropped. Commands are evaluated from ipsec.conf.</p>`;
 const codes={ipsec_implementation_not_observed:'IPsec implementation not observed',charon_uid_assumed:'charon account assumed',local_addresses_not_observed:'Local addresses not observed',local_end_unresolved:'Local end not resolved',statements_truncated:'Statement or value limit reached',rebuilt_text_too_large:'Rebuilt file over limit',file_not_observed:'Included file not observed',directory_not_observed:'Include directory not observed',include_pattern_unsupported:'Include pattern not supported',include_depth:'Include depth limit',too_many_files:'File limit reached',text_too_large:'File over limit',nul_byte:'NUL byte',config_rejected:'starter rejects this configuration',also_depth:'also= chain too deep',also_value_unverified:'also= value not verified',too_many_connections:'Connection limit reached',charon_not_root:'charon not root',charon_uid_invalid:'charon account invalid',local_address_invalid:'Local address invalid',strongswan_conf_not_reported:'strongswan.conf not reported',strongswan_conf_value_redacted:'Deciding load value redacted',plugin_load_value_out_of_range:'Plugin load value out of range',unterminated_quote:'Unterminated quote in strongswan.conf (file ignored)',escape_sequence:'Unknown escape in strongswan.conf (file ignored)',unbalanced_braces:'Unbalanced braces in strongswan.conf',syntax:'charon rejects a strongswan.conf line'};
 const where=g=>[g.file?`${g.file}${g.line?':'+g.line:''}`:'',g.directory||'',g.pattern||'',g.connection?`conn ${g.connection}`:'',g.section?`also ${g.section}`:''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const ignored={bad_argument_value:'a setting has a value starter rejects',firewall_and_updown:'it sets both a firewall and an updown command on one end'};
 const end=(side,e)=>e.command?`<div><small>${esc(side)}:</small> <code>${esc(e.command)}</code> <small>(${esc(e.source)} · ${esc(e.file)}:${esc(e.line)})</small></div>`:`<div><small>${esc(side)}: no command</small></div>`;
 const command=c=>c.side?(c.command?`<code>${esc(c.command)}</code> <small>(${esc(c.side)} end, ${esc(c.source)})</small>${c.shell_metacharacters.length?`<br><small>Shell syntax: ${esc(c.shell_metacharacters.join(' '))}</small>`:''}`:`<small>No command on the ${esc(c.side)} end</small>`):`<small>Local end not resolved; charon runs the local end's command:</small>${end('left',c.ends.left)}${end('right',c.ends.right)}`;
 const runs=c=>tab.host?.implementation==='pluto'?'Unconfirmed: Pluto observed instead of starter':c.connection_ignored?`No: starter ignores this connection (${ignored[c.ignored_reason]||c.ignored_reason})`:c.plugin_loaded===false?'No: the updown plugin is not loaded':c.runs?(c.uid===0?(c.plugin_loaded===true?'Yes, as root, if strongSwan starter reads this file':'Yes, as root, if strongSwan starter reads this file and the updown plugin loads'):`Yes, as UID ${c.uid}`):!c.side?'Unknown: the local end is not resolved':'No: empty command';
 const p=tab.updown_plugin||{state:'not_assessed'};
 const reasons={plugin_load_true:'charon.plugins.updown.load is true',plugin_load_false:'charon.plugins.updown.load is false',plugin_load_priority:'charon.plugins.updown.load is a non-zero priority',plugin_load_not_true:'charon.plugins.updown.load is not true',plugin_load_unset:'modular loading is on and charon.plugins.updown.load is not set',not_in_load_list:'the charon.load list does not name updown',in_load_list:'the charon.load list names updown',built_in_plugin_list:'the built-in plugin list includes updown',strongswan_conf_absent:'strongswan.conf is absent, so charon does not start'};
 const setting=s=>s&&s.setting?` <code>${esc(s.setting)} = ${esc(s.value)}</code> <small>(${esc(s.file)}:${esc(s.line)})</small>`:'';
 const pluginText=p.state==='loaded'?`Loaded: ${esc(reasons[p.reason]||p.reason)}.`:p.state==='not_loaded'?`Not loaded: ${esc(reasons[p.reason]||p.reason)}, so no command below runs.`:p.state==='unknown'?'Unknown: a blocking gap in strongswan.conf or its includes prevents a decision.':'Not assessed: this agent version does not report strongswan.conf.';
 const pluginHtml=`<p class="help startup-ipsec-plugin"><strong>updown plugin (starter's charon, <code>charon</code> settings only):</strong> ${pluginText}${p.state==='loaded'||p.state==='not_loaded'?`${setting(p.load_modular)}${setting(p.plugin_load)}${setting(p.load_list)}`:''}${p.config_path?` Evaluated from <code>${esc(p.config_path)}</code>${p.files&&p.files.length?` and ${esc(p.files.length)} file${p.files.length===1?'':'s'}`:''}.`:''}</p>`;
 const source=c=>c.file?`<code>${esc(c.file)}:${esc(c.line)}</code>`:'';
 const rejected=tab.config_rejected?`<p class="help"><strong>starter rejects this configuration</strong> (${esc(codes[tab.config_rejected.code]||tab.config_rejected.code)}${tab.config_rejected.file?` at <code>${esc(tab.config_rejected.file)}${tab.config_rejected.line?':'+esc(tab.config_rejected.line):''}</code>`:''}), so it loads no connection. This reading of starter's parser is an approximation and is also listed as a blocking gap.</p>`:'';
 return `${startupIpsecHost(tab.host)}<h4>ipsec.conf updown commands (${esc(tab.commands.length)} loaded connection${tab.commands.length===1?'':'s'} · ${esc(tab.root_commands.length)} run as root)</h4><p class="help">strongSwan starter sends each connection loaded with <code>auto=add</code>, <code>route</code> or <code>start</code> to charon, which runs the local end's <code>leftupdown</code> or <code>rightupdown</code> command, or <code>ipsec _updown iptables</code> for <code>leftfirewall=yes</code>, through <code>/bin/sh -c</code> when the tunnel comes up or goes down. Evaluated from ${esc(tab.files.length)} file${tab.files.length===1?'':'s'} starting at <code>${esc(tab.config_path)}</code>. Whether each connection's other settings load is not assessed. This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''} and is not a safety verdict.</p>${pluginHtml}${rejected}${tab.commands.length?`<div class="table-wrap"><table class="startup-ipsec-commands"><thead><tr><th>Connection</th><th>Command</th><th>Runs</th><th>Source</th></tr></thead><tbody>${tab.commands.map(c=>`<tr><td><code>${esc(c.connection)}</code><br><small>auto=${esc(c.auto)}</small></td><td>${command(c)}</td><td>${esc(runs(c))}</td><td>${source(c)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No connection is loaded with auto=add, route or start in the evaluated files.</p>'}${tab.omitted_commands?`<p class="help">${esc(tab.omitted_commands)} more connection${tab.omitted_commands===1?' is':'s are'} not listed.</p>`:''}${tab.gaps.length?`<details class="startup-ipsec-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupStrongswan(row){
 if(row.strongswan_state==='not_reported')return '<p class="help">strongSwan statements: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 if(row.strongswan_state==='unparsed')return '<p class="help">strongSwan statements: the file was over 1 MiB, was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.</p>';
 if(row.strongswan_state!=='parsed')return '';
 const tab=row.strongswan;
 const conf=/^\/etc\/(strongswan\/)?strongswan\.(conf$|d\/)/.test(row.path||'');
 if(!tab)return conf?`<p class="help">strongSwan statements: ${esc(row.strongswan_statements)} parsed. Only section names, include patterns, setting names and load and load_modular values are kept; other values are dropped. Whether charon loads the updown plugin is shown with the swanctl.conf commands.</p>`:`<p class="help">strongSwan statements: ${esc(row.strongswan_statements)} parsed. Only section names, include patterns, setting names and updown commands are kept; other values, including secrets, are dropped. Commands are evaluated from swanctl.conf.</p>`;
 const codes={charon_uid_assumed:'charon account assumed',statements_truncated:'Statement or value limit reached',file_not_observed:'Included file not observed',directory_not_observed:'Include directory not observed',include_pattern_unsupported:'Include pattern not supported',include_depth:'Include depth limit',too_many_files:'File limit reached',text_too_large:'File over limit',nul_byte:'NUL byte',unterminated_quote:'Unterminated quote (file ignored)',escape_sequence:'Unknown escape (file ignored)',unbalanced_braces:'Unbalanced braces',syntax:'swanctl rejects this line',too_many_commands:'Command limit reached',charon_not_root:'charon not root',charon_uid_invalid:'charon account invalid',strongswan_conf_not_reported:'strongswan.conf not reported',strongswan_conf_value_redacted:'Deciding load value redacted',plugin_load_value_out_of_range:'Plugin load value out of range'};
 const where=g=>[g.file?`${g.file}${g.line?':'+g.line:''}`:'',g.directory||'',g.pattern||''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const runs=c=>c.connection_discarded?'No: swanctl discards this connection (multi-line updown)':c.plugin_loaded===false?'No: the updown plugin is not loaded':c.runs?(c.uid===0?(c.plugin_loaded===true?'Yes, as root':'Yes, as root, if the updown plugin loads'):`Yes, as UID ${c.uid}`):'No: empty command';
 const p=tab.updown_plugin||{state:'not_assessed'};
 const reasons={plugin_load_true:'plugins.updown.load is true',plugin_load_false:'plugins.updown.load is false',plugin_load_priority:'plugins.updown.load is a non-zero priority',plugin_load_not_true:'plugins.updown.load is not true',plugin_load_unset:'modular loading is on and plugins.updown.load is not set',not_in_load_list:'the load list does not name updown',in_load_list:'the load list names updown',built_in_plugin_list:'the built-in plugin list includes updown',strongswan_conf_absent:'strongswan.conf is absent, so charon does not start'};
 const setting=s=>s&&s.setting?` <code>${esc(s.setting)} = ${esc(s.value)}</code> <small>(${esc(s.file)}:${esc(s.line)})</small>`:'';
 const pluginText=p.state==='loaded'?`Loaded: ${esc(reasons[p.reason]||p.reason)}.`:p.state==='not_loaded'?`Not loaded: ${esc(reasons[p.reason]||p.reason)}, so no updown command runs.`:p.state==='unknown'?'Unknown: a blocking gap in strongswan.conf or its includes prevents a decision.':'Not assessed: this agent version does not report strongswan.conf.';
 const pluginHtml=`<p class="help startup-strongswan-plugin"><strong>updown plugin:</strong> ${pluginText}${p.state==='loaded'||p.state==='not_loaded'?`${setting(p.load_modular)}${setting(p.plugin_load)}${setting(p.load_list)}`:''}${p.config_path?` Evaluated from <code>${esc(p.config_path)}</code>${p.files&&p.files.length?` and ${esc(p.files.length)} file${p.files.length===1?'':'s'}`:''}.`:''}</p>`;
 return `${startupIpsecHost(tab.host)}<h4>strongSwan updown commands (${esc(tab.commands.length)} configured · ${esc(tab.root_commands.length)} run as root)</h4><p class="help">charon runs each CHILD_SA's updown command through <code>/bin/sh -c</code> when the tunnel comes up or goes down, so shell syntax and variables apply. Evaluated from ${esc(tab.files.length)} file${tab.files.length===1?'':'s'} starting at <code>${esc(tab.config_path)}</code>. Whether each connection's other settings load and whether its tunnels come up are not assessed. This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''} and is not a safety verdict.</p>${pluginHtml}${tab.commands.length?`<div class="table-wrap"><table class="startup-strongswan-commands"><thead><tr><th>Connection · child</th><th>Command</th><th>Runs</th><th>Source</th></tr></thead><tbody>${tab.commands.map(c=>`<tr><td><code>${esc(c.connection)}</code> · <code>${esc(c.child)}</code></td><td><code>${esc(c.command)}</code>${c.shell_metacharacters.length?`<br><small>Shell syntax: ${esc(c.shell_metacharacters.join(' '))}</small>`:''}</td><td>${esc(runs(c))}</td><td><code>${esc(c.file)}:${esc(c.line)}</code></td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No connection child sets an updown command in the evaluated files.</p>'}${tab.gaps.length?`<details class="startup-strongswan-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupDhcpdDefaults(row){
 if(row.dhcpd_defaults_state==='not_reported')return '<p class="help">dhcpd command-line defaults: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 if(row.dhcpd_defaults_state==='unparsed')return '<p class="help">dhcpd command-line defaults: a line is not a plain NAME=value assignment (or the file is over 64 KiB, not UTF-8 or has NUL bytes), so the command line is not evaluated. Nothing was guessed.</p>';
 if(row.dhcpd_defaults_state==='parsed')return '<p class="help">dhcpd command-line defaults: variable names and the INTERFACESv4/INTERFACESv6 values were reported; other values are not stored. The resulting dhcpd command line is shown on <code>/etc/dhcp/dhcpd.conf</code> and <code>/etc/ltsp/dhcpd.conf</code>.</p>';
 return '';
}
function startupPackageOrigin(file){
 const rpm={rpm_local_match:'Matches local RPM digest · unverified',rpm_owned:'Listed by the queried RPM · bytes unverified',rpm_unavailable:'Unknown · RPM records unavailable',rpm_unlisted:'Not listed by the queried RPM · other owners unknown',rpm_local_mismatch:'Modified · differs from local RPM digest'};
 if(Object.hasOwn(rpm,file.basis))return rpm[file.basis];
 if(file.basis==='generator_output')return 'Generated configuration · unverified';
 if(file.basis==='query_failed')return 'Unknown · package query unavailable';
 if(file.basis==='too_many_files')return 'Unknown · package file limit exceeded';
 if(file.basis==='maintainer_script_template')return 'Matches the installer template · unverified';
 return STARTUP_PROVENANCE[file.provenance]||'Unknown';
}
function startupIfplugdEvidence(info){
 if(!info)return '';
 const pkg={installed:'Installed',not_installed:'Not installed',unknown:'Unknown'};
 const process={observed:'Seen',not_seen:'Not seen in visible processes',unknown:'Unknown'};
 const helper={observed:'Recorded',not_found:'Not found',unknown:'Unknown'};
 const facts=[['Debian package',pkg[info.package]],['Daemon at inspection',process[info.process]],['udev helper',helper[info.udev]]];
 const states={query_failed:'Package query failed or was refused.',too_many_files:'More than 256 files were observed.',not_reported:'No package evidence was reported.',incomplete:'Some package evidence is incomplete.'};
 const files=info.files.map(f=>{
  const note=f.gaps.includes('maintainer_script_path')?'Local reconfiguration and manual edits can look identical.':STARTUP_PROVENANCE_BASIS[f.basis];
  return `<li><code>${esc(f.path)}</code><br>${esc(startupPackageOrigin(f))}${note?`<p class="help">${esc(note)}</p>`:''}</li>`;
 }).join('');
 return `<article class="card startup-file startup-ifplugd-evidence"><h3>ifplugd at inspection</h3>
  <dl class="ai-run-facts">${facts.map(([k,v])=>`<div><dt>${esc(k)}</dt><dd>${esc(v||'Unknown')}</dd></div>`).join('')}</dl>
  <p class="help">The process check looks for /usr/sbin/ifplugd. A limited process list can miss a running daemon. Local package records cannot verify that a file is safe.</p>
  ${states[info.state]?`<p class="help">${esc(states[info.state])}</p>`:''}
  ${files||info.udev_sha256?`<details><summary>File origins (${info.files.length})</summary>
    ${info.udev_sha256?`<p>udev helper SHA-256 <code class="wrap-anywhere">${esc(info.udev_sha256)}</code></p>`:''}
    <ul class="wrap-anywhere">${files}</ul></details>`:''}</article>`;
}
function startupIfplugd(row){return startupIfplugdDefaults(row)+startupIfplugdActions(row);}
function startupIfplugdActions(row){
 // The #1377 increment 8 action evaluation: the default -r program and the run-parts programs it runs, from stored metadata.
 const tab=row.ifplugd_actions;if(!tab)return '';
 const runStates={stock_action:'The shipped ifplugd.action script (its SHA-256 matches the package). It hands each event to run-parts over /etc/ifplugd/action.d.',custom_program:'A changed or custom program. It runs as root on every link up and down, and what it does is not modelled.',exec_fails:'Cannot run: it is absent, a directory or not executable, so every link action fails and no action program runs.'};
 const codes={file_not_recorded:'File not recorded in this receipt',symlink_not_followed:'Symlink not followed',listing_unobserved:'Directory listing not complete in this receipt',empty_or_absent:'action.d is empty or missing, and the receipt cannot tell which',evaluation_refused:'The stored metadata could not be evaluated',action_d_unobserved:'action.d listing not observed',action_d_incomplete:'action.d listing incomplete',action_entry_unobserved:'action.d entry not observed',order_locale_dependent:'run-parts order depends on the daemon locale',run_target_not_modelled:'Custom run program not modelled',run_target_unobserved:'Run program not observed',args_unobserved:'Daemon arguments not observed',foreground_daemon:'Daemon stays in the foreground',interface_pathname_expansion:'Interface name would be expanded as a glob',args_pathname_expansion:'Arguments would be expanded as a glob',daemon_args_not_joined:'Default program only'};
 const skips={name_not_matched:'name is outside the run-parts form (letters, digits, - and _)',not_executable:'not executable',directory:'a directory',stat_failed:'a broken symlink',not_regular_file:'not a regular file, so run-parts exits 1 after the others run'};
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${g.path?` <small><code>${esc(g.path)}</code></small>`:''}${g.sha256?` <small>SHA-256 <code>${esc(g.sha256)}</code></small>`:''}${g.detail?` <small>(${esc(g.detail)})</small>`:''}</li>`;
 const argv=a=>(a||[]).map(esc).join(' ');
 const event=name=>{
  const ev=(tab.events||{})[name];if(!ev)return '';
  const rp=ev.run_parts;
  const head=`<h5>On link ${esc(name)}</h5><p class="help">Runs <code>${argv(ev.argv)}</code> as ${esc(ev.account)}.${ev.always_fails?' This action always fails.':''}</p>`;
  if(!rp)return head;
  if(rp.state==='directory_missing')return `${head}<p class="help">/etc/ifplugd/action.d is missing, so run-parts fails before running anything.</p>`;
  if(rp.state!=='listed')return `${head}<p class="help">Which action.d programs run is not determined (see the coverage gaps).</p>`;
  const prog=(p,i)=>`<tr><td>${esc(i+1)}</td><td><code>${esc(p.path)}</code></td><td>${p.certain?(p.shipped?'Shipped':'Custom'):'Not determined'}</td><td>${p.certain?`<code>${argv(p.argv)}</code> as ${esc(p.account)}${(p.runs||[]).map(r=>`<br><small>then <code>${argv(r.argv)}</code> as ${esc(r.account)}</small>`).join('')}`:'The entry was not observed'}</td></tr>`;
  const table=rp.programs.length?`<div class="table-wrap"><table class="startup-ifplugd-actions-${esc(name)}"><thead><tr><th>#</th><th>Program</th><th>Origin</th><th>Runs</th></tr></thead><tbody>${rp.programs.map(prog).join('')}</tbody></table></div>`:'<p class="help">run-parts runs no program from /etc/ifplugd/action.d.</p>';
  const order=rp.order==='unresolved'?'<p class="help">The order depends on the daemon locale, so it is not stated.</p>':'';
  const skipped=rp.skipped.length?`<ul class="startup-ifplugd-actions-skipped">${rp.skipped.map(k=>`<li><code>${esc(k.name)}</code>: skipped, ${esc(skips[k.reason]||k.reason)}</li>`).join('')}</ul>`:'';
  return head+table+order+skipped;
 };
 const ups=tab.events&&tab.events.up&&tab.events.up.run_parts?tab.events.up.run_parts.programs.length:0;
 const facts=[['Run program',tab.run],['State',tab.run_state?(runStates[tab.run_state]||tab.run_state):'Not determined (see the coverage gaps).'],['Evaluation',tab.complete?'Complete for the default run program':'Incomplete']];
 return `<h4>ifplugd action programs${tab.run_state==='stock_action'?` (${esc(ups)} from action.d)`:''}</h4><p class="help">Each ifplugd daemon runs its <code>-r</code> program as root with the interface name and <code>up</code> or <code>down</code> on every link change; <code>${esc(tab.interface_placeholder)}</code> stands for each started interface. This is evaluated from stored metadata (mode and SHA-256), not from the file contents. Check the defaults file for per-interface overrides. This list applies only to the stock action script. This is not a safety verdict.</p><dl class="ai-run-facts startup-ifplugd-actions-facts">${facts.map(([k,v])=>`<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>${event('up')}${event('down')}${tab.gaps.length?`<details class="startup-ifplugd-actions-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}${(tab.unobserved||[]).length?`<details><summary>Not observed (${esc(tab.unobserved.length)})</summary><ul>${tab.unobserved.map(n=>`<li><code>${esc(n)}</code></li>`).join('')}</ul></details>`:''}`;
}
function startupIfplugdDefaults(row){
 const states={not_reported:'ifplugd defaults: not reported by this agent version. Update the agent and collect a new integrity inspection.',over_limit:'ifplugd defaults: the file is over the size limit, so it is not evaluated. Nothing was guessed.',binary:'ifplugd defaults: the file holds NUL bytes, so it is not evaluated. Nothing was guessed.',not_utf8:'ifplugd defaults: the file is not UTF-8, so it is not evaluated. Nothing was guessed.'};
 if(states[row.ifplugd_defaults_state])return `<p class="help">${esc(states[row.ifplugd_defaults_state])}</p>`;
 const tab=row.ifplugd_defaults;if(row.ifplugd_defaults_state!=='reduced'||!tab)return '';
 const codes={interfaces_unobserved:'Network interfaces not observed',daemon_executable_unobserved:'Daemon executable test not observed',config_unobserved:'Defaults file not observed',config_over_cap:'Defaults file line limit reached',config_not_simple_assignment:'Line is not a plain NAME=value assignment',config_changes_shell_environment:'Defaults file changes the shell environment',config_overrides_udev_environment:'Defaults file overrides a udev variable',daemon_overridden:'IFPLUGD names another daemon',interface_type_unknown:'Interface type file not readable',interface_word_not_modelled:'Interface word not modelled',interface_name_evaluated:'Interface name the shell would evaluate',args_not_modelled:'Arguments not modelled'};
 const reasons={pathname_expansion:'the shell would expand it as a glob',echo_reinterprets:'echo would reinterpret it',unquoted_backslash:'unquoted backslash',path_or_glob:'path or glob'};
 const skips={not_present:'Not present in /sys/class/net',statically_managed:'Started at boot instead (listed in INTERFACES)',not_hotplug:'Not in HOTPLUG_INTERFACES'};
 const hostStates={observed:'Observed when the inspection ran',not_reported:'Not reported by this agent version',unavailable:'/sys/class/net does not exist',unreadable:'/sys/class/net could not be read',over_limit:'More than 1024 interfaces',unexpected_name:'An interface name outside the expected form',budget_exhausted:'Collection time budget ran out'};
 const gapItem=g=>`<li>${esc(codes[g.code]||g.code)}${g.interface!==undefined?` <small>interface <code>${esc(g.interface)}</code></small>`:''}${g.variable?` <small><code>${esc(g.variable)}</code></small>`:''}${g.line?` <small>line ${esc(g.line)}</small>`:''}${g.daemon?` <small><code>${esc(g.daemon)}</code></small>`:''}${g.path?` <small><code>${esc(g.path)}</code></small>`:''}${g.reason?` <small>(${esc(reasons[g.reason]||g.reason)})</small>`:''}</li>`;
 const skipItem=s=>`<li><code>${esc(s.interface)}</code>: ${esc(skips[s.reason]||s.reason)}</li>`;
 const boot=tab.boot,hot=tab.hotplug,vars=Object.entries(tab.variables||{});
 const state=tab.interfaces_state||(tab.interfaces_observed?'observed':'not_reported');
 const facts=[['Boot interface selection',boot.interfaces_mode==='auto'?'Every interface with a device and type 1 (INTERFACES is auto or all)':'The interfaces INTERFACES lists'],['Network interfaces',hostStates[state]||state]];
 if(tab.interfaces_total!==undefined&&tab.interfaces_total!==null)facts.push(['Interfaces listed',String(tab.interfaces_total)]);
 if(tab.daemon_executable!==undefined&&tab.daemon_executable!==null)facts.push(['/usr/sbin/ifplugd executable',tab.daemon_executable?'Yes':'No: the udev agent starts nothing']);
 const status=c=>c?'complete':'incomplete';
 const actionInfo=a=>{
  if(!a)return '';
  if(a.state==='no_start'||a.state==='unresolved')return `<p class="help">${a.state==='no_start'?'Daemon will not start':'Action unresolved'} (${esc(a.reason==='start_incomplete'?'see start coverage gaps':a.reason)})</p>`;
  const label={stock_action:'Stock script uses action.d',custom_program:'Custom program, contents unknown',exec_fails:'Program cannot execute',unobserved:'Target not verified'}[a.state]||'Unknown';
  return `<details class="startup-ifplugd-selection"><summary>${esc(label)}</summary>
   <p>Configured root action on link changes</p><code>${esc(a.run)} ${esc(a.interface)} [up|down]${a.extra_arg==null?'':' '+esc(a.extra_arg)}</code>
   <p>${a.failed_action_stops_daemon?'Failure stops the daemon.':'Failure is ignored (-I).'}${a.daemonizes?'':' Foreground mode can delay later starts.'}</p></details>`;
 };
 const limitNote=(rows,total)=>total>rows.length?`<p class="help">Showing ${rows.length} of ${esc(total)} configured starts.</p>`:'';
 const startTable=(cls,rows,cells)=>`<div class="table-wrap"><table class="${cls}"><thead><tr><th>Interface</th><th>Arguments</th><th>Set by</th></tr></thead><tbody>${rows.map(cells).join('')}</tbody></table></div>`;
 const bootHtml=`<h5>At boot (init script, ${status(boot.complete)})</h5>${boot.starts.length?startTable('startup-ifplugd-boot',boot.starts,s=>`<tr><td><code>${esc(s.interface)}</code></td><td><code>${esc(s.args)}</code></td><td><code>${esc(s.args_source)}</code>${actionInfo(s.action)}</td></tr>`):`<p class="help">${boot.complete?'No interface gets a daemon at boot.':'Which interfaces get a daemon at boot is not determined (see the coverage gaps).'}</p>`}${boot.skipped.length?`<ul class="startup-ifplugd-skipped">${boot.skipped.map(skipItem).join('')}</ul>`:''}${boot.gaps.length?`<details class="startup-ifplugd-gaps"><summary>Boot coverage gaps (${esc(boot.gaps.length)})</summary><ul>${boot.gaps.map(gapItem).join('')}</ul></details>`:''}`;
 const hotHtml=`<h5>On hotplug (udev agent, ${status(hot.complete)})</h5>${hot.hotplug.length?startTable('startup-ifplugd-hotplug',hot.hotplug,s=>`<tr><td><code>${esc(s.interface)}</code>${s.matched==='all'?' <small>(HOTPLUG_INTERFACES all)</small>':''}</td><td><code>${esc(s.add.args)}</code></td><td><code>${esc(s.add.args_source)}</code>${actionInfo(s.action)}</td></tr>`):`<p class="help">${hot.complete?'No interface gets a daemon on hotplug.':'Which interfaces get a daemon on hotplug is not determined (see the coverage gaps).'}</p>`}${hot.skipped.length?`<ul class="startup-ifplugd-skipped">${hot.skipped.map(skipItem).join('')}</ul>`:''}${hot.gaps.length?`<details class="startup-ifplugd-gaps"><summary>Hotplug coverage gaps (${esc(hot.gaps.length)})</summary><ul>${hot.gaps.map(gapItem).join('')}</ul></details>`:''}`;
 const ifaces=(tab.interfaces||[]).length?`<details class="startup-ifplugd-interfaces"><summary>/sys/class/net (${esc(tab.interfaces.length)}${tab.interfaces_total>tab.interfaces.length?` of ${esc(tab.interfaces_total)}`:''})</summary><ul>${tab.interfaces.map(i=>`<li><code>${esc(i.name)}</code>: ${i.device?'device':'no device'}, type file ${esc(i.type_state)}</li>`).join('')}</ul></details>`:'';
 const notModelled=[...new Set([...(boot.not_modelled||[]),...(hot.not_modelled||[])])];
 return `<h4>ifplugd daemons (${esc(boot.starts.length)} at boot · ${esc(hot.hotplug.length)} on hotplug)</h4><p class="help">The init script and the udev agent source this file as root shell code. Each daemon runs its <code>-r</code> program, by default <code>/etc/ifplugd/ifplugd.action</code>, as root on every link up and down. Agents report only the INTERFACES, HOTPLUG_INTERFACES, ARGS, ARGS_*, IFPLUGD and DAEMON values. ${boot.complete&&hot.complete?'':'This evaluation is incomplete. '}The interface listing is taken at collection time, not at boot or at the hotplug event. Expand a program to check the effective interface, extra argument and failure behavior. The stock script’s action.d order appears with the /etc/ifplugd files. This is not a safety verdict.</p><dl class="ai-run-facts startup-ifplugd-facts">${facts.map(([k,v])=>`<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>${vars.length?`<ul class="startup-ifplugd-variables">${vars.map(([k,v])=>`<li><code>${esc(k)}=${esc(v)}</code></li>`).join('')}</ul>`:'<p class="help">No ifplugd variable is set, so the script defaults apply.</p>'}${bootHtml}${limitNote(boot.starts,boot.starts_total)}${hotHtml}${limitNote(hot.hotplug,hot.starts_total)}${ifaces}${notModelled.length?`<details><summary>Not modelled (${esc(notModelled.length)})</summary><ul>${notModelled.map(n=>`<li><code>${esc(n)}</code></li>`).join('')}</ul></details>`:''}`;
}
function startupSyslogNgService(row){
 const states={not_reported:'syslog-ng options: not reported by this agent version. Update the agent and collect a new integrity inspection.',over_limit:'syslog-ng options: the file is over 64 KiB or sets SYSLOGNG_OPTS more than 64 times, so it is not evaluated. Nothing was guessed.',binary:'syslog-ng options: the file holds NUL bytes, so it is not evaluated. Nothing was guessed.',not_utf8:'syslog-ng options: the file is not UTF-8, which systemd refuses, so it is not evaluated. Nothing was guessed.'};
 const own=states[row.syslog_ng_options_state]?`<p class="help">${esc(states[row.syslog_ng_options_state])}</p>`:'';
 const tab=row.syslog_ng_service;if(!tab)return own;
 const status={starts:'Starts',exits:`Exits without starting (${tab.exit_reason||'an exit-only option'})`,rejected:`Refuses to start (${tab.reject_reason||'invalid option'})`,unresolved:'Not determined: see the coverage gaps'};
 const fileStates={reduced:'SYSLOGNG_OPTS read',absent:'Absent (the unit skips it)',not_reported:'Not reported by this agent version',not_followed:'Not a regular file',not_observed:'Not observed',over_limit:'Over the limit',binary:'Holds NUL bytes',not_utf8:'Not UTF-8'};
 const account=tab.account.user===null?'Not determined':`${tab.account.user}${tab.account.group?`:${tab.account.group}`:''}${tab.account.source==='package_default'?' (package default)':' (--user)'}`;
 const facts=[['Status',status[tab.status]||tab.status],['Account the configured commands run as',account],['Configuration file',tab.cfgfile===null?'Not determined':tab.cfgfile],['SYSLOGNG_OPTS',tab.opts===null?'Not set':tab.opts===''?'Empty':tab.opts],['Set by',tab.opts_source||'No option file']];
 if(tab.caps)facts.push(['Capabilities',tab.caps==='disabled'?'Disabled (--no-caps)':tab.caps]);
 const gapItem=g=>`<li>${esc(g.detail)}${g.path?` <code>${esc(g.path)}</code>`:''}</li>`;
 if(tab.unit)facts.push(['Effective unit',tab.unit.fragment||'Not established'],['Drop-ins',tab.unit.dropins.join(', ')||'None observed']);
 return `${own}<h4>syslog-ng service command line</h4><p class="help">The packaged unit reads <code>/etc/default/syslog-ng</code> and then <code>/etc/sysconfig/syslog-ng</code>, and starts <code>/usr/sbin/syslog-ng -F $SYSLOGNG_OPTS</code> (syslog-ng ${esc(tab.source_versions['syslog-ng'])}, systemd ${esc(tab.source_versions.systemd)} rules). Option files contribute only SYSLOGNG_OPTS values${tab.dropped?`; ${esc(tab.dropped)} other assignment${tab.dropped===1?' was':'s were'} withheld`:''}. ${tab.complete?'':'This evaluation is incomplete. '}It is not a safety verdict; the configured program(), hook and confgen commands are listed on <code>/etc/syslog-ng/syslog-ng.conf</code>.</p><dl class="ai-run-facts startup-syslog-ng-service">${facts.map(([k,v])=>`<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('')}</dl>${tab.argv?`<p class="help">argv <code>${esc(tab.argv.map(a=>JSON.stringify(a)).join(' '))}</code></p>`:''}<ul class="startup-syslog-ng-files">${tab.files.map(f=>`<li><code>${esc(f.path)}</code>: ${esc(fileStates[f.state]||f.state)}</li>`).join('')}</ul>${tab.gaps.length?`<details class="startup-syslog-ng-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}<details><summary>Limitations</summary><ul>${tab.limitations.map(l=>`<li>${esc(l)}</li>`).join('')}</ul></details>`;
}
function startupSyslogNg(row){
 const states={not_reported:'syslog-ng configuration: not reported by this agent version. Update the agent and collect a new integrity inspection.',over_limit:'syslog-ng configuration: the file is over 256 KiB, or its reduction is over 64 KiB, so it is not evaluated. Nothing was guessed.',binary:'syslog-ng configuration: the file holds NUL bytes, so it is not evaluated. Nothing was guessed.',not_utf8:'syslog-ng configuration: the file is not UTF-8, so it is not evaluated. Nothing was guessed.'};
 const own=states[row.syslog_ng_state]?`<p class="help">${esc(states[row.syslog_ng_state])}</p>`:'';
 const tab=row.syslog_ng;if(!tab)return own;
 const statuses={runs:'Runs',not_referenced:'Defined but not used by a log path',rejected:'Does not run: syslog-ng refuses the configuration',unresolved:'Not determined: a backtick value is not resolved'};
 const kinds={program_source:'program() source',program_destination:'program() destination',hook:'hook-commands()',confgen:'confgen exec()'};
 const account=tab.runs_as.user===null?'Not determined':`${tab.runs_as.user}${tab.runs_as.group?`:${tab.runs_as.group}`:''}${tab.runs_as.source==='package_default'?' (package default)':' (--user)'}`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const records=tab.provenance&&tab.provenance.state==='evaluated'?tab.provenance.records||{}:null;
 const origin=c=>records?` · file: ${esc(STARTUP_PROVENANCE[(records[c.path]||{}).provenance]||'Unknown')}`:'';
 const command=c=>`<li><strong>${esc(kinds[c.kind]||c.kind)}</strong>${c.object?` <code>${esc(c.object)}</code>`:''}${c.hook?` · ${esc(c.hook)}`:''} · ${esc(statuses[c.status]||c.status)}<br><code>${esc(c.command)}</code><br><small>${esc(c.when)} · <code>${esc(c.path)}:${esc(c.line)}</code>${c.status==='runs'?` · as ${esc(account)}`:''}${origin(c)}</small></li>`;
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(g.detail||g.code)}${g.path?` <code>${esc(g.path)}</code>`:''}</li>`;
 if(tab.unit&&tab.service_status!=='starts'){
  statuses.rejected='Does not run under this service configuration';
  statuses.unresolved='Service or command unresolved';
 }
 const bindings=(tab.bindings||[]).map(b=>`<li><strong>${esc(b.language)} ${esc(b.kind)}</strong> · <code>${esc(b.path)}:${esc(b.line)}</code>${b.referenced===false?' · unused':b.referenced?' · referenced':''}</li>`).join('');
 const unit=tab.unit?`<p class="help">Service fragment · <code>${esc(tab.unit.fragment||'Unknown')}</code> · ${esc(tab.unit.dropins.length)} drop-ins · ${esc(tab.library_files)} shared configuration files captured</p>`:'';
 return `${own}<h4>syslog-ng commands (${esc(tab.commands.length)} configured · ${esc(tab.running)} run)</h4>${unit}${bindings?`<h5>Language bindings</h5><ul>${bindings}</ul><p class="help">Runtime code and imports are unobserved. Inline code and the rest of that file are withheld.</p>`:''}<p class="help">Evaluated from ${esc(tab.files.length)} file${tab.files.length===1?'':'s'} starting at <code>${esc(tab.config)}</code> with the syslog-ng ${esc(tab.source_versions.join(', '))} rules. program() runs through <code>/bin/sh -c</code>; hook and confgen commands through <code>sh -c --</code>. Agents report only statements, names, references and command strings (secret-looking values redacted). ${tab.starts?'':'syslog-ng refuses this configuration, so nothing runs. '}${tab.complete?'':`This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''}. `}It is not a safety verdict and does not authorize a response.</p><dl class="ai-run-facts startup-syslog-ng"><div><dt>Account the commands run as</dt><dd>${esc(account)}</dd></div><div><dt>Service command line</dt><dd>${esc({starts:'Starts',exits:'Exits without starting',rejected:'Refuses to start',unresolved:'Not determined',not_started:'Unit does not start'}[tab.service_status]||tab.service_status)}</dd></div></dl>${tab.commands.length?`<ul class="startup-syslog-ng-commands">${tab.commands.map(command).join('')}</ul>`:'<p class="help">No program(), hook or confgen commands are configured in the evaluated files.</p>'}${tab.fatal.length?`<ul>${tab.fatal.map(f=>`<li>${esc(f.detail)} <code>${esc(f.path)}:${esc(f.line)}</code></li>`).join('')}</ul>`:''}${tab.gaps.length?`<details class="startup-syslog-ng-config-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}<details><summary>Not observed</summary><ul>${tab.not_observed.map(l=>`<li>${esc(l)}</li>`).join('')}</ul></details>${startupSyslogNgProvenance(tab.provenance)}`;
}
// Package provenance of the syslog-ng files from the agent's dpkg-query evidence (#1570 increment 11). Classes come from the
// target's own package database: they never authenticate a default, say nothing about safety and never authorize a response.
const SYSLOG_NG_PROVENANCE_STATE={not_reported:'Package provenance: not reported. This agent version or host did not report dpkg evidence for syslog-ng files; Debian-family agents report it in a new integrity inspection.',query_failed:'Package provenance: not collected, because dpkg-query failed on the host.',too_many_files:'Package provenance: not collected, because more than 256 syslog-ng files were found.'};
function startupSyslogNgProvenance(record){
 if(!record)return '';
 const gaps=[...new Map((record.gaps||[]).map(gap=>[gap.code+'\u0000'+gap.detail+'\u0000'+(gap.path||''),gap])).values()];
 const gapList=gaps.length?`<ul class="startup-syslog-ng-provenance-gaps">${gaps.map(gap=>`<li>${esc(gap.detail)}${gap.path?` <code>${esc(gap.path)}</code>`:''}</li>`).join('')}</ul>`:'';
 if(record.state!=='evaluated')return `<section class="startup-syslog-ng-provenance"><h4>syslog-ng package provenance</h4><p class="help">${esc(SYSLOG_NG_PROVENANCE_STATE[record.state]||'Package provenance: not collected.')}</p>${gapList}</section>`;
 const files=[...(record.configuration_files||[]).map(f=>[f.path,f.file_provenance,f.file_basis]),...(record.environment_files||[]).map(f=>[f.path,f.file_provenance,f.file_basis])];
 const label=cls=>cls==='not_observed'?'Not observed':STARTUP_PROVENANCE[cls]||'Unknown';
 const item=([path,cls,basis])=>`<li><code>${esc(path)}</code>: ${esc(label(cls))}${basis&&STARTUP_PROVENANCE_BASIS[basis]?` <small>${esc(STARTUP_PROVENANCE_BASIS[basis])}</small>`:''}</li>`;
 const review=record.review||[];
 return `<section class="startup-syslog-ng-provenance"><h4>syslog-ng package provenance</h4><p class="help">Where each file syslog-ng reads came from, by the target's own unauthenticated package database. ${record.complete?'':'The package evidence is incomplete. '}This describes where the files came from, not whether their commands are safe, and it never authorizes a response.</p><ul class="startup-syslog-ng-provenance-files">${files.map(item).join('')}</ul>${review.length?`<p class="help">Not shown to match the package (${esc(review.length)}): ${review.map(r=>`<code>${esc(r)}</code>`).join(', ')}</p>`:''}${gapList}</section>`;
}
function startupDhcpd(row){
 if(row.dhcpd_state==='not_reported')return '<p class="help">dhcpd execute() programs: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 if(row.dhcpd_state==='unparsed')return '<p class="help">dhcpd execute() programs: the file was over 256 KiB, was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.</p>';
 if(row.dhcpd_state!=='parsed'||!row.dhcpd)return '';
 const tab=row.dhcpd;
 const codes={nonliteral_program:'The execute() program must be a quoted string',parse_error:'dhcpd rejected this configuration',process_user_unobserved:'dhcpd account assumed (packaged unit)',include:'Included file not observed',include_relative_path:'Relative include target (working directory not modelled)',include_unreadable:'Included file unreadable',include_not_regular:'Included file is not a regular file',include_cycle:'Include cycle or nesting deeper than 8',include_limit:'More than 32 included files',include_in_data_block:'include inside a data block',file_state_unknown:'File state unknown (symlink, changed while read, over the agent token budget, or not reduced)',tokens_truncated:'Token or value limit reached',retention_bounded:'Brace inside an argument list (values after it not kept)',unusual_escape:'Unusual escape in a string',unterminated_string:'Unterminated string',token_over_buffer:'Token over the 1500-byte buffer',unbalanced_brace:'Unbalanced brace',unterminated_block:'Unterminated block',nesting_too_deep:'Nesting too deep',nested_on_statement:'on statement inside another on statement',execute_in_data_block:'execute() inside a data block',program_truncated_at_nul:'Program truncated at an escaped NUL',gaps_truncated:'Gap limit reached',config_path_differs:'dhcpd reads another configuration file',defaults_not_observed:'Defaults file not observed',defaults_state_unknown:'Defaults file state unknown',defaults_unreadable:'Defaults file unreadable',defaults_unparsed:'Defaults file not parsed (only plain NAME=value lines are read)',defaults_over_limit:'Defaults file over 64 KiB',ltsp_config_not_observed:'LTSP configuration state not observed',pathname_expansion:'Interface word the shell expands as a glob',too_many_words:'Too many interface words',path_variable_set:'PATH set in the defaults file',loader_variable_set:'Loader variable set in the defaults file',environment_variable_set:'Other variable exported to dhcpd and its programs',trace_playback:'-play trace replay',chroot:'-chroot changes per-packet program paths'};
 const events={commit:'Lease commit',release:'Lease release',expiry:'Lease expiry',transmission:'Packet transmission',startup:'Every start',config_test:'dhcpd -t',scope_evaluation:'Each packet in this scope'};
 const where=(file,line)=>file&&file!==tab.config_path?`${file}${line?`:${line}`:''}`:line?`line ${line}`:'';
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${where(g.file,g.line)?` <small><code>${esc(where(g.file,g.line))}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const errorItem=e=>`<li>${esc(e.reason)} <small><code>${esc(where(e.file,e.line)||`line ${e.line}`)}</code></small>${e.detail?` <small>${esc(e.detail)}</small>`:''}</li>`;
 const includeStates={regular:'read',absent:'does not exist',not_regular:'not a regular file',unknown:'not read (symlink, changed while read or over the agent budget)',unparsed:'over 256 KiB, not UTF-8 or has NUL bytes'};
 const includes=(tab.includes||[]).length?`<details class="startup-dhcpd-includes"><summary>Included files reported by the agent (${esc(tab.includes.length)})</summary><ul>${tab.includes.map(i=>`<li><code>${esc(i.path)}</code> <small>${esc(includeStates[i.state]||i.state)}${i.followed?' · evaluated':' · not reached by an include dhcpd reads here'}</small></li>`).join('')}</ul></details>`:'';
 const args=p=>p.argv_literal?p.argv_literal.join(' '):[p.program,...p.arguments.map(a=>a.expression)].join(' ');
 const replaced=p=>[p.replaced_in_same_scope?'Replaced by a later on statement in the same scope':p.replaced_events.length?`Replaced for ${p.replaced_events.join(', ')}`:'',p.may_be_replaced_by.length?`May be replaced by ${p.may_be_replaced_by.length} later or inner on statement${p.may_be_replaced_by.length===1?'':'s'}`:'',p.runs_only_if_config_accepted?'Runs only if dhcpd accepts the configuration':'',p.path_search?'Found through PATH':'',p.truncated_at_nul?'Truncated at NUL':''].filter(Boolean).join(' · ');
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const user=tab.process_user;
 const stops={defaults_absent:'/etc/default/isc-dhcp-server does not exist, so isc-dhcp-server.service is skipped',defaults_not_regular:'/etc/default/isc-dhcp-server is not a regular file, so the unit fails',version_or_help:'a --version or help argument makes dhcpd exit',missing_option_value:'an option is missing its value',unknown_option:'dhcpd rejects an unknown option',both_address_families:'-4 and -6 are both given',interface_name_too_long:'an interface name is 16 bytes or longer'};
 const cl=tab.command_line;
 const command=!cl||cl.source!=='reported'?`<p class="help startup-dhcpd-command">dhcpd command line: <code>/etc/default/isc-dhcp-server</code> ${cl&&cl.source==='not_followed'?'is a symlink, which is not followed':'was not reported by this agent version'}, so the packaged unit's <code>-user dhcpd -group dhcpd -cf /etc/dhcp/dhcpd.conf</code> is assumed.</p>`:`<div class="startup-dhcpd-command"><p class="help">${cl.argv?`dhcpd command line built by <code>${esc(cl.unit)}</code> from <code>/etc/default/isc-dhcp-server</code>: <code>${esc(cl.argv.join(' '))}</code>`:`dhcpd command line: the one <code>${esc(cl.unit)}</code> builds from <code>/etc/default/isc-dhcp-server</code> could not be evaluated (see the coverage gaps), so the packaged unit's account is assumed`}. Unit drop-ins and whether the accounts exist are not observed.</p>${cl.reads_config===false?`<div class="notice warning startup-dhcpd-not-read" role="note"><strong>dhcpd does not read this configuration:</strong> ${esc(stops[cl.stop_reason]||cl.stop_reason)}${cl.stop_detail?` (<code>${esc(cl.stop_detail)}</code>)`:''}. No execute() program below runs while this holds.</div>`:''}${tab.reads_this_file===false&&cl.reads_config!==false?`<div class="notice warning startup-dhcpd-other-config" role="note"><strong>dhcpd reads <code>${esc(cl.config_path)}</code>, not this file.</strong> ${tab.evaluated_config?`Its execute() programs are shown on the <code>${esc(tab.evaluated_config)}</code> row.`:'That file is not observed.'} The programs below are from <code>${esc(tab.config_path)}</code> and do not run while this holds.</div>`:''}${cl.config_test?'<div class="notice warning startup-dhcpd-config-test" role="note"><strong>-t or -T is set:</strong> dhcpd tests the configuration and exits. Global-scope programs still run as root at every start; lease-event programs never run.</div>':''}</div>`;
 const refused=tab.rejected_by_parser?'<div class="notice warning startup-dhcpd-refused" role="note"><strong>dhcpd rejects this configuration:</strong> it does not start until the errors below are fixed, so the programs are shown as they would run once it is accepted.</div>':'';
 return `<h4>dhcpd execute() programs (${esc(tab.programs.length)} configured · ${esc(tab.root_programs)} run as root)</h4><p class="help">dhcpd runs each program directly with fork and execvp (no shell) and waits for it. Global-scope programs outside <code>on</code> blocks run as root at every start and every <code>dhcpd -t</code>, before dhcpd drops to <code>${esc(user.user)}</code>${user.source==='packaged_unit_default'?' (assumed from the packaged unit)':user.source==='packaged_unit_and_defaults'?' (from the packaged unit and the defaults file; dhcpd stops if the account does not exist)':''}. Whether a class or host matches a client and the argument expressions are not evaluated.${tab.redacted?' Credential-like text is redacted.':''} This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''} and is not a safety verdict.</p>${command}${refused}${tab.programs.length?`<div class="table-wrap"><table class="startup-dhcpd-programs"><thead><tr><th>Program</th><th>When</th><th>Scope</th><th>Runs as</th><th>Line</th></tr></thead><tbody>${tab.programs.map(p=>`<tr><td><code>${esc(args(p))}</code>${replaced(p)?`<br><small>${esc(replaced(p))}</small>`:''}</td><td>${esc(p.events.map(e=>events[e]||e).join(' · '))}${p.conditions.length?`<br><small>${esc(p.conditions.join(' · '))}</small>`:''}</td><td>${p.scope.length?`<code>${esc(p.scope.join(' › '))}</code>`:'Global'}</td><td>${esc(p.run_as.join(', then '))}</td><td>${p.file&&p.file!==tab.config_path?`<code>${esc(p.file)}</code><br>`:''}${esc(p.line)}</td></tr>`).join('')}</tbody></table></div>`:`<p class="help">No execute() statements found in this file${(tab.includes||[]).some(i=>i.followed)?' or the files it includes':''}.</p>`}${includes}${tab.config_errors.length?`<details class="startup-dhcpd-errors"><summary>Configuration errors (${esc(tab.config_errors.length)})</summary><ul>${tab.config_errors.map(errorItem).join('')}</ul></details>`:''}${tab.gaps.length?`<details class="startup-dhcpd-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupCups(row){
 const states={not_reported:'CUPS backends: not reported by this agent version. Update the agent and collect a new integrity inspection.',unparsed:'CUPS rows: the file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.',not_followed:'cupsd follows this symlink when it reads its configuration, but the inventory does not, so its backends are not shown.'};
 if(states[row.cups_state]&&!row.cups)return `<p class="help">${esc(states[row.cups_state])}</p>`;
 const tab=row.cups;if(!tab)return '';
 const codes={file_absent:'File not present',file_unobserved:'File not observed',file_undecodable:'File not UTF-8 or contains NUL bytes',not_reported_by_agent:'File not reported by this agent version',symlink_not_followed:'Symlink not followed',rows_truncated:'Row limit reached',agent_value_inexact:'DeviceURI withheld: argv[0] not reproduced exactly or may carry a credential',device_uri_withheld:'argv[0] withheld (may carry a credential); backend shown from its scheme',metadata_unobserved:'Backend metadata not observed',line_too_long:'Line longer than cupsd reads',server_root_relocated:'ServerRoot relocated',user_unknown:'User not found',user_root_refused:'User root refused by cupsd',group_unknown:'Group not found',run_account_unresolved:'Run account not resolved',printer_unterminated:'Queue section not closed',duplicate_printer_name:'Duplicate queue name',queues_not_shown:'More queues than shown',accounts_not_supplied:'Accounts not observed'};
 const checks={ok:'Passes cupsd file check',missing:'Backend missing: queue stopped at load',wrong_type:'Not a regular file: job fails',insecure_permissions:'Insecure owner or permissions: job fails',directory_missing:'Backend directory missing',directory_insecure_permissions:'Insecure backend directory: job fails',relative_path:'Relative path refused',file_device_no_backend:'file: device, no backend'};
 const runs=b=>b.runs_backend?`${b.runs_as_root?'<strong>root</strong>':`<code>${esc(b.run_user??('uid '+b.run_uid))}</code>`}${b.run_group!==null?` <small>group <code>${esc(b.run_group)}</code></small>`:''}`:'Does not run';
 const gaps=tab.gaps.map(g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${g.path?` <small><code>${esc(g.path)}</code></small>`:''}${g.printer!==undefined?` <small>queue <code>${esc(g.printer)}</code></small>`:''}${g.line?` <small>line ${esc(g.line)}</small>`:''}</li>`).join('');
 const scheduler=tab.scheduler;
 const observation=scheduler?.state==='observed'?'Observed cupsd UID '+esc(scheduler.uid)+'.':(scheduler?.state==='multiple'?'Multiple schedulers observed. ':scheduler?.state==='not_seen'?'No scheduler observed. ':'Scheduler identity unknown. ')+'Preview assumes the packaged root service.';
 const dispatch=scheduler?.uid?'A non-root scheduler uses its own UID.':'A backend that passes file checks and lacks world execute permission runs as root. Other eligible backends use the configured user.';
 const membership=tab.classes?`<p class="help">${esc(tab.classes.classes)} printer classes · ${esc(tab.classes.memberships)} membership declarations. Class routing depends on queue availability.</p>`:'';
 return `<h4>CUPS backends (${esc(tab.backends.length)} queue${tab.backends.length===1?'':'s'} · ${esc(tab.root_backends.length)} run as root)</h4><p class="help">cupsd runs <code>${esc(tab.server_bin||'/usr/lib/cups')}/backend/&lt;scheme&gt;</code> for every print job on a queue. ${observation} ${dispatch} argv[0] is the DeviceURI without its user:password part; the full URI never leaves the server. ${tab.complete?'This list is complete for these files':'This list is incomplete'} and is not a safety verdict.</p>${membership}${tab.backends.length?`<div class="table-wrap"><table class="startup-cups-backends"><thead><tr><th>Queue</th><th>Backend</th><th>argv[0]</th><th>Runs as</th><th>Check</th><th>Line</th></tr></thead><tbody>${tab.backends.map(b=>`<tr><td><code>${esc(b.printer)}</code>${b.default?' <small>(default)</small>':''}${b.state==='stopped'?'<br><small>Stopped</small>':''}</td><td>${b.executable?`<code>${esc(b.executable)}</code>`:'None'}</td><td>${b.argv0_withheld?'<small>Withheld: may carry a credential</small>':`<code>${esc(b.argv0)}</code>`}${b.uri_has_credentials?'<br><small>Credentials removed</small>':''}</td><td>${runs(b)}</td><td>${esc(checks[b.file_check]||b.file_check||'Not determined')}</td><td>${esc(b.device_uri_line??b.line)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No printer queue was found in printers.conf.</p>'}${tab.gaps.length?`<details class="startup-cups-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${gaps}</ul></details>`:''}`;
}

function startupSamba(row){
 if(row.samba_state==='not_reported')return '<p class="help">Samba commands: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 if(row.samba_state==='unparsed'&&!row.samba)return '<p class="help">Samba lines: the file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.</p>';
 const tab=row.samba;if(!tab)return '';
 const accounts={root:'root',connecting_user:'Connecting user',forced_user:'force user account',guest:'Guest account',authenticated_client:'Client account authenticated on the SPOOLSS pipe',not_assessed:'Not assessed'};
 const triggers={share_connect:'Share connect',share_disconnect:'Share disconnect',user_management:'User management',group_management:'Group management',password_change:'Password change',authentication:'Authentication',share_management:'Share management',printer_management:'Printer management',remote_shutdown:'Remote shutdown',quota:'Quota request',daemon_panic:'smbd panic',winpopup_message:'WinPopup message',wins_change:'WINS change (nmbd)',logon:'Logon',disk_free_query:'Free-space query',client_file_close:'Client closes a file with this name',print_job_submit:'Print job submitted',print_queue_status:'Print queue listed',print_job_delete:'Print job deleted',print_job_pause:'Print job paused',print_job_resume:'Print job resumed',print_queue_pause:'Print queue paused',print_queue_resume:'Print queue resumed'};
 const codes={not_reported_by_agent:'File not reported by this agent version',printing_not_reported:'Printing lines not reported by this agent version',lines_truncated:'Line or value limit reached',symlink_not_followed:'Symlink not followed',unobserved_config:'smb.conf not observed',unobserved_include:'Included file not observed',substituted_include:'Include path uses % substitution',relative_include:'Relative include path',registry_configuration:'Registry configuration',alternate_configuration:'Alternate configuration file or backend',unresolved_force_user:'force user not resolved',nul_byte:'NUL byte',invalid_utf8:'Not UTF-8',too_many_files:'File limit reached',too_many_commands:'Command limit reached',passwd_not_collected:'force user accounts not looked up by this agent version',service_options_not_evaluated:'Service command-line options not evaluated',config_absent:'smb.conf absent'};
 const account=c=>{const base=accounts[c.account]||c.account;return esc(base)+(c.also_account?`<br><small>from samba-bgqd; also as ${esc(accounts[c.also_account]||c.also_account)} after a job is submitted</small>`:'')+(c.account==='authenticated_client'?'<br><small>force user and admin users do not apply</small>':'')+(c.forced_user?`<br><small>force user <code>${esc(c.forced_user)}</code></small>`:'')+(c.root_for_admin_users?`<br><small>root for admin users <code>${esc(c.root_for_admin_users)}</code></small>`:'')+(c.primary_group==='root'?'<br><small>keeps the root group (gid 0)</small>':'');};
 const share=c=>c.share===null?'Global':`<code>${esc(c.share)}</code>${c.implicit_share?' <small>(added by smbd)</small>':''}${c.template?' <small>(template)</small>':''}${c.share_available===false?'<br><small>available = no: never runs</small>':''}${c.copied_from?`<br><small>command copied from <code>${esc(c.copied_from)}</code></small>`:''}`;
 const gaps=tab.gaps.map(g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${g.path?` <small><code>${esc(g.path)}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`).join('');
 const sources={client_user_name:'user name the client sent',client_machine_name:'client machine name',called_server_name:'server name the client called (port 139)',client_reverse_dns:'client reverse-DNS name',client_negotiation:'client protocol negotiation (fixed values)',client_address:'client address',account:'Unix account',share:'share',server:'server',server_environment:'smbd environment',not_assessed:'not assessed'};
 const effect=c=>c.invocation==='program_path'?'the text becomes part of the program path smbd executes without a shell (a space makes it fail)':c.invocation==='client_file'?'the text chooses which file name a client must write to have it run':'/bin/sh splits the text at spaces into more arguments';
 const invocation=c=>c.invocation==='program_path'?(c.runs_as_written===false?'<br><small class="startup-samba-never-runs">Contains a space: smbd executes the whole value as one program path, so this never runs and smbd reports the file system\'s own free space</small>':'<br><small>Whole value is the program path: smbd executes it without a shell, with the directory as its only argument</small>'):'';
 const macroText=c=>{const list=Array.isArray(c.macros)?c.macros:[];if(!list.length)return '';const chosen=list.filter(m=>m.client_chosen);const named=m=>`<code>${esc(m.macro)}</code> ${esc(sources[m.source]||m.source)}`;return `<br><small class="startup-samba-macros">Substitutions: ${list.map(named).join(', ')}${c.macros_truncated?' (more not shown)':''}</small>`+(chosen.length?`<br><small class="startup-samba-client-text"><strong>Client-chosen text:</strong> ${chosen.map(m=>`<code>${esc(m.macro)}</code>`).join(', ')}. smbd keeps lowercase letters, digits, <code>.</code>, <code>-</code>, <code>_</code> and spaces${chosen.some(m=>m.macro==='%M')?' (filtering of %M not observed)':''}, and ${effect(c)}.</small>`:'')+(!chosen.length&&c.client_chosen_text===true?`<br><small class="startup-samba-client-text-hidden"><strong>Client-chosen text:</strong> in a substitution not shown. ${effect(c).replace(/^./,ch=>ch.toUpperCase())}.</small>`:'')+(c.client_chosen_text===null?'<br><small>Whether a client chooses this text is not assessed for this parameter.</small>':'');};
 const rejected=tab.loads===false?`<div class="notice warning startup-samba-rejected" role="note"><strong>Samba rejects this configuration</strong>: ${esc(tab.reject_reason||'')}. smbd does not load it, so none of these commands run until it is fixed.</div>`:'';
 const unparsed=row.samba_state==='unparsed'?'<p class="help">This file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated.</p>':'';
 return `<h4>Samba commands (${esc(tab.commands.length)} configured · ${esc(tab.root_commands||0)} run as root${tab.client_text_root_commands?` · ${esc(tab.client_text_root_commands)} root with client-chosen text`:''})</h4><p class="help">smbd runs connect and disconnect commands through /bin/sh and executes dfree command directly as one program path. Share commands run when a client connects to or disconnects from the share, asks for free space (dfree command) or closes a file named by magic script; on printable shares the generic print backend runs the print, queue and job commands; global scripts run on the named request. Only section names and the parameters evaluated here are kept; every other line is dropped${tab.redacted?', and some commands were redacted':''}. ${tab.complete?'This list is complete for the evaluated files':'This list is incomplete'} and is not a safety verdict.</p>${unparsed}${rejected}${tab.commands.length?`<div class="table-wrap"><table class="startup-samba-commands"><thead><tr><th>Parameter</th><th>Share</th><th>Command</th><th>Runs as</th><th>When</th><th>Source</th></tr></thead><tbody>${tab.commands.map(c=>`<tr><td><code>${esc(c.parameter)}</code></td><td>${share(c)}</td><td><code>${esc(c.command)}</code>${c.client_supplied_program?'<br><small>File name only: the program is whatever a client writes there</small>':''}${invocation(c)}${macroText(c)}</td><td>${account(c)}</td><td>${esc(triggers[c.trigger]||c.trigger)}${c.refuses_connection_on_failure?'<br><small>Failure refuses the connection</small>':''}</td><td>${c.value_source==='built_in_default'?'Built-in default':`<code>${esc(c.file)}:${esc(c.line)}</code>`}${c.value_source==='printing_default'?'<br><small>Default set by printing</small>':''}${c.printing?`<br><small>printing = ${esc(c.printing)}</small>`:''}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No commands are configured.</p>'}${tab.configured_not_evaluated.length?`<p class="help">Configured but not evaluated: ${tab.configured_not_evaluated.map(n=>`<code>${esc(n)}</code>`).join(', ')}.</p>`:''}${tab.gaps.length?`<details class="startup-samba-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${gaps}</ul></details>`:''}`;
}

function startupGdm(row){
 const tab=row.gdm;if(!tab)return '';
 const build=tab.family==='debian'?'Debian and Ubuntu builds of gdm':'Upstream and Fedora/RPM builds of gdm';
 const phase={Init:'Init: when gdm starts a legacy Xorg display server (never XDMCP or user-display-server sessions)',PostLogin:'PostLogin: after authentication, before the user session',PreSession:'PreSession: before the user session starts',PostSession:'PostSession: after the user session exits'};
 const runsFor={when_no_display_or_host_script_qualifies:'Any display or host without its own qualifying script',x11_display_with_this_name:'The X11 display with this name',x11_display_or_ipv6_remote_host_with_this_name:'The X11 display, or IPv6 remote host, with this name',remote_xdmcp_display_from_this_host:'Remote XDMCP displays from this host',sessions_without_x11_display_name:'Sessions with no X11 display name (Wayland)'};
 const inert={absent_or_dangling:'Absent',not_regular_file:'Not a regular file',no_execute_bit:'No execute bit, so gdm skips it',name_never_selected:'Init never uses a remote host name, so gdm never selects it'};
 const codes={inventory_incomplete:'The stored inventory is incomplete, so files gdm would consider may be missing',symlink_not_followed:'Symlink not followed, so whether gdm runs it is unknown',candidate_not_observed:'Candidate not observed',phase_path_not_observed:'Phase directory not observed',directory_listing_not_observed:'Directory listing not observed',directory_listing_over_cap:'Directory listing over the evaluation limit',script_path_reparsed_by_shell_parse_argv:'gdm re-parses this path with g_shell_parse_argv, so the program it runs is not shown',invalid_observation:'Stored metadata could not be evaluated',gaps_truncated:'Further gaps not listed'};
 const gapItem=g=>`<li><strong>Blocking:</strong> ${esc(codes[g.code]||g.code.replace(/_/g,' '))}${g.phase?` <small>${esc(g.phase)}</small>`:''}${g.path?` <small><code>${esc(g.path)}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const scripts=tab.phases.flatMap(p=>p.scripts.map(c=>`<tr><td>${esc(phase[p.phase]||p.phase)}</td><td><code>${esc(c.path)}</code>${c.argv?'':'<br><small>Program not shown: gdm re-parses this path</small>'}</td><td>${esc(runsFor[c.runs_for]||c.runs_for)}</td><td>root${p.env_user==='gdm'?' (USER gdm)':''}</td><td>${p.failure_aborts_login?'<strong>Blocks the login</strong>':'Ignored'}</td></tr>`)).join('');
 const skipped=tab.phases.flatMap(p=>p.inert.map(c=>`<li><code>${esc(c.path)}</code> · ${esc(inert[c.skipped_because]||c.skipped_because)}</li>`)).join('');
 const count=tab.phases.reduce((n,p)=>n+p.scripts.length,0);
 const d=tab.display;
 const choice=v=>v===true?'Yes':v===false?'No':'Unknown';
 const display=d?`<dl class="server-facts"><div><dt>Preferred display server</dt><dd>${esc(d.server??'Unknown')}</dd></div><div><dt>Init phase possible</dt><dd>${choice(d.init)}</dd></div><div><dt>XDMCP displays possible</dt><dd>${choice(d.xdmcp)}</dd></div>${Object.entries(d.settings).map(([key,setting])=>`<div><dt>${esc(key)}</dt><dd>${esc(setting.value??'Unknown')} · ${esc(setting.source??'unobserved')}${setting.valid===false?' · invalid value':''}</dd></div>`).join('')}</dl>${d.complete?'':'<p class="help">Display coverage incomplete. Check the configuration files and build options.</p>'}${d.ambiguous?'<p class="help">Both daemon.conf and custom.conf were captured. The active file is unknown.</p>':''}`:'';
 return `<h4>GDM login scripts in ${esc(tab.confdir)} (${esc(count)})</h4>${display}<p class="help">${build} read this directory. For each phase gdm runs, as root and without a shell (falling back to <code>/bin/sh</code> for a file with no <code>#!</code> line), the first executable regular file among <code>&lt;phase&gt;/&lt;display name&gt;</code>, <code>&lt;phase&gt;/&lt;remote host&gt;</code> and <code>&lt;phase&gt;/Default</code>. Evaluated from the stored mode and file type only; script contents and live display names are unknown. The effective GDM display configuration in custom.conf (which decides whether gdm starts a legacy Xorg display, and so whether Init runs) may be overridden by /run/gdm/custom.conf. This view is ${tab.complete?'complete for the stored metadata':`incomplete (${esc(tab.gaps.length)} blocking gap${tab.gaps.length===1?'':'s'})`} and is not a safety verdict.</p>${scripts?`<div class="table-wrap"><table class="startup-gdm-scripts"><thead><tr><th>Phase</th><th>Script</th><th>Runs for</th><th>Account</th><th>On failure</th></tr></thead><tbody>${scripts}</tbody></table></div>`:'<p class="help startup-gdm-none">No script in this directory would run.</p>'}${skipped?`<details class="startup-gdm-inert"><summary>Entries gdm skips</summary><ul>${skipped}</ul></details>`:''}${tab.gaps.length?`<details class="startup-gdm-gaps" open><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupDkms(row){
 const states={not_reported:'DKMS lines: not reported by this agent version. Update the agent and collect a new integrity inspection.',unparsed:'DKMS lines: the file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.'};
 const note=states[row.dkms_state]?`<p class="help">${esc(states[row.dkms_state])}</p>`:'';
 const tab=row.dkms;if(!tab)return note;
 const codes={module_dkms_conf_not_collected:'Module dkms.conf files, the module list and hook executable bits are not collected',module_registration_not_observed:'Which of these modules dkms has added, built or installed (in /var/lib/dkms), and for which kernels, is not observed',modules_registered_outside_source_tree:'dkms has modules added from a source other than a captured /usr/src/<module>-<version>; the dkms.conf it sources for them is not observed',dkms_tree_listing_incomplete:'The /var/lib/dkms listing is incomplete, so a registration may be missing',built_state_from_module_directory:'Built means the dkms tree holds a module directory for that kernel; the module files themselves are not checked',hook_executable_bits_not_observed:'Some hook executable bits are not observed, so those hooks are not shown as running or skipped',hook_bits_from_source_tree:'Hook executable bits are read from /usr/src/<module>-<version>; the dkms tree link and the build copy are assumed, not observed',module_identity_unresolved:'dkms.conf does not set literal PACKAGE_NAME and PACKAGE_VERSION that name its directory',source_listing_incomplete:'The /usr/src listing is incomplete',module_scope_custom:'A saved custom path inside /usr/src replaces the built-in listing; only module files within it are observed',kernel_override_unresolved:'A kernel-specific override exists; the kernels it applies to are not observed',not_reported_by_agent:'File not reported by this agent version',symlink_not_followed:'Symlink not followed',lines_withheld:'Lines withheld by the agent (credential-like or over 4096 characters)',line_limit_reached:'More than 1024 lines: file not evaluated',too_large:'Too large to evaluate',path_unreadable:'Sourced by dkms but not observed',path_not_observed:'Not observed',path_other_type:'Not a regular file',order_locale_dependent:'Drop-in order depends on the locale dkms runs with (byte order shown)',nul_byte:'Contains NUL bytes',invalid_utf8:'Not UTF-8',gaps_truncated:'Further gaps not listed'};
 const where=g=>[g.path||'',g.modules?g.modules.map(x=>`${x.module}/${x.version}`).join(', '):'',g.lines?`lines ${g.lines.join(', ')}`:'',g.limit&&!g.lines?`limit ${g.limit}`:''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code.replace(/_/g,' '))}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}</li>`;
 const unparsed=list=>list.length?`<br><small>Not literal assignments (shell code run as root when sourced): ${list.map(u=>u.withheld?`line ${esc(u.line)} (withheld)`:`line ${esc(u.line)} <code>${esc(u.text)}</code>`).join(' · ')}</small>`:'';
 const value=a=>a.state==='known'?(a.program?`<code>${esc(a.program)}</code>${a.arguments.length?` argv ${a.arguments.map(x=>`<code>${esc(x)}</code>`).join(' ')}`:''}`:`<code>${esc(a.value)}</code>`):`Unknown: ${a.reason==='reinterpreted_value'?'dkms re-parses this value in double quotes':a.reason==='glob_in_value'?'dkms glob-expands this value':a.reason==='conf_not_understood'?`shell code in this file can change it (written as <code>${esc(a.literal_value)}</code>)`:esc(a.reason)}${a.executes_when_sourced?' <strong>and its command substitution runs as root when dkms sources the file</strong>':''}`;
 const how=a=>a.shell?'eval as root (shell code)':`exec as root from the module ${esc(a.directory_kind)} directory, no shell`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const fw=tab.framework;
 const files=fw.sourced_files.map(f=>`<tr><td><code>${esc(f.path)}</code></td><td>${f.only_literal_assignments?'Only literal assignments':'<strong>Contains shell code</strong>'}${unparsed(f.unparsed_lines)}</td><td>${esc(f.kept_assignments)}</td></tr>`).join('');
 const rows=tab.overrides.flatMap(o=>o.state!=='file'?[`<tr><td><code>${esc(o.path)}</code></td><td colspan="3">Not evaluated: ${o.state==='unreadable'?'its lines were not observed':esc(o.state)}</td></tr>`]:(o.assignments.length?o.assignments.map(a=>`<tr${a.effective===false?' class="superseded"':''}><td><code>${esc(o.path)}</code>:${esc(a.line)}</td><td><code>${esc(a.name)}${a.index?`[${esc(a.index)}]`:''}</code>${a.effective===false?'<br><small>Superseded by a later assignment</small>':''}</td><td>${value(a)}</td><td>${how(a)}${a.when?`<br><small>${esc(a.when)}</small>`:''}</td></tr>`):[`<tr><td><code>${esc(o.path)}</code></td><td colspan="3">No hook, MAKE or CLEAN assignment${unparsed(o.unparsed_lines)}</td></tr>`]).concat(o.assignments.length&&!o.only_literal_assignments?[`<tr><td><code>${esc(o.path)}</code></td><td colspan="3"><strong>Contains shell code</strong> that runs as root when dkms sources it${unparsed(o.unparsed_lines)}</td></tr>`]:[])).join('');
 const hookCell=h=>h.state==='not_configured'?'Not set':h.program?`<code>${esc(h.program)}</code>${h.argv.length>1?` argv ${h.argv.slice(1).map(x=>`<code>${esc(x)}</code>`).join(' ')}`:''}${h.state==='unknown'&&h.reason==='executable_bit_not_observed'?'<br><small>Runs only if executable; the bit is not observed</small>':h.state==='runs'?'<br><small>Executable: dkms runs it</small>':h.state==='skipped_not_executable'?'<br><small>Not executable or missing: dkms skips it with a warning</small>':''}`:`Unknown: ${h.reason==='conf_not_understood'?'a sourced file contains shell code':h.reason==='reinterpreted_value'?'dkms re-parses this value in double quotes':h.reason==='dkms_tree_unknown'?`the dkms tree is not known (value <code>${esc(h.value)}</code>)`:esc(h.reason)}`;
 const regState={installed:'installed',built:'built, not installed',not_built:'build directory only'};
 const registration=r=>!r||r.state==='unknown'?'':r.state==='not_added'?'<br><small class="startup-dkms-registration">Not added to the dkms tree: dkms sources this file only when it is added</small>':`<br><small class="startup-dkms-registration">Added to the dkms tree${r.kernels.length?`: ${r.kernels.map(k=>`<code>${esc(k.kernel)}</code> ${esc(k.arch)} ${esc(regState[k.state]||k.state)}${k.install_link==='unresolved'?' (install link not resolved)':''}`).join(' · ')}`:', not built for any kernel'}</small>`;
 const modules=(tab.modules||[]).map(m=>{
  if(m.state!=='file')return `<tr><td><code>${esc(m.path)}</code></td><td colspan="3">Not evaluated: ${m.state==='unreadable'?'its lines were not observed':esc(m.state)}</td></tr>`;
  if(m.identity!=='resolved')return `<tr><td><code>${esc(m.path)}</code></td><td colspan="3">Not evaluated: literal PACKAGE_NAME and PACKAGE_VERSION do not name <code>${esc(m.directory)}</code>${unparsed(m.unparsed_lines||[])}</td></tr>`;
  const chain=m.sourced_files.map(f=>`<code>${esc(f.path)}</code>${f.only_literal_assignments?'':' <strong>(contains shell code)</strong>'}`).join(' → ');
  const hooks=m.hooks.filter(h=>h.state!=='not_configured');
  const make=m.make.state==='known'?[...m.make.make_candidates.map(c=>`MAKE[${esc(c.index)}] ${c.command!==undefined?`<code>${esc(c.command)}</code>`:'Unknown'}`),m.make.clean?`CLEAN <code>${esc(m.make.clean)}</code>`:''].filter(Boolean).join('<br>'):'Unknown: a sourced file contains shell code';
  return `<tr><td><code>${esc(m.module)}</code> ${esc(m.version)}${registration(m.registration)}${m.complete?'':'<br><small>Incomplete</small>'}</td><td>${chain}${m.sourced_files.flatMap(f=>f.unparsed_lines.length?[unparsed(f.unparsed_lines)]:[]).join('')}</td><td>${hooks.length?hooks.map(h=>`<strong>${esc(h.hook)}</strong> ${hookCell(h)}${h.source?`<br><small>from <code>${esc(h.source.path)}</code>:${esc(h.source.line)}</small>`:''}`).join('<br>'):'No hook set'}</td><td>${make||'Default make only'}</td></tr>`;}).join('');
 const moduleSection=tab.modules_collected?(modules?`<div class="table-wrap"><table class="startup-dkms-modules"><thead><tr><th>Module (/usr/src)</th><th>Sourced as root, in order</th><th>Hooks (exec as root, no shell)</th><th>MAKE and CLEAN (eval as root)</th></tr></thead><tbody>${modules}</tbody></table></div>`:'<p class="help startup-dkms-modules-none">No /usr/src/&lt;module&gt;-&lt;version&gt;/dkms.conf was found.</p>'):'';
 const tree=fw.dkms_tree?`<code>${esc(fw.dkms_tree)}</code>${fw.dkms_tree_default?' (default)':''}`:'Unknown (the framework files are not fully understood)';
 return `${note}<h4>DKMS root execution (${esc(fw.sourced_files.length)} framework file${fw.sourced_files.length===1?'':'s'} · ${esc(tab.override_count)} module override${tab.override_count===1?'':'s'})</h4><p class="help">dkms sources each of these files with bash as root on every add, build, install, status and remove, including kernel package changes, so every line runs as root. Hook programs run from <code>&lt;dkms_tree&gt;/&lt;module&gt;/&lt;version&gt;</code> only when executable; MAKE and CLEAN are evaluated as shell code. ${tab.modules_collected?'Each /usr/src/&lt;module&gt;-&lt;version&gt;/dkms.conf is evaluated with its overrides; each shows whether dkms has added it to /var/lib/dkms and for which kernels it is built or installed, and hook executable bits come only from the module source tree.':'Which modules exist, their own dkms.conf and the hook executable bits are not collected.'} This view is ${tab.complete?'complete for these files':`incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''}`} and is not a safety verdict.</p><dl class="ai-run-facts startup-dkms-framework"><div><dt>dkms tree</dt><dd>${tree}</dd></div><div><dt>sign_file</dt><dd>${fw.sign_file?`<code>${esc(fw.sign_file)}</code>`:'Not set'}</dd></div></dl>${files?`<div class="table-wrap"><table class="startup-dkms-files"><thead><tr><th>Sourced as root, in order</th><th>Content</th><th>Kept assignments</th></tr></thead><tbody>${files}</tbody></table></div>`:'<p class="help">No framework file was evaluated.</p>'}${rows?`<div class="table-wrap"><table class="startup-dkms-overrides"><thead><tr><th>Override</th><th>Setting</th><th>Value</th><th>How dkms runs it</th></tr></thead><tbody>${rows}</tbody></table></div>`:'<p class="help">No per-module override in /etc/dkms.</p>'}${moduleSection}${tab.not_sourced.length?`<p class="help startup-dkms-not-sourced">Not sourced by dkms (not evaluated): ${tab.not_sourced.map(n=>`<code>${esc(n.path)}</code>`).join(', ')}</p>`:''}${tab.gaps.length?`<details class="startup-dkms-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupPamNamespace(row){
 const states={not_reported:'pam_namespace lines: not reported by this agent version. Update the agent and collect a new integrity inspection.',unparsed:'pam_namespace lines: the file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.'};
 const note=states[row.pam_namespace_state]?`<p class="help">${esc(states[row.pam_namespace_state])}</p>`:'';
 const tab=row.pam_namespace;if(!tab)return note;
 const effects={runs_as_root:'Runs as root',noinit:'noinit: no script runs',script_absent_nothing_runs:'Script absent: nothing runs',session_fails_here:'Script not executable: the session fails here',script_unobserved:'Script not observed'};
 const outcomes={every_session_fails:'<strong>Every session that loads pam_namespace fails:</strong> the configuration cannot be opened or has an invalid line, so no init script below runs.',depends_on_ignore_config_error:'<strong>Invalid lines:</strong> every session fails unless the PAM stack passes <code>ignore_config_error</code>, which skips them. Which stacks load pam_namespace is not evaluated yet.'};
 const codes={version_unverified:'Linux-PAM version not verified (argv shown for 1.7)',pam_stack_not_joined:'PAM services not evaluated',not_reported_by_agent:'File not reported by this agent version',symlink_not_followed:'Symlink not followed',script_symlink_not_followed:'Script is a symlink (not followed)',script_unobserved:'Script not observed',file_not_recorded:'File not recorded by this inspection',file_unobserved:'File not observed',file_not_modelled:'Entry not modelled',listing_unobserved:'namespace.d listing incomplete',listing_not_modelled:'namespace.d unreadable',lines_withheld:'Over-long lines withheld',line_limit_reached:'Line limit reached',text_limit_reached:'File over the evaluated size limit',evaluation_refused:'Configuration not evaluated (outside contract limits)',nul_byte:'NUL byte',invalid_utf8:'Not UTF-8',create_account_unchecked:'create= owner/group not resolved',method_without_name_crashes:'Method without a name crashes the session'};
 const applies=a=>a.mode==='all_users'?'All users':`${a.mode==='only_listed'?'Only':'All except'} ${a.users.map(u=>`<code>${esc(u)}</code>`).join(', ')}`;
 const where=g=>[g.path||'',g.line?`line ${g.line}`:'',g.detail||'',g.lines?`lines ${g.lines.join(', ')}`:'',g.accounts?g.accounts.join(', '):''].filter(Boolean).join(' · ');
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const rel=tab.linux_pam_release||{state:'not_reported'};
 const build={observed:`Linux-PAM build: <code>${esc(rel.package)} ${esc(rel.version)}</code> ${tab.model_verified?`(pam_namespace verified natively; ${esc(tab.model)} rules)`:'(not a natively verified build; argv shown for 1.7)'}.`,not_installed:`Linux-PAM build: <code>${esc(rel.package)}</code> is not installed according to the package database.`,unavailable:'Linux-PAM build: the package query did not complete.',unrecognized:'Linux-PAM build: the package query output was not recognized.',not_reported:'Linux-PAM build: not reported by this agent version.'}[rel.state]||'';
 const outcome=outcomes[tab.config_outcome]?`<div class="notice warning startup-pam-namespace-outcome" role="note">${outcomes[tab.config_outcome]}${tab.config_fatal?` <small><code>${esc(tab.config_fatal.path)}</code> cannot be opened.</small>`:''}</div>`:'';
 const stops=tab.session_stops_at?`<div class="notice warning startup-pam-namespace-stops" role="note">A session fails at <code>${esc(tab.session_stops_at.path)}:${esc(tab.session_stops_at.line)}</code>; scripts for earlier directories have already run.</div>`:'';
 const services=tab.services?`<section class="pam-services wrap-anywhere">
  <h4>Session services</h4><p class="help">These services reference pam_namespace.so. Stack controls and login context determine whether each call runs.</p>
  ${tab.services.calls.length?'<ul>'+tab.services.calls.map(c=>`<li><strong>${esc(c.service)}</strong> · ${esc(c.control)}${c.fallback?' · fallback to other':''}
   <p><code>${esc(c.source.path)}:${esc(c.source.line)}</code> ${esc(c.args.join(' '))}</p>
   ${c.via.length?'<p>Included by '+esc(c.via.join(' → '))+'</p>':''}
   <p>${c.unmount_only?'Unmount only':c.config_outcome==='every_session_fails'?'Configuration prevents session startup':'Reachable script calls · '+esc(c.reachable_commands)}</p></li>`).join('')+'</ul>':'<p>No namespace calls identified in the captured stacks.</p>'}
 </section>`:'';
 return `${note}<h4>pam_namespace init scripts (${esc(tab.directories.length)} director${tab.directories.length===1?'y':'ies'} · ${esc(tab.commands.length)} script run${tab.commands.length===1?'':'s'} as root)</h4><p class="help">When a session initializes a polyinstantiated directory, pam_namespace can run its init script as root with an empty environment. Script states come from the recorded mode. This list is ${tab.complete?'complete for the evaluated files':`incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''}`} and is not a safety verdict.</p>${build?`<p class="help startup-pam-namespace-build">${build}</p>`:''}${outcome}${stops}${services}${tab.directories.length?`<div class="table-wrap"><table class="startup-pam-namespace-directories"><thead><tr><th>Directory</th><th>Method</th><th>Init script</th><th>Effect</th><th>Applies to</th><th>Source</th></tr></thead><tbody>${tab.directories.map(d=>{const c=tab.commands.find(x=>x.path===d.path&&x.line===d.line);return `<tr><td><code>${esc(d.polydir)}</code><br><small>instance <code>${esc(d.instance_prefix)}</code></small></td><td><code>${esc(d.method)}</code>${d.flags.length?`<br><small>${esc(d.flags.join(', '))}</small>`:''}</td><td><code>${esc(d.script)}</code>${d.iscript?'<br><small>per-directory iscript=</small>':''}${c?`<br><small>argv <code>${esc(c.argv.join(' '))}</code></small>`:''}</td><td>${esc(effects[d.effect]||d.effect)}${c&&c.reachable===null?'<br><small>Only if invalid lines are ignored</small>':''}${c&&c.reachable===false?'<br><small>Not reached</small>':''}</td><td>${applies(d.applies_to)}</td><td><code>${esc(d.path)}:${esc(d.line)}</code></td></tr>`;}).join('')}</tbody></table></div>`:'<p class="help">No polyinstantiated directories are configured.</p>'}${tab.invalid_lines.length?`<details class="startup-pam-namespace-invalid"><summary>Invalid lines (${esc(tab.invalid_lines.length)})</summary><ul>${tab.invalid_lines.map(l=>`<li><code>${esc(l.path)}:${esc(l.line)}</code> ${esc(l.error.replaceAll('_',' '))}</li>`).join('')}</ul></details>`:''}${tab.gaps.length?`<details class="startup-pam-namespace-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${where(g)?` <small>${esc(where(g))}</small>`:''}</li>`).join('')}</ul></details>`:''}`;
}

function startupFail2ban(row){
 const states={not_reported:'fail2ban jails: not reported by this agent version. Update the agent and collect a new integrity inspection.',nul_byte:'fail2ban jails: the file contains NUL bytes, so nothing from it is evaluated.',invalid_utf8:'fail2ban jails: the file is not UTF-8, so nothing from it is evaluated.',parse_error:'fail2ban jails: fail2ban\'s configuration parser rejects this file, so fail2ban-client fails to start the jails it reads.',too_large:'fail2ban jails: the file is over the reported size limits, so nothing from it is evaluated.',unsupported_section:'fail2ban jails: a section name is outside the reported form, so nothing from this file is evaluated.',unsupported_key:'fail2ban jails: an interpolated key name is outside the reported form, so nothing from this file is evaluated.'};
 const note=states[row.fail2ban_state]?`<p class="help">${esc(states[row.fail2ban_state])}</p>`:'';
 const tab=row.fail2ban;if(!tab)return note;
 const codes={definitions_not_evaluated:'These definitions have not been evaluated',value_redacted:'Sensitive settings were withheld. Affected actions cannot be resolved exactly',server_not_observed:'Whether fail2ban is installed and fail2ban-server runs, an alternate -c directory and the watched log files are not observed',file_not_observed:'File or directory not observed',not_reported_by_agent:'File not reported by this agent version',symlink_not_followed:'Symlink not followed',parse_error:'Rejected by the configuration parser',interpolation_error:'Interpolation fails',known_values_not_evaluated:'Uses known/ values a filter supplies (not evaluated)',action_syntax_unresolved:'Action list could split more than one way',include_limit:'Include limit reached',too_large:'Over the evaluated size limit',path_traversal:'Path with ..',file_nul:'NUL byte',file_invalid_utf8:'Not UTF-8'};
 const statusText={starts:'Starts',config_error:'Skipped (configuration error)',not_started:'Not enabled'};
 const enabled=tab.jails.filter(j=>j.enabled);
 const opts=o=>Object.entries(o||{}).map(([k,v])=>`${k}=${v}`).join(', ');
 const templates=r=>{
  if(!r)return '';
  if(!r.complete)return `<p class="help">Action unavailable · ${esc(r.reason.replace(/_/g,' '))}</p>`;
  return `<details class="startup-action-templates"><summary>Root command templates (${esc(Object.keys(r.commands).length)})</summary>
   <p class="help">Client configuration only. Runtime tags depend on the server and the triggering event.</p>
   ${Object.entries(r.commands).map(([key,value])=>`<strong>${esc(key)}</strong><pre>${esc(value)}</pre>${r.runtime_tags[key]?.length?`<small>Runtime tags · ${esc(r.runtime_tags[key].join(', '))}</small>`:''}`).join('')}
   ${Object.entries(r.families||{}).map(([family,commands])=>`<details><summary>${family==='inet6'?'IPv6':'IPv4'} templates</summary>${Object.entries(commands).map(([key,value])=>`<strong>${esc(key)}</strong><pre>${esc(value)}</pre>`).join('')}</details>`).join('')}
   ${r.example?`<details><summary>Example with a synthetic ticket</summary><p class="help">Illustration using 192.0.2.1. No event data was collected. Other tags may remain unresolved.</p><pre>${esc(r.example)}</pre></details>`:''}
   ${Object.entries(r.flags).map(([k,v])=>`<p>${esc(k)} · ${esc(String(v))}</p>`).join('')}</details>`;
 };
 const action=a=>`<code>${esc(a.name)}</code>${a.kind==='python'?' <small>(Python code loaded into the root server)</small>':''}${opts(a.options)?`<br><small>${esc(opts(a.options))}</small>`:''}<br><small>${esc((a.files||[a.path]).join(', '))}</small>${templates(a.resolution)}`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code.replace(/_/g,' '))}${g.detail?` <small><code>${esc(g.detail)}</code></small>`:''}</li>`;
 const failed=tab.reader_ok===false?'<div class="notice warning startup-fail2ban-failed" role="note">Every enabled jail has a configuration error, so fail2ban-client fails to start.</div>':'';
 const origins=tab.provenance;
 const review=origins?`<details class="startup-fail2ban-origins"><summary>Package review (${esc(origins.total)} files${origins.complete?'':' · incomplete'})</summary>
 <p class="help">Local package records cannot establish safety. Showing ${esc(origins.review.length)} of ${esc(origins.total)} files to review.</p>
 <ul>${origins.review.map(f=>`<li><code>${esc(f.path)}</code><br>${esc(startupPackageOrigin({basis:f.file_basis,provenance:f.file_provenance}))}<br>Used by ${esc(f.used_by[0]==='*'?'all jails':f.used_by.join(', '))}${f.users_total>f.used_by.length?` and ${esc(f.users_total-f.used_by.length)} more`:''}</li>`).join('')}</ul></details>`:'';
 const server=tab.server?.state==='configured'?`<details class="startup-fail2ban-server"><summary>Server configuration</summary>
  <p class="help">Configured values and defaults. Running service options can differ.</p><small>${esc(tab.server.files.join(', '))}</small>
  <dl>${Object.entries(tab.server.settings).map(([k,v])=>`<dt>${esc(k)}</dt><dd><code>${esc(String(v))}</code></dd>`).join('')}</dl></details>`:'';
 const filterInfo=f=>f.resolved?`<br><small>${esc(f.patterns)} failure patterns · ${esc(f.ignored)} ignored patterns${f.journal?' · journal match':''}</small>`:f.reason?`<br><small>Filter unresolved · ${esc(f.reason.replace(/_/g,' '))}</small>`:'';
 const modes={standard:'Standard directory observed',alternate:'Alternate directory observed',mixed:'Multiple configuration roots observed',not_seen:'No server observed',unknown:'Limited process visibility'};
 const process=tab.alternate_root?`<p class="help">Alternate configuration · <code>${esc(tab.alternate_root)}</code>. This directory was included in the inspection scope.</p>`:tab.process?`<p class="help">fail2ban-server · ${esc(modes[tab.process])}. This snapshot describes /etc/fail2ban only. A process scan can miss services.</p>`:'';
 return `${note}${process}${server}${review}<h4>fail2ban jails (${esc(tab.starting_jails)} starting · ${esc(tab.jails.length)} configured · ${esc(tab.withheld_keys)} other setting${tab.withheld_keys===1?'':'s'} withheld)</h4><p class="help">fail2ban-server runs as root. Each starting jail runs the start, check, ban, unban, flush and stop commands of its actions as root, and a .py action is loaded into the server as Python code. Loaded in order: ${tab.loaded_files.map(f=>`<code>${esc(f)}</code>`).join(', ')||'no jail file'}. This list is ${tab.complete?'complete for these files':`incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''}`} and is not a safety verdict.</p>${failed}${enabled.length?`<div class="table-wrap"><table class="startup-fail2ban-jails"><thead><tr><th>Jail</th><th>Status</th><th>Filter</th><th>Actions (run as root)</th></tr></thead><tbody>${enabled.map(j=>`<tr><td><code>${esc(j.jail)}</code></td><td>${esc(statusText[j.status]||j.status)}${j.config_error?`<br><small>${esc(j.config_error.replace(/_/g,' '))}</small>`:''}</td><td>${j.filter?`<code>${esc(j.filter.name)}</code><br><small>${esc(j.filter.files.join(', '))}</small>${filterInfo(j.filter)}`:'None'}</td><td>${j.actions.map(action).join('<hr>')||'None'}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No jail is enabled.</p>'}${tab.gaps.length?`<details class="startup-fail2ban-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupGitSystem(row){
 const states={not_reported:'System git commands: not reported by this agent version. Update the agent and collect a new integrity inspection.',undecodable:'System git commands: the file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.',over_limit:'System git commands: the file is over the 256 KiB parse limit, so nothing from it is evaluated. Nothing was guessed.',not_followed:'git follows this symlink when it reads /etc/gitconfig, but the inventory does not, so its commands are not shown.'};
 if(states[row.git_system_state])return `<p class="help">${esc(states[row.git_system_state])}</p>`;
 const tab=row.git_system;if(!tab)return '';
 const kinds={alias:'Shell alias',pager:'Pager',editor:'Editor',ssh_command:'ssh command',askpass:'Askpass program',git_proxy:'git:// proxy',fsmonitor_hook:'fsmonitor hook',hooks_path:'Hooks directory',credential_helper:'Credential helper',external_diff:'External diff',diff_filter:'Interactive diff filter',gpg_program:'Signing program',gpg_key_command:'SSH signing key command',pack_objects_hook:'pack-objects hook',browser_name:'Web browser',diff_driver:'Diff driver',textconv:'Text conversion',filter_clean:'Clean filter',filter_smudge:'Smudge filter',filter_process:'Filter process',merge_driver:'Merge driver',difftool:'difftool',mergetool:'mergetool',browser:'Browser command'};
 const run=e=>e.via_shell===true?'Through /bin/sh -c':e.via_shell===false?'Run directly':e.via_shell==='unknown'?'Shell use not determined':'Not run as a command';
 const detail=e=>[run(e),e.appended_argument?`git appends ${e.appended_argument.replace(/\|/g,', ')}`:'',e.environment_override?`${e.environment_override} overrides it`:'',e.conditional?'From a conditional include':'',e.may_be_reset?'A later conditional entry may reset it':''].filter(Boolean);
 const where=g=>[g.file||'',g.line?`line ${g.line}`:'',g.include||g.key||g.alias||'',g.detail?g.detail.replace(/_/g,' '):''].filter(Boolean).join(' · ');
 const item=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(g.reason.replace(/_/g,' '))}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}</li>`;
 const refused=tab.git_refuses_file?`<div class="notice warning startup-git-refused" role="note"><strong>git refuses this file</strong> (${esc(tab.syntax_error.reason.replace(/_/g,' '))}, line ${esc(tab.syntax_error.line)}), so every git command on this server fails until it is fixed. No command from it is shown.</div>`:'';
 const refusedInclude=tab.git_refuses_include?`<div class="notice warning startup-git-refused-include" role="note"><strong>git refuses an included file</strong> (<code>${esc(tab.git_refuses_include.file)}</code>, ${esc(String(tab.git_refuses_include.detail||'').replace(/_/g,' '))}, line ${esc(tab.git_refuses_include.line)}), so every git command on this server fails until it is fixed. Commands after it are not shown.</div>`:'';
 const risks=tab.transport_risks.length?`<div class="notice warning startup-git-transport" role="note"><strong>The ext:: transport is enabled</strong> (${tab.transport_risks.map(t=>`<code>${esc(t.key)}</code> line ${esc(t.line)}`).join(', ')}): a repository URL can make git run any command.</div>`:'';
 return `<h4>System git commands (${esc(tab.executions.length)} command${tab.executions.length===1?'':'s'} · ${esc(tab.withheld_entries)} other setting${tab.withheld_entries===1?'':'s'} withheld)</h4><p class="help">Every git invocation on this server, by any account, reads /etc/gitconfig and the files it includes before the account's own configuration and can run these as the invoking user. Included files below /etc are read when the agent reports them; other includes are coverage gaps. Per-user, XDG and repository configuration and environment variables can override each one, and which accounts or jobs run git is not evaluated. ${tab.complete?'This list is complete for this configuration':'This list is incomplete'} and is not a safety verdict.</p>${refused}${refusedInclude}${risks}${tab.executions.length?`<div class="table-wrap"><table class="startup-git-commands"><thead><tr><th>Kind</th><th>Command</th><th>Runs on</th><th>Key</th><th>Line</th></tr></thead><tbody>${tab.executions.map(e=>`<tr><td>${esc(kinds[e.kind]||e.kind)}</td><td><code>${esc(e.command)}</code>${detail(e).map(d=>`<br><small>${esc(d)}</small>`).join('')}</td><td>${esc(e.trigger)}</td><td><code>${esc(e.key)}</code></td><td>${e.file&&e.file!=='/etc/gitconfig'?`<code>${esc(e.file)}</code> `:''}${esc(e.line)}</td></tr>`).join('')}</tbody></table></div>`:(tab.git_refuses_file?'':'<p class="help">No alias, pager, editor, helper, hook or driver command was found.</p>')}${tab.includes.length?`<details class="startup-git-includes"><summary>Includes (${esc(tab.includes.length)}${tab.includes_reported?`, ${esc(tab.includes.filter(i=>i.followed).length)} read`:', not collected'})</summary><ul>${tab.includes.map(i=>`<li><code>${esc(i.path||'')}</code>${i.resolved&&i.resolved!==i.path?` <small>→ <code>${esc(i.resolved)}</code></small>`:''}${i.condition?` <small>when ${esc(i.condition)}</small>`:''} <small>${i.file&&i.file!=='/etc/gitconfig'?`<code>${esc(i.file)}</code> `:''}line ${esc(i.line)}</small> <small>· ${i.followed?'read':i.present===false?'missing, git skips it':'not read'}</small></li>`).join('')}</ul></details>`:''}${tab.warnings.length?`<details class="startup-git-warnings"><summary>Notes (${esc(tab.warnings.length)})</summary><ul>${tab.warnings.map(item).join('')}</ul></details>`:''}${tab.gaps.length?`<details class="startup-git-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(item).join('')}</ul></details>`:''}`;
}

function startupRsnapshotInvocations(row){
 const tab=row.rsnapshot_invocations;if(!tab)return '';
 const states={backup_run:'Backup run: hooks, backup_script, backup_exec and the configured programs run',test_only:'-t test: prints the backup commands without running them',read_only:'Reads snapshots only',parses_config_only:'configtest: parses the configuration and exits',rewrites_config:'Rewrites the configuration file',exits:'Exits before any backup',unknown:'Not understood'};
 const configs={default_config:'Default /etc/rsnapshot.conf (evaluated above)',alternate_config_observed:'Alternate -c file reported for level checks',alternate_config_not_collected:'Another file given with -c (not collected)',relative_to_job_directory:'Relative -c path (resolved from the job directory, not evaluated)'};
 const when=i=>i.schedule?`cron <code>${esc(i.schedule)}</code>`:i.period_name?`anacron ${esc(i.period_name)}`:i.period_days?`anacron every ${esc(i.period_days)} day${i.period_days===1?'':'s'}`:'';
 const sched={yes:'',no:' · cron skips this file, so this job never runs',uncertain:' · whether this job is scheduled is uncertain'};
 const gap=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(String(g.reason).replace(/_/g,' '))}${g.path?` <small><code>${esc(g.path)}${g.line?':'+esc(g.line):''}</code></small>`:''}</li>`;
 const runs={hooks_and_backups:'Backup run: cmd_preexec, backup_script, backup_exec, cmd_postexec and the configured programs run',rotation_only:'Rotation only: no hook or backup command runs'};
 const levelNote={lowest_level:'lowest configured level',higher_level:'higher configured level',sync:'sync',unknown_level:'not a configured level',exits_before_level:'',not_checked:'level not checked',config_rejected:'level not checked: the configuration is rejected'};
 const exitReason={unknown_level:'not a retain level in /etc/rsnapshot.conf, so rsnapshot exits 1 before any hook (after taking the lock file and creating snapshot_root)',sync_first_disabled:'sync needs sync_first 1, so rsnapshot exits 1',no_levels_configured:'no retain level is configured, so rsnapshot exits 1',first_level_kept_once_with_higher_level:'the first level keeps 1 snapshot and a second level exists, so rsnapshot exits 1'};
 const effect=i=>`${esc(i.runs?runs[i.runs]:(states[i.state]||i.state))}${i.level?` <small>(level <code>${esc(i.level)}</code>${i.level_check&&levelNote[i.level_check]?`, ${esc(levelNote[i.level_check])}`:''})</small>`:''}${i.reason?`<br><small>${esc(i.reason==='unknown_level'&&i.config_state==='alternate_config_observed'?'Level absent from the alternate configuration':exitReason[i.reason]||String(i.reason).replace(/_/g,' '))}</small>`:''}${i.level_reason?`<br><small>${esc(String(i.level_reason).replace(/_/g,' '))}</small>`:''}`;
 const lv=tab.levels;
 const levels=!lv?'':lv.state==='known'?`<p class="help startup-rsnapshot-levels">Levels in <code>/etc/rsnapshot.conf</code>: ${lv.levels.length?lv.levels.map((l,k)=>`<code>${esc(l.name)}</code> keeps ${esc(l.count)}${k===0?' (lowest)':''} <small>${l.file?`<code>${esc(l.file)}</code> `:''}line ${esc(l.line)}</small>`).join(', '):'none'}${lv.level_count>lv.levels.length?` <small>and ${esc(lv.level_count-lv.levels.length)} more not shown</small>`:''}. sync_first is ${lv.sync_first?'on, so the lowest level only rotates and <code>sync</code> runs the hooks and backups':'off'}.</p>`:`<p class="help startup-rsnapshot-levels">Job levels are not checked: ${esc(String(lv.reason||lv.state).replace(/_/g,' '))}.${lv.errors&&lv.errors.length?` rsnapshot rejects these level lines: ${lv.errors.map(e=>`${esc(String(e.reason).replace(/_/g,' '))}${e.name?` <code>${esc(e.name)}</code>`:''} <small>${e.file?`<code>${esc(e.file)}</code> `:''}line ${esc(e.line)}</small>`).join('; ')}.`:''}</p>`;
 const n=tab.invocations.length;
 const timers=tab.timers==null?'<p class="help">Systemd timer evidence unavailable.</p>':`<h4>Loaded timers for rsnapshot services (${tab.timers.length})</h4>
 <p class="help">Only loaded timers targeting rsnapshot-named services are shown. Active timers do not prove a backup ran. Level checks assume a direct command using the default file.</p>
 ${tab.timers.length?`<div class="table-wrap"><table class="startup-rsnapshot-timers"><thead><tr><th>Timer</th><th>Service</th><th>Account</th><th>Command if triggered</th></tr></thead><tbody>${tab.timers.map(t=>`<tr><td><code>${esc(t.timer)}</code><br>${t.active===true?'Active':t.active===false?'Inactive':'State unknown'}</td><td><code>${esc(t.service)}</code></td><td>${esc(t.account||'Unknown')}</td><td>${t.level?effect(t):'Command unverified'}</td></tr>`).join('')}</tbody></table></div>`:''}`;
 return `${timers}<h4>Jobs that run rsnapshot (${esc(n)} job${n===1?'':'s'} · ${esc(tab.backup_runs)} scheduled backup run${tab.backup_runs===1?'':'s'})</h4><p class="help">From the cron and anacron jobs this agent reported. These counts exclude indirect scripts and timer triggers.${tab.backup_accounts.length?` Scheduled backup runs execute as ${tab.backup_accounts.map(a=>`<code>${esc(a)}</code>`).join(', ')}.`:''}${tab.uncertain_backup_runs?` ${esc(tab.uncertain_backup_runs)} more backup run${tab.uncertain_backup_runs===1?' is':'s are'} uncertain (${tab.uncertain_backup_accounts.map(a=>`<code>${esc(a)}</code>`).join(', ')||'unknown account'}): whether cron or anacron loads the job was not established.`:''}${tab.not_loaded_backup_runs?` ${esc(tab.not_loaded_backup_runs)} backup run${tab.not_loaded_backup_runs===1?' is':'s are'} in a file cron skips and never run${tab.not_loaded_backup_runs===1?'s':''}.`:''}${tab.unknown_level_runs?` ${esc(tab.unknown_level_runs)} job${tab.unknown_level_runs===1?' names':'s name'} a level that is not configured and exit${tab.unknown_level_runs===1?'s':''} before any hook.`:''}</p>${levels}${n?`<div class="table-wrap"><table class="startup-rsnapshot-invocations"><thead><tr><th>Job</th><th>Account</th><th>Command</th><th>Effect</th><th>Configuration</th></tr></thead><tbody>${tab.invocations.map(i=>`<tr><td><code>${esc(i.source.path)}</code> line ${esc(i.source.line)}<br><small>${when(i)}${esc(sched[i.scheduled]||'')}</small></td><td>${esc(i.account??'Unknown')}</td><td><code>${esc(i.command_text)}</code>${i.inexact?'<br><small>Redacted or truncated by the agent</small>':''}</td><td>${effect(i)}</td><td>${i.config?`<code>${esc(i.config)}</code><br><small>${esc(configs[i.config_state]||'')}</small>`:'Not determined'}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No reported cron or anacron job mentions rsnapshot.</p>'}${tab.gaps.length?`<details class="startup-rsnapshot-invocation-gaps"><summary>Scheduling gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gap).join('')}</ul></details>`:''}`;
}

function startupRsnapshot(row){
 const states={not_reported:'rsnapshot commands: not reported by this agent version. Update the agent and collect a new integrity inspection.',undecodable:'rsnapshot commands: the file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.',not_followed:'rsnapshot follows this symlink when it reads its configuration, but the inventory does not, so its commands are not shown.'};
 if(states[row.rsnapshot_state])return `<p class="help">${esc(states[row.rsnapshot_state])}</p>`;
 const tab=row.rsnapshot;if(!tab)return '';
 const kinds={cmd_preexec:'Pre-exec hook',cmd_postexec:'Post-exec hook',backup_script:'backup_script',backup_exec:'backup_exec',include_conf_command:'Backtick include_conf'};
 const when={before_lowest_interval_backup_or_sync:'Before the lowest-interval backup (or sync)',after_lowest_interval_backup_or_sync:'After the lowest-interval backup (or sync)',each_lowest_interval_backup_or_sync:'Each lowest-interval backup (or sync)',each_lowest_interval_backup_or_sync_in_config_order:'Each lowest-interval backup (or sync), in configuration order',every_invocation_while_parsing_config_including_configtest:'Every invocation, while the configuration is parsed (including configtest)'};
 const failure={aborts_rsnapshot:'Aborts rsnapshot',rolls_back_destination:'Rolls back its destination',warning:'Warning only',output_parsed_as_config:'Its output is parsed as configuration'};
 const used={every_backup_point_copy:'Every backup point copy',remote_ssh_backup_points_via_rsync_rsh:'Remote (ssh) backup points, as rsync --rsh',hard_link_rotation:'Hard-link rotation',snapshot_deletion:'Snapshot deletion',syslog_messages:'Syslog messages',rsnapshot_du_command:'rsnapshot du',rsnapshot_diff_command:'rsnapshot diff',lvm_snapshot_backup_points:'LVM snapshot backup points'};
 const defaults={perl_native_copy:'Not set: Perl copies natively',perl_native_rm_rf:'Not set: Perl removes natively',no_syslog:'Not set: no syslog messages',du_from_PATH:'Not set: du from PATH','rsnapshot-diff_from_PATH':'Not set: rsnapshot-diff from PATH'};
 const run=c=>c.via_shell?'Through /bin/sh -c':`argv ${c.argv.map(a=>JSON.stringify(a)).join(' ')}`;
 const detail=c=>[run(c),c.destination?`destination ${c.destination}`:'',c.importance?`importance ${c.importance}`:'',c.dropped_fields&&c.dropped_fields.length?`ignored fields: ${c.dropped_fields.join(' · ')}`:'',c.effective===false?'superseded by a later assignment':'',c.runs_only_if_config_accepted?'runs only once the configuration is accepted':''].filter(Boolean);
 const detailItem=d=>`<br><small>${esc(d)}</small>`;
 const where=g=>[g.path||g.file||'',g.line?`line ${g.line}`:'',g.command||'',g.directive||'',g.key||''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(g.reason.replace(/_/g,' '))}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}</li>`;
 const errorItem=e=>`<li>${esc(e.reason.replace(/_/g,' '))} <small><code>${esc(where(e))}</code></small></li>`;
 const programs=tab.programs.filter(p=>p.configured||p.default);
 const at=x=>`${x.file&&x.file!=='/etc/rsnapshot.conf'?`<code>${esc(x.file)}</code> `:''}line ${esc(x.line)}`;
 const rejected=tab.rejected_by_parser?`<div class="notice warning startup-rsnapshot-rejected" role="note"><strong>rsnapshot rejects this configuration</strong> (${esc(tab.config_error_count)} error${tab.config_error_count===1?'':'s'}), so it exits before any backup: no hook, backup_script or backup_exec runs until it is fixed.${tab.commands.some(c=>c.kind==='include_conf_command')?' Backtick include_conf commands still run while it parses.':''}</div>`:'';
 return `<h4>rsnapshot commands (${esc(tab.commands.length)} command${tab.commands.length===1?'':'s'} · ${esc(tab.programs.filter(p=>p.configured&&p.effective).length)} configured program path${tab.programs.filter(p=>p.configured&&p.effective).length===1?'':'s'})</h4><p class="help">rsnapshot runs these as the account that invokes it. The packaged /etc/cron.d/rsnapshot runs it as root; reported cron and anacron jobs and observed timer targets are listed separately. New agents report up to 16 direct and nested include_conf files below /etc. Unreported includes leave coverage gaps. Whether the programs exist is not observed. ${tab.complete?'This list is complete for this configuration':'This list is incomplete'} and is not a safety verdict.</p>${rejected}${tab.commands.length?`<div class="table-wrap"><table class="startup-rsnapshot-commands"><thead><tr><th>Kind</th><th>Command</th><th>When</th><th>On failure</th><th>Line</th></tr></thead><tbody>${tab.commands.map(c=>`<tr><td>${esc(kinds[c.kind]||c.kind)}</td><td><code>${esc(c.command)}</code>${detail(c).map(detailItem).join('')}</td><td>${esc(when[c.when]||c.when)}</td><td>${esc(failure[c.on_failure]||c.on_failure)}</td><td>${at(c)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No hook, backup_script, backup_exec or backtick include_conf command was found.</p>'}${programs.length?`<div class="table-wrap"><table class="startup-rsnapshot-programs"><thead><tr><th>Setting</th><th>Program</th><th>Used for</th><th>Source</th></tr></thead><tbody>${programs.map(p=>`<tr${p.effective===false?' class="superseded"':''}><td><code>${esc(p.key)}</code></td><td>${p.configured?`<code>${esc(p.path)}</code>${p.effective===false?'<br><small>Superseded by a later assignment</small>':''}`:esc(defaults[p.default]||p.default)}</td><td>${esc(used[p.used_for]||p.used_for)}</td><td>${p.configured?at(p):'Default'}</td></tr>`).join('')}</tbody></table></div>`:''}${tab.config_errors.length?`<details class="startup-rsnapshot-errors"><summary>Configuration errors (${esc(tab.config_error_count)})</summary><ul>${tab.config_errors.map(errorItem).join('')}</ul></details>`:''}${tab.gaps.length?`<details class="startup-rsnapshot-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupHaproxy(row){
 const states={not_reported:'HAProxy programs: not reported by this agent version. Update the agent and collect a new integrity inspection.',undecodable:'HAProxy programs: the file was not UTF-8 or had too many lines, so nothing from it is evaluated. Nothing was guessed.',not_followed:'haproxy follows this symlink when it reads its configuration, but the inventory does not, so its programs are not shown.'};
 if(states[row.haproxy_state])return `<p class="help">${esc(states[row.haproxy_state])}</p>`;
 if(row.haproxy_state==='parsed'&&!row.haproxy)return `<p class="help">${row.haproxy_evaluated_with?`The RPM-family unit loads this file after <code>${esc(row.haproxy_evaluated_with)}</code>, so its program sections, external checks and Lua files are evaluated and listed with that file.`:'HAProxy programs: the main HAProxy configuration file was not evaluated, so this file is not evaluated either. Nothing was guessed.'}</p>`;
 const tab=row.haproxy;if(!tab)return '';
 const codes={config_directory_rpm_unit:'conf.d files evaluated with the main configuration',config_directory_file_not_reported:'conf.d file not reported by this agent version',config_directory_file_undecodable:'conf.d file not UTF-8 or too many lines',config_directory_symlink_not_followed:'conf.d symlink not followed',config_directory_not_followed:'conf.d symlink not followed',config_directory_listing_incomplete:'conf.d listing incomplete',agent_value_inexact:'Redacted or shortened by the agent',agent_line_withheld:'Withheld by the agent',statement_limit_reached:'Agent statement limit reached',environment_variable:'Environment variable not observed'};
 const where=g=>[g.path||'',g.line?`line ${g.line}`:''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code.replace(/_/g,' '))}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const who=r=>r&&r.user?`user <code>${esc(r.user)}</code>${r.group?`, group <code>${esc(r.group)}</code>`:''}`:esc((r&&r.user_note)||'the HAProxy process identity');
 const argv=a=>`<code>${esc((a||[]).map(v=>JSON.stringify(v)).join(' '))}</code>`;
 const at=l=>l&&l.path&&l.path!==row.path?`<code>${esc(l.path.split('/').pop())}</code>:${esc(l.line)}`:esc(l&&l.line);
 const files=tab.evaluated_file_count>1?` Evaluated with ${esc(tab.evaluated_file_count-1)} conf.d file${tab.evaluated_file_count===2?'':'s'} in load order: <code>${esc((tab.evaluated_files||[]).slice(1).map(f=>f.split('/').pop()).join(', '))}</code>.`:'';
 const programs=tab.programs.length?`<div class="table-wrap"><table class="startup-haproxy-programs"><thead><tr><th>Program</th><th>argv</th><th>Runs as</th><th>On reload</th><th>Line</th></tr></thead><tbody>${tab.programs.map(p=>`<tr><td><code>${esc(p.id)}</code></td><td>${p.argv?argv(p.argv):'No command (HAProxy refuses to start)'}</td><td>${who(p.runs_as)}</td><td>${p.start_on_reload?'Restarted':'Kept running'}</td><td>${at(p.location)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No program section was found.</p>';
 const checks=tab.external_checks.length?`<div class="table-wrap"><table class="startup-haproxy-checks"><thead><tr><th>Proxy</th><th>Command</th><th>Runs as</th><th>Servers</th><th>Line</th></tr></thead><tbody>${tab.external_checks.map(c=>`<tr><td><code>${esc(c.proxy)}</code> <small>${esc(c.proxy_type)}</small></td><td><code>${esc(c.command)}</code>${c.path_env?`<br><small>PATH ${esc(c.path_env)}</small>`:''}${c.chroot?`<br><small>inside chroot ${esc(c.chroot)}</small>`:''}</td><td>${who(c.runs_as)}</td><td>${esc(c.servers.map(v=>v.name).join(', ')||'None listed')}</td><td>${at(c.command_location)}</td></tr>`).join('')}</tbody></table></div>`:'';
 const lua=tab.lua_loads.length?`<div class="table-wrap"><table class="startup-haproxy-lua"><thead><tr><th>Keyword</th><th>File</th><th>Arguments</th><th>Line</th></tr></thead><tbody>${tab.lua_loads.map(l=>`<tr><td><code>${esc(l.keyword)}</code></td><td><code>${esc(l.resolved_path||l.relative_to_start_directory)}</code>${l.resolved_path?'':'<br><small>relative to the startup directory</small>'}</td><td>${argv(l.args)}</td><td>${at(l.location)}</td></tr>`).join('')}</tbody></table></div>`:'';
 const selection=tab.selection;
 const command=selection?`<section class="haproxy-selection wrap-anywhere">
  <h4>${selection.observed?'Merged service command':'Packaged command assumption'}</h4>
  <p>${argv(selection.argv)}</p>
  <p>${selection.user?'Service account · '+esc(selection.user)+(selection.group?' / '+esc(selection.group):''):''}</p>
  ${selection.dropins.length?'<p>Drop-ins · '+esc(selection.dropins.join(', '))+'</p>':''}
  <p>${esc(selection.config_files.join(' → '))}</p>
  <p class="help">${!selection.complete?'Selection is uncertain. Review the coverage gaps before relying on these files.': 'Selected files match the configuration reviewed below.'}${selection.check_only?' Check mode does not start programs or external checks.':''}</p>
 </section>`:'';
 return `${command}<h4>HAProxy programs (${esc(tab.program_count)} program section${tab.program_count===1?'':'s'} · ${esc(tab.external_check_count)} external check${tab.external_check_count===1?'':'s'} · ${esc(tab.lua_load_count)} Lua file${tab.lua_load_count===1?'':'s'})</h4><p class="help">In master-worker mode, the master starts programs and workers fork external checks. Lua files run under the starting account during parsing. Whether the programs exist is not observed. ${files} This list is ${tab.complete?(tab.evaluated_file_count>1?'complete for these files':'complete for this file'):`incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''}`} and is not a safety verdict.</p>${programs}${checks}${lua}${tab.gaps.length?`<details class="startup-haproxy-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupSquid(row){
 const states={not_reported:'Squid helper programs: not reported by this agent version. Update the agent and collect a new integrity inspection.',undecodable:'Squid helper programs: the file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.',not_followed:'squid follows this symlink when it reads its configuration, but the inventory does not, so its helper programs are not shown.',included_undecodable:'Squid include candidate: the file was not UTF-8 or contained NUL bytes, so an include in squid.conf that matches it is a blocking gap. Nothing was guessed.'};
 if(states[row.squid_state])return `<p class="help">${esc(states[row.squid_state])}</p>`;
 if(row.squid_state==='included_parsed')return `<p class="help startup-squid-included-row">Squid reads this file only when an include in /etc/squid/squid.conf, or in a file it includes, matches it. ${esc(row.squid_statements)} statement${row.squid_statements===1?'':'s'} from it ${row.squid_statements===1?'is':'are'} evaluated in the squid.conf helper view.</p>`;
 const tab=row.squid;if(!tab)return '';
 const kinds={url_rewrite:'URL rewriter (url_rewrite_program)',store_id:'Store-ID helper (store_id_program)',auth:'Authentication (auth_param program)',external_acl:'External ACL (external_acl_type)'};
 const codes={include_not_observed:'Included file not collected',include_no_match:'Include matched no file',runtime_macro:'Per-process macro not evaluated',unmodelled_helper_directive:'Helper directive outside this view',agent_value_inexact:'Redacted or shortened by the agent',statement_limit_reached:'Agent statement limit reached',line_too_long:'Line longer than squid reads at once',include_outside_collection:'Include outside /etc/squid or not an absolute path',include_pattern_unmodelled:'Include pattern not resolved from the inventory',include_collection_incomplete:'Startup inventory incomplete',include_behind_symlink:'Include goes through a symlink',include_matches_directory:'Include matches a directory',include_not_reported:'Included file not reported by this agent version',include_undecodable:'Included file not UTF-8 or contains NUL bytes',include_order_uncertain:'Include order depends on squid\'s locale',include_too_deep:'Includes nested more than 16 deep'};
 const lines=h=>h.lines.map(l=>`${l.directive} ${l.file&&l.file!=='/etc/squid/squid.conf'?`${l.file} `:''}line ${l.line}`).join(' · ');
 const detail=h=>[h.name&&h.kind!=='auth'?`name ${h.name}`:'',h.kind==='auth'?`scheme ${h.name}`:'',h.path_lookup?'found through PATH':'',h.options&&h.options.length?`options ${h.options.join(' ')}`:'',h.format&&h.format.length?`format ${h.format.join(' ')}`:'',h.arguments_dropped?`${h.arguments_dropped} argument${h.arguments_dropped===1?'':'s'} beyond squid's 64 dropped`:''].filter(Boolean);
 const where=g=>[g.file||'',g.line?`line ${g.line}`:'',g.directive||'',g.pattern||''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code.replace(/_/g,' '))}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const ra=tab.run_as||{};const included=tab.included_files||[];
 const account=`${ra.user?`user <code>${esc(ra.user)}</code> (cache_effective_user)`:'the compiled-in default user (not observed; <code>proxy</code> on Debian and Ubuntu packages)'}${ra.group?`, group <code>${esc(ra.group)}</code> (cache_effective_group)`:', with that user\'s primary group'}`;
 return `<h4>Squid helper programs (${esc(tab.helper_count)} helper${tab.helper_count===1?'':'s'})</h4><p class="help">When squid starts as root it runs these helpers as ${account}. ${included.length?`It reads ${esc(tab.included_file_count)} included file${tab.included_file_count===1?'':'s'} from /etc/squid, listed below.`:'No included file was read.'} Includes outside /etc/squid are not collected, and whether the programs exist is not observed. This list is ${tab.complete?'complete for this file and its includes':`incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''}`} and is not a safety verdict.</p>${tab.helpers.length?`<div class="table-wrap"><table class="startup-squid-helpers"><thead><tr><th>Kind</th><th>Program</th><th>argv</th><th>Lines</th></tr></thead><tbody>${tab.helpers.map(h=>`<tr><td>${esc(kinds[h.kind]||h.kind)}</td><td><code>${esc(h.executable)}</code>${detail(h).map(d=>`<br><small>${esc(d)}</small>`).join('')}</td><td><code>${esc(h.argv.map(a=>JSON.stringify(a)).join(' '))}</code></td><td>${esc(lines(h))}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No url_rewrite_program, store_id_program, auth_param program or external_acl_type helper was found in this file or its includes.</p>'}${included.length?`<details class="startup-squid-included"><summary>Included files (${esc(tab.included_file_count)})</summary><ul>${included.map(p=>`<li><code>${esc(p)}</code></li>`).join('')}</ul></details>`:''}${tab.gaps.length?`<details class="startup-squid-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupCollectd(row){
 const states={not_reported:'collectd items: not reported by this agent version. Update the agent and collect a new integrity inspection.',undecodable:'collectd items: the file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.',truncated:'collectd items: the item or value limit was reached, so this file is not evaluated.'};
 const own=states[row.collectd_state]?`<p class="help">${esc(states[row.collectd_state])}</p>`:row.collectd_state==='syntax_error'?'<p class="help">collectd items: collectd rejects this file (parse error), so nothing in it runs.</p>':'';
 const tab=row.collectd;if(!tab)return own;
 const codes={passwd_group_not_captured:'Exec accounts not looked up by this agent version',account_lookup_conflict:'Files report different account lookups',account_lookup_incomplete:'Account lookups not finished before the inventory deadline',account_name_unrepresentable:'Account name contains a colon or line break',path_unobserved:'Path not observed',listing_unobserved:'Directory listing not observed',file_invalid:'File not UTF-8 or contains NUL bytes',items_truncated:'Item or value limit reached',not_reported_by_agent:'Not reported by this agent version',include_path_unsupported:'Include path not supported',include_path_relative:'Relative Include path',include_glob_unsupported:'Include glob not supported',filter_unsupported:'Filter pattern not supported',plugin_dir_relocated:'PluginDir relocated',too_many_files:'File limit reached',too_many_programs:'Program limit reached'};
 const where=g=>[g.path||g.file||'',g.line?`line ${g.line}`:'',g.plugin_dir||'',g.pattern||''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code.replace(/_/g,' '))}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const kind=p=>p.kind==='notification_exec'?'NotificationExec: each notification':'Exec: started and restarted while not running';
 const account=p=>`<code>${esc(p.group===null?p.user:`${p.user}:${p.group===''?'(primary group)':p.group}`)}</code>${p.uid===null||p.uid===undefined?'':`<br><small>uid ${esc(p.uid)} · gid ${esc(p.effective_gid)}${p.effective_gid!==p.gid?` (primary ${esc(p.gid)})`:''}</small>`}${p.group_status==='unknown_group_ignored'?'<br><small>Group not found: runs with the primary group only</small>':''}${p.runs_with_root_group?'<br><strong class="startup-collectd-root-group">Keeps the root group (gid 0)</strong>':''}`;
 const refusals={root_user:'No: collectd refuses to run a program as root',unknown_user:'No: the user is not found, so collectd skips it'};
 const runs=p=>p.starts===true?'Yes':p.starts===false?(refusals[p.refused]||'No: the configuration is rejected'):'Not assessed: accounts were not looked up (collectd refuses root and unknown users)';
 const rejected=tab.config_accepted===false?'<div class="notice warning startup-collectd-rejected" role="note"><strong>collectd rejects or ignores this configuration</strong>, so it exits before any exec-plugin program starts.</div>':'';
 const loaded=tab.exec_plugin_loaded||tab.config_accepted===false?'':'<p class="help">The exec plugin is not loaded by this configuration, so no Exec or NotificationExec program runs from it.</p>';
 const selection={explicit:'Observed -C selects this configuration.',other:'Observed -C selects a different file. This is a configuration preview.',default:'No -C override observed. The packaged default depends on the build.',uncaptured:'Observed -C points outside captured configuration. This is a preview.',multiple:'Multiple configuration choices observed. Review each instance.',not_seen:'No collectd process observed at inspection.'};
 return `${own}<h4>collectd exec programs (${esc(tab.program_count)} configured)</h4><p class="help">${esc(selection[tab.selection]||'Running configuration unknown.')}</p><p class="help">${esc(tab.run_as)}. ${esc(tab.path_search_note)} when the program has no slash. Evaluated from ${esc(tab.files.length)} file${tab.files.length===1?'':'s'} starting at <code>${esc(tab.config_file)}</code>; ${esc(tab.dropped)} unrelated item${tab.dropped===1?' was':'s were'} withheld by the agent${tab.redacted?' and some arguments were redacted':''}. ${tab.root_group_programs?`${esc(tab.root_group_programs)} program${tab.root_group_programs===1?' keeps':'s keep'} the root group. `:''}Other plugins' configuration is not assessed. This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''} and is not a safety verdict.</p>${rejected}${loaded}${tab.programs.length?`<div class="table-wrap"><table class="startup-collectd-programs"><thead><tr><th>Kind</th><th>Program and argv</th><th>Account</th><th>Starts</th><th>Source</th></tr></thead><tbody>${tab.programs.map(p=>`<tr><td>${esc(kind(p))}</td><td><code>${esc(p.executable)}</code><br><small>argv ${esc(p.argv.map(a=>JSON.stringify(a)).join(' '))}${p.path_search?' · searched on PATH':''}</small></td><td>${account(p)}</td><td>${esc(runs(p))}</td><td><code>${esc(p.file)}:${esc(p.line)}</code></td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No Exec or NotificationExec program is configured in the evaluated files.</p>'}${tab.gaps.length?`<details class="startup-collectd-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupPostgresql(row){
 if(row.postgresql_state==='not_reported')return '<p class="help">PostgreSQL statements: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 if(row.postgresql_state==='unparsed')return '<p class="help">PostgreSQL statements: the file was not UTF-8 or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.</p>';
 if(row.postgresql_state!=='parsed')return '';
 const tab=row.postgresql;
 if(!tab)return `<p class="help">PostgreSQL statements: ${esc(row.postgresql_statements)} kept. Only include directives and the archive, recovery, passphrase, library and related settings are kept; other values are dropped. Commands are evaluated from each cluster's postgresql.conf.</p>`;
 const codes={rpm_unit_not_observed:'PostgreSQL service configuration not observed',auto_conf_not_observed:'postgresql.auto.conf (ALTER SYSTEM) not observed',statements_truncated:'Statement or value limit reached',file_unknown:'Included file not observed',file_not_regular:'Included path is not a regular file',file_text_missing:'Included file not observed',directory_not_observed:'Include directory not observed',data_directory_unknown:'Data directory unknown',data_directory_relative:'Data directory is relative',data_directory_empty:'Data directory is empty',file_limit_reached:'File limit reached',file_too_large:'File over limit',file_contains_nul:'NUL byte',file_not_utf8:'Not UTF-8',directory_entry_invalid:'Invalid directory entry',directory_entry_kind_unknown:'Directory entry kind unknown',relative_path_without_directory:'Relative path without a data directory',gap_limit_reached:'Gap limit reached'};
 const errors={syntax_error:'PostgreSQL rejects this line',could_not_open_file:'Included file cannot be opened',could_not_open_directory:'Include directory cannot be opened',could_not_stat_file:'Included file cannot be examined',invalid_value:'Invalid value',maximum_nesting_depth_exceeded:'Include nesting too deep',configuration_file_recursion:'File includes itself',empty_configuration_file_name:'Empty include file name',empty_configuration_directory_name:'Empty include directory name'};
 const blockers={configuration_file_contains_errors:'the configuration contains errors, so the server does not start',archive_mode_requires_wal_level_above_minimal:'archive_mode needs wal_level above minimal, so the server does not start'};
 const reasons={archive_mode_off:'archive_mode is off',archive_library_also_set:'archive_library is also set (the archiver fails)',archive_command_also_set:'archive_command is also set (the archiver fails)',ssl_off:'ssl is off',invalid_list_syntax_nothing_loaded:'Invalid list: nothing loaded',...blockers};
 const when={each_completed_wal_segment:'Each completed WAL segment',archive_recovery_or_standby:'Archive recovery or standby',end_of_archive_recovery:'End of archive recovery',standby_restartpoint:'Standby restartpoint',server_start_when_ssl_key_has_passphrase:'Server start (passphrase-protected SSL key)',archiver_start:'Archiver start',postmaster_start:'Server start',each_session_start:'Each new session'};
 const src=c=>c.file?`${c.file}:${c.line}`:'Default';
 const state=c=>c.active?'Yes':`No: ${reasons[c.inactive_reason]||c.placeholder_error||c.inactive_reason||'not active'}`;
 const where=g=>[g.path||'',g.setting||''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}</li>`;
 const errorItem=e=>`<li>${esc(errors[e.reason]||e.reason)}${e.file||e.path?` <small><code>${esc([e.file?`${e.file}${e.line?':'+e.line:''}`:'',e.path||'',e.setting||''].filter(Boolean).join(' · '))}</code></small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const start=tab.server_starts===false?`<div class="notice warning startup-postgresql-refused" role="note"><strong>The server would not start:</strong> ${esc(blockers[tab.start_blocker]||tab.start_blocker)}. Nothing below runs until it is fixed.</div>`:'';
 const unverified=tab.gaps.some(g=>g.code==='rpm_unit_not_observed');
 const selection=unverified?'<div class="notice warning startup-postgresql-selection" role="note"><strong>Data directory unverified.</strong> These settings apply only if the PostgreSQL service uses this configuration. Check the service unit and its overrides for <code>PGDATA</code> or <code>-D</code>.</div>':'';
 return `${selection}<h4>PostgreSQL commands and libraries (${esc(tab.commands.length)} command${tab.commands.length===1?'':'s'} · ${esc(tab.libraries.length)} librar${tab.libraries.length===1?'y':'ies'})</h4><p class="help">The server runs each command through <code>/bin/sh -c</code> after replacing its <code>%</code> placeholders, and loads each library, as the ${esc(tab.run_as)}. Evaluated from ${esc(tab.files.length)} file${tab.files.length===1?'':'s'} starting at <code>${esc(tab.config_file)}</code>${tab.data_directory?`; data directory <code>${esc(tab.data_directory)}</code>`:''}.${tab.redacted?' Credential-like text in commands is redacted.':''} The running server's values, recovery and standby signal files and the commands themselves are not assessed. This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''} and is not a safety verdict.</p>${start}${tab.commands.length?`<div class="table-wrap"><table class="startup-postgresql-commands"><thead><tr><th>Setting</th><th>Command</th><th>Runs</th><th>Active</th><th>Source</th></tr></thead><tbody>${tab.commands.map(c=>`<tr><td><code>${esc(c.setting)}</code></td><td><code>${esc(c.command)}</code></td><td>${esc(when[c.when]||c.when)}${c.conditions.length?`<br><small>${esc(c.conditions.join(' · '))}</small>`:''}</td><td>${esc(state(c))}</td><td><code>${esc(src(c))}</code></td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No commands are configured in the observed files.</p>'}${tab.libraries.length?`<div class="table-wrap"><table class="startup-postgresql-libraries"><thead><tr><th>Setting</th><th>Library</th><th>Loaded</th><th>Active</th><th>Source</th></tr></thead><tbody>${tab.libraries.map(l=>`<tr><td><code>${esc(l.setting)}</code></td><td><code>${esc(l.library===null?l.raw_value:l.library)}</code></td><td>${esc(when[l.when]||l.when)}</td><td>${esc(state(l))}</td><td><code>${esc(src(l))}</code></td></tr>`).join('')}</tbody></table></div>${tab.dynamic_library_path?`<p class="help">Libraries named without a path are looked up in <code>${esc(tab.dynamic_library_path)}</code>.</p>`:''}`:''}${tab.errors.length?`<details class="startup-postgresql-errors"><summary>Configuration errors (${esc(tab.errors.length)})</summary><ul>${tab.errors.map(errorItem).join('')}</ul></details>`:''}${tab.gaps.length?`<details class="startup-postgresql-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupDovecot(row){
 if(row.dovecot_state==='not_reported')return '<p class="help">Dovecot statements: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 if(row.dovecot_state==='unparsed')return '<p class="help">Dovecot statements: the file was over 1 MiB or contained NUL bytes, so nothing from it is evaluated. Nothing was guessed.</p>';
 if(row.dovecot_state!=='parsed')return '';
 const tab=row.dovecot;
 if(!tab)return `<p class="help">Dovecot statements: ${esc(row.dovecot_statements)} parsed. Only section headers, include patterns and service settings are kept; other values are dropped. Services are evaluated from /etc/dovecot/dovecot.conf.</p>`;
 const codes={passwd_group_not_captured:'Accounts not captured',unobserved_glob:'Include pattern not observed',unobserved_file:'Included file not observed',include_not_found:'Include matches nothing (Dovecot refuses to start)',statements_truncated:'Statement limit reached',parse_error:'Dovecot rejects this line',unterminated_section:'Section not closed',service_in_filter:'Service inside a filter section',service_missing_name:'Service without a name',file_value_not_assessed:'Value read from a file, not assessed',nul_byte:'NUL byte',input_over_limit:'Input over limit',service_user_not_applied:'Service user not applied before exec',post_exec_account_unverified:'Later privilege drop not verified',script_login_account_not_traced:'script-login account switch not traced',wrapper_without_program:'Wrapper names no program',relative_wrapper_program:'Wrapper program path is relative',missing_executable:'Empty executable',unrecognized_number:'Unrecognized number'};
 const where=g=>[g.path||g.glob||'',g.source?`${g.source}${g.line?':'+g.line:''}`:'',g.service?'service '+g.service:'',g.key||''].filter(Boolean).join(' · ');
 const gapItem=g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(codes[g.code]||g.code)}${where(g)?` <small><code>${esc(where(g))}</code></small>`:''}${g.detail?` <small>${esc(g.detail)}</small>`:''}</li>`;
 const blocking=tab.gaps.filter(g=>g.blocking).length;
 const account=s=>s.drop_priv_before_exec?`${s.exec_account} (dropped before exec)`:`root${s.expected_drop_account?`, expected to drop to ${s.expected_drop_account} (not verified)`:''}`;
 const intro=tab.config_accepted===false?'<div class="notice warning startup-dovecot-refused" role="note"><strong>Not evaluated.</strong> The configuration could not be followed to the end, because of the first blocking gap below. No services are shown and nothing was guessed.</div>':'';
 return `<h4>Dovecot service programs (${esc(tab.services.length)} non-default · ${esc(tab.root_exec.length)} exec'd as root)</h4><p class="help">The root master process execs each service's executable at start (process_min_avail above zero) or on the first connection. A program that is not dropped before exec (drop_priv_before_exec) starts as root even when the service sets a user. Evaluated from ${esc(tab.files.length)} file${tab.files.length===1?'':'s'}; protocols: ${esc(tab.protocols.join(' ')||'none')}. This list is incomplete${blocking?` (${esc(blocking)} blocking gap${blocking===1?'':'s'})`:''} and is not a safety verdict.</p>${intro}${tab.services.length?`<div class="table-wrap"><table class="startup-dovecot-services"><thead><tr><th>Service</th><th>Executable</th><th>Starts as</th><th>Starts</th><th>Source</th></tr></thead><tbody>${tab.services.map(s=>`<tr><td><code>${esc(s.service)}</code>${s.builtin?'':'<br><small>Not a built-in service</small>'}</td><td><code>${esc(s.argv.join(' '))}</code>${s.wrapper?`<br><small>${esc(s.wrapper)} wrapper</small>`:''}</td><td>${esc(account(s))}</td><td>${esc(s.starts==='master_start'?'At master start':'On first connection')}${s.enabled?'':`<br><small>Protocol ${esc(s.protocol)} not enabled</small>`}</td><td><code>${esc(s.source)}:${esc(s.line)}</code></td></tr>`).join('')}</tbody></table></div>`:tab.config_accepted===false?'':'<p class="help">No service executable differs from the package default.</p>'}${tab.gaps.length?`<details class="startup-dovecot-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

function startupAutofs(row){
 if(row.autofs_state==='not_reported')return '<p class="help">autofs master-map entries: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 if(row.autofs_state==='over_limit'||row.autofs_state==='binary')return `<h4>autofs master-map entries</h4><p class="help">The master map was ${row.autofs_state==='binary'?'binary (NUL bytes)':'over the 64 KiB limit'}, so no maps are shown. Nothing was guessed.</p>`;
 const tab=row.autofs;if(!tab)return '';
 const labels={program:'Program map',file:'Text map',hosts:'Built-in hosts map',remote:'Remote map',refused:'Refused (not executable)',not_found:'Not found',unknown:'Unknown',invalid:'Malformed'};
 const blocking=tab.gaps.filter(g=>g.blocking);
 const gapItem=g=>`<li>${esc(g.detail)}${g.path?` <code>${esc(g.path)}</code>`:''}${g.mount_point?` <small>(${esc(g.mount_point)})</small>`:''}</li>`;
 const sel=tab.selection,sourceLabels={reported:'reduced lines reported',absent:'absent',not_in_scope:'not in this inventory',not_reported:'not reported by this agent version',not_followed:'symlink, not followed',over_limit:'over the agent limit',binary:'binary (NUL bytes)',not_utf8:'not UTF-8'};
 const selection=sel?`<p class="help startup-autofs-selection">${!sel.complete?'Master map selection: <strong>undetermined</strong>. The entries below are from <code>/etc/auto.master</code>, the assumed default; automount may read a different master map.':sel.reads_auto_master?`Master map: <code>${esc(sel.effective_name)}</code> (${sel.source==='default'?'the default; neither file sets one':'set in '+esc(sel.source)}), so the entries below are effective.`:`Master map: <code>${esc(sel.effective_name)}</code> (set in ${esc(sel.source)}). That map is not captured, so <code>/etc/auto.master</code> is not read and no entries are listed.`} Sources: ${sel.sources.map(x=>`<code>${esc(x.path)}</code> ${esc(sourceLabels[x.state]||x.state)}`).join('; ')}.</p>`:'';
 const nss=tab.nsswitch;
 const order=nss?.sources?.length?esc(nss.sources.join(' → '))+(nss.state==='default'?' (default)':''):
  'Unconfirmed · '+esc((nss?.state||'not_reported').replaceAll('_',' '));
 const lookup='<p class="help startup-autofs-sources">Automount lookup order · '+order+'</p>';
 return `<h4>autofs master-map entries (${esc(tab.entries.length)} · ${esc(tab.programs.length)} confirmed program map${tab.programs.length===1?'':'s'})</h4>${selection}${lookup}<p class="help">automount runs a program map as root on every key lookup under its mount point, with argv [program, key]. The agent never looks up the map paths named here, because that lookup could itself mount a map or run a program, so which maps are programs stays unknown. This list is incomplete${blocking.length?` (${esc(blocking.length)} blocking gap${blocking.length===1?'':'s'})`:''} and is not a safety verdict.</p>${tab.entries.length?`<div class="table-wrap"><table class="startup-autofs-maps"><thead><tr><th>Mount point</th><th>Map</th><th>Resolved as</th><th>Runs as</th></tr></thead><tbody>${tab.entries.map(e=>`<tr><td><code>${esc(e.mount_point??'')}</code></td><td><code>${esc([e.type,e.format].filter(Boolean).join(',')+(e.type||e.format?':':'')+(e.map??''))}</code></td><td>${esc(labels[e.resolved]||e.resolved||'Unknown')}${e.path?`<br><small><code>${esc(e.path)}</code></small>`:''}</td><td>${e.resolved==='program'?'root':'—'}</td></tr>`).join('')}</tbody></table></div>`:sel&&sel.complete&&!sel.reads_auto_master?'':'<p class="help">No master map entries were found.</p>'}${startupAutofsProvenance(tab.provenance)}${tab.gaps.length?`<details class="startup-autofs-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${tab.gaps.map(gapItem).join('')}</ul></details>`:''}`;
}

// Package provenance of the LVM cascade files and the settings they name, from the agent's dpkg-query or RPM evidence (#1599).
// The class comes from the target's own package database, so it never authenticates a default and says nothing about safety.
const STARTUP_LVM_PROVENANCE_STATE={not_reported:'Package provenance: not reported. This agent did not report dpkg or RPM evidence for LVM configuration files.',query_failed:'Package provenance: not collected, because dpkg-query failed on the host.',too_many_files:'Package provenance: not collected, because more than 66 LVM configuration files were found.'};
const rpmBasis={no_owning_package:'RPM reports no package that owns this path.',package_db_digest_differs:'The file digest differs from the local RPM database.',package_db_digest_match:'The digest matches the local RPM database. This does not authenticate the vendor artifact.'};
const STARTUP_LVM_FILE_ROLE={main:'lvm.conf',local:'lvmlocal.conf',host_tag:'Host-tag file'};
function startupLvmSettingOrigin(origin){
 if(!origin)return '';
 if(origin.file_provenance==='not_configured')return '';
 return `<br><small>${esc(STARTUP_PROVENANCE[origin.file_provenance]||'Unknown')}${origin.file_basis==='no_provenance_record'?' (the file has no provenance record)':''}</small>`;
}
function startupLvmProvenance(record){
 if(!record)return '';
 const gaps=[...new Map((record.gaps||[]).map(gap=>[gap.code+'\u0000'+gap.detail+'\u0000'+(gap.path||''),gap])).values()];
 const gapList=gaps.length?`<details class="startup-lvm-provenance-gaps"><summary>Provenance gaps (${esc(gaps.length)})</summary><ul>${gaps.map(gap=>`<li>${esc(gap.detail)}${gap.path?` <code>${esc(gap.path)}</code>`:''}</li>`).join('')}</ul></details>`:'';
 if(record.state!=='evaluated')return `<section class="startup-lvm-provenance"><h4>Package provenance of the LVM files</h4><p class="help">${esc(record.backend==='rpm'&&record.state==='query_failed'?'The RPM query failed on the host.':STARTUP_LVM_PROVENANCE_STATE[record.state]||'Package provenance: not collected.')} The program settings above are evaluated either way.</p>${gapList}</section>`;
 const strength={none:'none',unauthenticated:'unauthenticated package database',authenticated:'authenticated vendor artifact'};
 const files=Object.entries(record.records||{}).sort(([a],[b])=>a<b?-1:a>b?1:0);
 const table=files.length?`<div class="table-wrap"><table class="startup-lvm-provenance-files"><thead><tr><th>File</th><th>Role</th><th>Provenance</th><th>Basis</th></tr></thead><tbody>${files.map(([path,r])=>`<tr><td><code>${esc(path)}</code></td><td>${esc(STARTUP_LVM_FILE_ROLE[r.lvm_file]||r.lvm_file||'—')}</td><td>${esc(STARTUP_PROVENANCE[r.provenance]||'Unknown')}</td><td>${esc((record.backend==='rpm'&&rpmBasis[r.basis])||STARTUP_PROVENANCE_BASIS[r.basis]||'No basis was recorded.')} <small>Verification: ${esc(strength[r.verification]||r.verification||'none')}.</small></td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No LVM configuration file was classified.</p>';
 const review=record.review||[];
 const reviewList=review.length?`<div class="notice warning startup-lvm-review" role="note"><strong>Review ${esc(review.length)} setting${review.length===1?'':'s'} named in a file that is not a verified package default:</strong> ${review.map(name=>`<code>${esc(name)}</code>`).join(', ')}. These programs and libraries run as root.</div>`:'<p class="help startup-lvm-review-none">No program or library setting is named in a custom, modified, unverified or unknown file.</p>';
 return `<section class="startup-lvm-provenance"><h4>Package provenance of the LVM files (${esc(files.length)})</h4><p class="help">${record.complete?'Every file that names a setting was classified.':'The package evidence for the LVM files is incomplete, so a file or setting may be missing from this list.'} This describes where each file came from, not whether its settings are safe, and it never authorizes a response.</p>${table}${reviewList}${gapList}</section>`;
}
function startupLvm(row){
 const states={not_reported:'LVM program settings: not reported by this agent version. Update the agent and collect a new integrity inspection.',not_followed:'LVM follows this symlink when it reads its configuration, but the inventory does not, so its settings are not evaluated.'};
 const note=states[row.lvm_state]?`<p class="help">${esc(states[row.lvm_state])}</p>`:'';
 const tab=row.lvm;if(!tab)return note;
 const origins=new Map(((tab.provenance&&tab.provenance.settings)||[]).map(o=>[o.setting,o]));
 const reasons={unterminated_string:'an unterminated string',expected_value:'a missing value',unexpected_token:'an unexpected token',empty_section_identifier:'an empty section name',nesting_limit:'sections nested too deeply'};
 const rejected=tab.files.filter(f=>f.parse_error).map(f=>`<div class="notice warning startup-lvm-rejected" role="note"><strong>LVM rejects <code>${esc(f.path)}</code></strong> at line ${esc(f.parse_error.line)} because of ${esc(reasons[f.parse_error.reason]||f.parse_error.reason)}. Every LVM command then fails, so none of these programs run until it is fixed.</div>`).join('');
 const value=s=>s.kind==='library'?s.library:(s.value===''?'(disabled)':s.value);
 const reference=Array.isArray(tab.source_versions)?tab.source_versions.join(', '):'';
 const source=s=>s.source==='build_default'?'Reference default':s.source;
 const mode={internal_lvm_command:'Runs inside dmeventd as an lvm command, with vg/lv appended',external_program:'execvp() of the whole value, with vg/lv as its argument',invalid_monitoring_fails:'Not lvm or an absolute path, so monitoring registration fails',argv_no_shell:'lvmlockctl reads it back through lvm config and runs it without a shell',not_run_no_usable_command:'lvmlockctl finds no usable command, runs nothing and only logs that the VG must be deactivated',not_run_argument_limit_kill_fails:'More than 32 arguments, so lvmlockctl runs nothing and the kill fails'};
 const notRun={empty_value:'the value is empty',not_a_single_string:'lvm config does not print a single string',leading_space:'it starts with a space',not_an_absolute_path:'it is not an absolute path'};
 const killed=s=>s.kind!=='command'?'':(s.argv?`<br><small>argv <code>${esc(JSON.stringify(s.argv))}</code>${s.vg_name_appended===false?' · the VG name is not passed':''}</small>`:'')+(s.not_run_reason?`<br><small>Not run: ${esc(notRun[s.not_run_reason]||s.not_run_reason)}</small>`:'')+(s.read_truncated?`<br><small>lvmlockctl reads only ${s.read_truncated==='value_over_256_characters'?'the first 256 characters':'up to the first quote or newline'}</small>`:'')+(s.mode==='argv_no_shell'?'<br><small>Exit 0 drops the VG\'s locks; a failure leaves them held</small>':'')+(s.invoked_by&&Array.isArray(s.invoked_by.argv)?`<br><small class="startup-lvm-invoker">Run by the sanlock daemon as <code>${esc(s.invoked_by.argv.join(' '))}</code> when a sanlock VG's lease cannot be renewed (dlm VGs register no kill path), or by an administrator${Array.isArray(s.read_by_argv)?`; it reads the setting with <code>${esc(s.read_by_argv.join(' '))}</code>`:''}${s.run_as_verified===false?'. The account sanlock runs it as is not verified':''}</small>`:'');
 const when=s=>s.when.replace(/_/g,' ')+(s.mode?` · ${mode[s.mode]||s.mode}`:'')+(s.path_resolution==='dlopen_search'?' · dlopen() library search path':'');
 const gaps=tab.gaps.map(g=>`<li>${g.blocking?'<strong>Blocking:</strong> ':''}${esc(g.reason.replace(/_/g,' '))}${g.path?` <small><code>${esc(g.path)}</code></small>`:''}${g.setting?` <small><code>${esc(g.setting)}</code></small>`:''}${g.tag?` <small>tag <code>${esc(g.tag)}</code></small>`:''}${g.line?` <small>line ${esc(g.line)}</small>`:''}</li>`).join('');
 const changed=tab.settings.filter(s=>s.changed_from_default).length;
 return `${note}<h4>LVM programs and libraries (${esc(tab.settings.length)} settings · ${esc(changed)} differ from reference defaults)</h4><p class="help startup-lvm-reference">${reference?'Reference defaults come from '+esc(reference)+'.':'The reference build is unknown.'} The installed version may use different paths or omit settings.</p><p class="help">LVM commands, lvmlockctl and dmeventd can run these as root. Explicit values come from the merged lvm.conf, lvmlocal.conf and host-tag lvm_&lt;tag&gt;.conf cascade${tab.tags.length?` with host tags ${esc(tab.tags.map(t=>t.tag).join(', '))}`:''}. Whether the programs exist, and which volumes are thin, cache, VDO or monitored, are not observed. ${tab.complete?'This list is complete for the evaluated files':'This list is incomplete'} and is not a safety verdict.</p>${rejected}<div class="table-wrap"><table class="startup-lvm-settings"><thead><tr><th>Setting</th><th>Program or library</th><th>When</th><th>Source</th></tr></thead><tbody>${tab.settings.map(s=>`<tr${s.changed_from_default?' class="changed"':''}><td><code>${esc(s.setting)}</code></td><td><code>${esc(value(s))}</code></td><td>${esc(when(s))}${killed(s)}${s.runs_only_if_config_loads?'<br><small>Runs only once the configuration loads</small>':''}</td><td>${s.source==='build_default'?esc(source(s)):`<code>${esc(source(s))}</code>`}${startupLvmSettingOrigin(origins.get(s.setting))}</td></tr>`).join('')}</tbody></table></div>${tab.gaps.length?`<details class="startup-lvm-gaps"><summary>Coverage gaps (${esc(tab.gaps.length)})</summary><ul>${gaps}</ul></details>`:''}${startupLvmProvenance(tab.provenance)}`;
}

function startupClamav(row){
 if(row.freshclam_script){
  const item=row.freshclam_script;
  const labels={candidate:'Name and execute bits match default run-parts rules',no_execute_bit:'No execute bit set',name_excluded:'Name excluded by default run-parts rules',unknown_target:'Link target not assessed'};
  const call=item.directives.length?'Direct run-parts reference to this directory in '+item.directives.join(', '):'No direct run-parts reference observed for this directory';
  return `<h4>FreshClam script</h4><p class="help freshclam-script">${esc(labels[item.selection])}. ${esc(call)}. Actual execution depends on the active configuration, access and mount permissions.</p>`;
 }

 const states={not_reported:'ClamAV event commands: not reported by this agent version. Update the agent and collect a new integrity inspection.',not_followed:'clamd and freshclam follow this symlink when they open their configuration, but the inventory does not, so its commands are not shown.'};
 if(states[row.clamav_state])return `<p class="help">${esc(states[row.clamav_state])}</p>`;
 const tab=row.clamav;if(!tab)return '';
 const unit=tab.unit;
 const state=[unit,tab.once_unit].filter(Boolean).map(unit=>
  `<p class="help startup-clamav-unit"><code>${esc(unit.name)}</code> · ${unit.load?esc(unit.load)+' · ':''}${esc(unit.active)} · ${esc(unit.enabled)} · Start account ${esc(unit.account??'unknown')}</p>`
 ).join('')+(tab.once_unit?'<p class="help">The one-shot updater may run on a timer. Service state alone cannot establish the update schedule or which service ran a hook.</p>':'');
 const name=tab.tool==='clamd'?(tab.instance!==null&&tab.instance!==undefined?`clamd@${tab.instance}`:'clamd'):'freshclam';
 if(!tab.parsed)return `<h4>${esc(name)} event commands</h4>${state}<p class="help">The file contained NUL bytes or was over 1 MiB, so no commands are shown. Nothing was guessed.</p>`;
 const reasons={example_config:'an Example line',missing_argument:'an option without a value',missing_closing_quote:'a value with no closing quote',empty_argument:'an empty quoted value',unknown_option:'an unknown option',incorrect_argument_format:'a value in the wrong format',parser_crash:'a value of only # characters, which crashes the parser'};
 const trigger={virus_found:'Every detection',database_updated:'After a database update',update_failed:'After a failed update',newer_clamav_announced:'When a newer ClamAV is announced'};
 const account=item=>item.account.name===null?'Start account unknown':item.account.source==='User'?`${item.account.name} (User, line ${item.account.line}; primary group only)`:item.account.source==='DatabaseOwner'?`${item.account.name} (DatabaseOwner, line ${item.account.line})`:item.account.source==='DatabaseOwner_default'?`${item.account.name} (DatabaseOwner default)`:item.account.name;
 const runs=item=>!tab.accepted?'Never: the file is rejected':item.command_source==='depends_on_daemon_mode'?'Depends on daemon mode: in daemon mode freshclam runs the OnUpdateExecute text instead, and nothing if that is unset':item.exit_status_outside_daemon!==null&&item.exit_status_outside_daemon!==undefined?`In daemon mode only; otherwise freshclam exits with status ${item.exit_status_outside_daemon} instead`:item.runs?(item.waits?'Yes, through /bin/sh; clamd waits, and every scan waits with it':'Yes, through /bin/sh'):'No';
 const details=item=>[item.substitutions&&item.substitutions['%v']==='detected_signature_name_unescaped'?'%v becomes the detected signature name, unescaped':'',item.substitutions&&item.substitutions['%f']?'%f becomes a fixed message; the file name is in CLAM_VIRUSEVENT_FILENAME':'',item.substitutions&&item.substitutions['%v']==='first_removed'?'The first %v is removed':'',item.redacted?'Credentials redacted':'',item.truncated?'Truncated':''].filter(Boolean).join(' · ');
 const rejected=tab.accepted?'':`<div class="notice warning startup-clamav-rejected" role="note"><strong>${esc(name)} rejects this file</strong> at line ${esc(tab.error.line)} because of ${esc(reasons[tab.error.reason]||tab.error.reason)}, so it loads no configuration and runs none of these commands.</div>`;
 const notes=[tab.daemon_line?`Line ${tab.daemon_line} sets daemon in the file, which the contract does not model`:'',!unit&&tab.instance!==null&&tab.instance!==undefined?`The clamd@${tab.instance} service loads this file; whether that instance is enabled or running is not observed`:'',unit?'Unit settings do not establish which file the daemon used':'Accounts assume the daemon starts as root, as the packaged units do','Command-line options and --config-file are not observed'].filter(Boolean).join(' · ');
 return `<h4>${esc(name)} event commands (${esc(tab.commands.length)})</h4>${state}<p class="help">${tab.tool==='clamd'?'clamd runs VirusEvent through /bin/sh as the account below.':'freshclam runs these commands through system() as the account below.'} What the commands do is not evaluated.</p>${rejected}${tab.commands.length?`<div class="table-wrap"><table class="startup-clamav-commands"><thead><tr><th>Line</th><th>Option</th><th>When</th><th>Command</th><th>Account</th><th>Runs</th></tr></thead><tbody>${tab.commands.map(item=>`<tr><td>${esc(item.line)}</td><td><code>${esc(item.directive)}</code></td><td>${esc(trigger[item.trigger]||item.trigger)}</td><td><code>${esc(item.command)}</code>${details(item)?`<br><small>${esc(details(item))}</small>`:''}</td><td>${esc(account(item))}</td><td>${esc(runs(item))}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No event commands in this file.</p>'}<p class="help">${esc(notes)}</p>`;
}

function startupKdump(row){
 if(row.kdump_state==='not_reported')return '<p class="help">kdump hooks: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 const tab=row.kdump;if(!tab)return '';
 if(!tab.parsed)return '<h4>kdump crash-capture hooks</h4><p class="help">The file was over 64 KiB, had 2048 or more lines, was not UTF-8 or contained NUL bytes, so no hooks are shown. Nothing was guessed.</p>';
 const reason={unknown_option:'Unknown option',deprecated_option:'Deprecated option',empty_value:'Empty value',duplicate_option:'Repeated option',multiple_targets:'Second dump target',multiple_mount_targets:'More than one --mount'};
 if(!tab.starts)return `<h4>kdump crash-capture hooks</h4><div class="notice warning startup-kdump-refused" role="note"><strong>kdumpctl refuses this configuration</strong>, so no capture kernel is loaded and no hook runs after a crash.<ul>${tab.refusals.map(item=>`<li>Line ${esc(item.line)}: <code>${esc(item.option)}</code> · ${esc(reason[item.code]||item.code)}</li>`).join('')}</ul>${tab.truncated?'<p class="help">Refusal limit reached; later refusals omitted.</p>':''}</div>`;
 const stage={pre:'Before the dump',dump:'Dump',post:'After the dump',emergency:'Only if capture fails'};
 const failure={skip_dump_and_run_final_action:'Skips the dump and runs the final action',dump_failed:'Dump fails',warn:'Logged only'};
 const note={value_has_whitespace:'Runs as one word: a path containing whitespace, with no arguments, so the call fails',relative_path:'Looked up through PATH in the capture environment',pre_failure_skips_dump:'',args_rewritten_at_capture:'The capture script rewrites -F and appends --num-threads',runs_on_capture_failure:'',unresolved:'Whether it runs is not known'};
 const fromDir=item=>/\.d$/.test(item.source);
 const details=item=>[item.line===null&&!fromDir(item)?'kdump default (not set in this file)':'',fromDir(item)?'Entry in '+item.source:'',...item.observations.map(name=>note[name]),item.redacted?'Credentials redacted':'',item.program_truncated?'Truncated':''].filter(Boolean).join(' · ');
 const run=row.kdump_run,hooks=run?run.sequence:tab.hooks;
 const notes=[tab.extra_bins?tab.extra_bins+' extra_bins programs are installed in the capture image but not run by kdump itself':'',run?'':'Programs in /etc/kdump/pre.d, post.d and emergency.d are not evaluated, so they are missing from this sequence'].filter(Boolean).join(' · ');
 const skip={hidden:'Hidden name, not matched by the glob',not_executable:'No execute bit, not installed',not_regular:'Not a regular file, so it cannot run',unresolvable:'Dangling symlink, not installed',symlink_not_followed:'Symlink target not observed',unresolved:'Metadata missing'};
 const dirState={listed:'',absent:'absent or empty',not_directory:'not a directory, so nothing runs',not_observed:'not observed'};
 const gapText={directory_not_in_scope:'This agent version does not hash /etc/kdump, so the hook directories are not observed. Update the agent and collect a new integrity inspection.',directory_symlink_not_followed:'The directory is a symlink that was not followed, so its entries are not observed.',inventory_incomplete:'The startup inventory was not completely collected, so this directory may hold entries that were not observed.',symlink_not_followed:'A symlinked entry runs only if its target is executable, and the target was not observed.'};
 const dirs=run?`<ul class="startup-kdump-dirs">${Object.values(run.directories).map(d=>{const others=d.entries.filter(e=>e.runs===false);return `<li><code>${esc(d.path)}</code>: ${d.state==='listed'?(d.entries.length?esc(d.entries.filter(e=>e.runs===true).length)+' run, '+(d.entries.some(e=>e.runs===null)?esc(d.entries.filter(e=>e.runs===null).length)+' not known, ':'')+esc(others.length)+' skipped':'absent or empty'):esc(dirState[d.state]||d.state)}${others.length?`<ul>${others.map(e=>`<li><code>${esc(e.name)}</code> · ${esc(skip[e.reason]||e.reason)}</li>`).join('')}</ul>`:''}</li>`}).join('')}</ul>${run.gaps.length?`<div class="notice warning startup-kdump-gaps" role="note"><strong>Hook directories are not fully observed</strong>, so this sequence may be missing programs.<ul>${run.gaps.map(g=>`<li>${g.path?`<code>${esc(g.path)}</code> · `:''}${esc(gapText[g.code]||g.detail||g.code)}</li>`).join('')}</ul></div>`:''}`:'';
 return `<h4>kdump crash-capture hooks (${esc(hooks.length)})</h4><p class="help">In this order, as root in the crash-capture environment after a kernel crash. Other kdumpctl checks are not evaluated, so the capture kernel may still fail to load.</p><div class="table-wrap"><table class="startup-kdump-hooks"><thead><tr><th>Line</th><th>When</th><th>Option</th><th>Program and arguments</th><th>On failure</th></tr></thead><tbody>${hooks.map(item=>`<tr><td>${item.line===null?'—':esc(item.line)}</td><td>${esc(stage[item.stage])}</td><td><code>${esc(item.source)}</code></td><td><code>${esc([item.program,...item.args].join(' '))}</code>${details(item)?`<br><small>${esc(details(item))}</small>`:''}</td><td>${esc(failure[item.on_failure])}</td></tr>`).join('')}</tbody></table></div>${dirs}${notes?`<p class="help">${esc(notes)}</p>`:''}`;
}

// Package provenance of a parsed request-key file from the agent's dpkg-query evidence (#1632 increment 7).
// The class comes from the target's own package database, so it never authenticates a default and says nothing about safety.
const STARTUP_PROVENANCE={custom:'Custom: no installed package owns this file',modified:'Modified: differs from the packaged file',unverifiable:'Package-owned, not verified',unknown:'Unknown',verified_default:'Verified package default'};
const STARTUP_PROVENANCE_BASIS={no_owning_package:'dpkg reports no package that owns this path.',package_db_digest_differs:'Its md5 differs from the conffile digest in the target\'s own package database.',package_db_digest_match:'Its md5 matches the conffile digest in the target\'s own package database. That database is not authenticated, so the file is not verified as the vendor default.',package_owned:'A package owns this path, but no recorded digest was compared.',generator_output:'A generator writes this file, so no packaged default exists.',insufficient_evidence:'The package evidence was incomplete or inconsistent, so no class was assigned.',authenticated_artifact_match:'Its digest matches an authenticated vendor artifact.',authenticated_artifact_differs:'Its digest differs from an authenticated vendor artifact.'};
const STARTUP_PROVENANCE_STATE={not_reported:'Package provenance: not reported. No dpkg or RPM evidence was reported for request-key files.',query_failed:'Package provenance: not collected, because dpkg-query failed on the host.',too_many_files:'Package provenance: not collected, because more than 65 request-key files were found.'};
// Package provenance of the files automount reads, from the agent's dpkg-query evidence (#1375 increment 10).
// No package owns the stock autofs files: postinst installs them from ucf templates, so a template match is
// reported as not verified. Never a safety verdict and never a response authorization.
const STARTUP_AUTOFS_ROLE={master_map:'master map',autofs_conf:'selection settings',environment_file:'service environment'};
const STARTUP_AUTOFS_BASIS={maintainer_script_template:'Equals the autofs postinst ucf template pinned for this path. No package owns it and the digest is not from an authenticated artifact.',rpm_family_not_classified:'RPM-family file; not classified.',no_provenance_record:'No package evidence was reported for this file.'};
function startupAutofsProvenance(record){
 if(!record)return '';
 const gaps=[...new Map((record.gaps||[]).map(gap=>[gap.code+'\u0000'+gap.detail+'\u0000'+(gap.path||''),gap])).values()];
 const gapList=gaps.length?`<ul class="startup-autofs-provenance-gaps">${gaps.map(gap=>`<li>${esc(gap.detail)}${gap.path?` <code>${esc(gap.path)}</code>`:''}</li>`).join('')}</ul>`:'';
 if(record.state!=='evaluated'){
  const state={not_reported:'Package provenance: not reported. This agent version or host did not report dpkg evidence for autofs files; Debian-family agents report it in a new integrity inspection.',query_failed:'Package provenance: not collected, because dpkg-query failed on the host.',too_many_files:'Package provenance: not collected, because more autofs files were found than the contract accepts.'}[record.state]||'Package provenance: not collected.';
  return `<section class="startup-autofs-provenance"><h4>Package provenance</h4><p class="help">${esc(state)}</p>${gapList}</section>`;
 }
 const label=f=>f.file_basis==='maintainer_script_template'?'Package template, not verified':STARTUP_PROVENANCE[f.file_provenance]||'Unknown';
 const basis=f=>STARTUP_AUTOFS_BASIS[f.file_basis]||STARTUP_PROVENANCE_BASIS[f.file_basis]||'No basis was recorded.';
 const files=record.files||[],sel=record.selection,review=record.review||{files:[],entries:[]};
 const decided=sel&&sel.decided_by?`<p class="help">The master map was chosen in <code>${esc(sel.decided_by)}</code> (${esc(label({file_provenance:sel.file_provenance,file_basis:(files.find(f=>f.path===sel.decided_by)||{}).file_basis}))}).</p>`:'';
 const table=files.length?`<div class="table-wrap"><table class="startup-autofs-provenance-files"><thead><tr><th>File</th><th>Read as</th><th>Provenance</th></tr></thead><tbody>${files.map(f=>`<tr><td><code>${esc(f.path)}</code></td><td>${esc(STARTUP_AUTOFS_ROLE[f.role]||f.role)}</td><td>${esc(label(f))}<br><small>${esc(basis(f))}</small></td></tr>`).join('')}</tbody></table></div>`:'';
 const entries=review.entries&&review.entries.length?`<p class="help">Mount points defined in a file to review: ${review.entries.map(m=>`<code>${esc(m??'')}</code>`).join(', ')}.</p>`:'';
 return `<section class="startup-autofs-provenance"><h4>Package provenance${record.complete?'':' · incomplete'}${review.required?' · review required':''}</h4><p class="help">Where each file automount reads came from, from the target's own package database. This is not a safety verdict and never authorizes a response.</p>${decided}${table}${entries}${gapList}</section>`;
}
function startupExim(row){
 const x=row.exim;
 if(!x)return '';
 const kinds={pipe_transport:'Pipe transport',queryprogram_router:'Query program router',run:'Run expansion',perl:'Perl expansion',perl_startup:'Perl startup',system_filter:'System filter'};
 const runtime={not_seen:'Process not seen',unknown:'Process unknown',override:'Configuration override observed',observed:'Process observed'};
 const sites=x.sites.map(s=>{
  const command=s.executable|| (s.from_address?'Command supplied by address':s.routers?'Executable withheld or dynamic':'');
  return `<li><strong>${esc(kinds[s.kind]||s.kind)} ${esc(s.name||'')}</strong>
   <p><code>${esc(s.path)}:${esc(s.line)}</code> · ${esc(STARTUP_PROVENANCE[s.file_provenance]||'Unknown')}</p>
   ${command?'<p>'+esc(command)+(s.shell?' · shell enabled':'')+'</p><p>Account · '+esc(s.account||'inherited or unknown')+
    (s.account_source?' · '+esc(s.account_source.path)+':'+esc(s.account_source.line):'')+'</p>':''}
   ${s.routers?.length?'<p>Referenced by '+esc(s.routers.join(', '))+'</p>':''}
   ${s.transport?'<p>Pipe transport · '+esc(s.transport)+'</p>':''}</li>`;
 }).join('');
 return `<section class="startup-exim wrap-anywhere"><h4>Exim command sites</h4>
  <p>${esc(x.config||'Configuration unavailable')} · ${esc(runtime[x.runtime])}${x.split==null?'':x.split?' · split configuration':' · single template'}</p>
  <p class="help">Configuration evidence only. Arguments and expansion bodies are withheld. The live configuration and effective account may differ.</p>
  ${x.gaps.length?'<p>Coverage limits · '+esc(x.gaps.join(', ').replaceAll('_',' '))+'</p>':''}
  ${sites?'<ol>'+sites+'</ol>':'<p>No sites identified in the available evidence.</p>'}</section>`;
}

function startupTuned(row){
 const t=row.tuned;
 if(!t)return row.mechanism?.startsWith('tuned')&&!row.tuned_origin?'<p class="help">No profile evaluation on this file.</p>':'';
 const labels={resolved:'Profile resolved',incomplete:'Incomplete coverage',load_refused:'Profile load refused',no_profile:'No profile selected'};
 const actions=t.items.map(item=>{
  const args=Object.entries(item.arguments).map(([event,argv])=>esc(event)+' → '+esc(argv.join(' '))).join(' · ');
  return `<li><strong>${esc(item.unit)} · ${esc(item.kind)}</strong> · priority ${esc(item.priority)}
   <p><code>${esc(item.path)}</code></p><p>${args}</p>
   ${!item.runs?'<p>Relative device script cannot run.</p>':item.conditions.length?'<p>Conditional · '+esc(item.conditions.join(' and '))+'</p>':''}</li>`;
 }).join('');
 return `<section class="startup-tuned wrap-anywhere"><h4>TuneD profile scripts</h4>
  <p><strong>${esc(labels[t.status]||t.status)}</strong> ${esc(t.mode||'')}</p>
  <p class="help">Modeled root activity for TuneD 2.21 at startup and profile changes. Service activity is unverified.</p>
  ${t.recommendation?'<p>Recommendation · '+esc(t.recommendation.status)+' · possible profiles '+esc(t.recommendation.possible.join(', '))+'</p>'+
    (t.recommendation.programs.length?'<p>Potential checks by TuneD · '+esc([...new Set(t.recommendation.programs.map(argv=>argv.join(' ')))].join(', '))+'</p>':''):''}
  ${t.gaps.length?'<p class="help">'+esc(t.gaps.join(', ').replaceAll('_',' '))+'</p>':''}
  ${actions?'<ol>'+actions+'</ol>':t.status==='resolved'?'<p>No script invocations in this profile.</p>':''}
  ${t.loaded.length?'<details><summary>Profile files visited</summary>'+t.loaded.map(p=>'<p>'+esc(p)+'</p>').join('')+'</details>':''}</section>`;
}

function startupMercurial(row){
 const hg=row.mercurial;
 if(!hg)return row.mechanism?.startsWith('mercurial_system')&&!row.hg_origin?'<p class="help">No Mercurial directives reported for this file.</p>':'';
 const titles={hooks:'Hooks in execution order',extensions:'Extensions',shell_aliases:'Shell aliases'};
 const groups=Object.entries(titles).map(([group,title])=>{
  const items=hg.items.filter(item=>item.group===group);
  return items.length?`<h5>${title}</h5><ol>${items.map(i=>`<li><strong>${esc(i.name)}</strong> · ${esc(i.kind)}${i.priority==null?'':' · priority '+esc(i.priority)}<br><code>${esc(i.path)}:${esc(i.line)}</code> · ${esc(i.provenance)}</li>`).join('')}</ol>`:'';
 }).join('');
 return `<section class="startup-mercurial wrap-anywhere"><h4>System Mercurial configuration</h4>
 <p>${hg.assumed?'Assumed invocation':'Collector PATH'} · <code>${esc(hg.binary)}</code> · ${esc(hg.backend||'no package evidence')}</p>
 ${hg.gaps.length?`<p class="notice">${hg.starts===false?'Configuration prevents startup':'Incomplete coverage'} · ${esc(hg.gaps.join(', '))}</p>`:''}
 ${groups||(!hg.gaps.length?'<p>No configured hooks, extensions or shell aliases in this system scope.</p>':'')}
 <p class="help">Commands run as the invoking user. Account paths and repository settings can differ. Command bodies are omitted. Local package records cannot establish safety.</p></section>`;
}
function startupRequestKeyOrigin(row){
 if(row.git_origin)return (STARTUP_PROVENANCE[row.git_origin]||'Unknown')+' · system git configuration only, includes and programs unverified';
 if(row.rsnapshot_origin)return (STARTUP_PROVENANCE[row.rsnapshot_origin]||'Unknown')+' · configuration only, hook programs unverified';
 if(row.pam_origin)return (STARTUP_PROVENANCE[row.pam_origin]||'Unknown')+' · local package evidence';
 if(row.haproxy_origin)return (STARTUP_PROVENANCE[row.haproxy_origin]||'Unknown')+' · local package evidence';
 if(row.tuned_origin)return (STARTUP_PROVENANCE[row.tuned_origin]||'Unknown')+' · local package evidence';
 if(row.hg_origin)return (STARTUP_PROVENANCE[row.hg_origin]||'Unknown')+' · local package evidence';
 if(row.tcp_wrappers?.rpm_setup)return ({owned:'Listed by the local setup RPM · bytes unverified',not_listed:'Absent from the setup RPM list · other owners unknown',unknown:'Unknown · setup RPM query unavailable'})[row.tcp_wrappers.rpm_setup]||'Unknown';
 if(row.package_origin)return startupPackageOrigin(row.package_origin)+' · local records cannot establish safety';
 if(row.ifplugd_origin)return startupPackageOrigin(row.ifplugd_origin);
 const record=row.request_key&&row.request_key.provenance;
 if(record&&record.state==='evaluated')return STARTUP_PROVENANCE[record.provenance]||'Unknown';
 // LVM cascade files carry their own class from the LVM view (#1599 increment 8).
 const lvm=row.lvm_origin;
 return lvm&&lvm.state==='evaluated'&&lvm.provenance?STARTUP_PROVENANCE[lvm.provenance]||'Unknown':'not assessed';
}
function startupRequestKeyProvenance(record){
 if(!record)return '';
 const gaps=[...new Map((record.gaps||[]).map(gap=>[gap.code+'\u0000'+gap.detail+'\u0000'+(gap.path||''),gap])).values()];
 const gapList=gaps.length?`<ul class="startup-request-key-provenance-gaps">${gaps.map(gap=>`<li>${esc(gap.detail)}${gap.path?` <code>${esc(gap.path)}</code>`:''}</li>`).join('')}</ul>`:'';
 const rpm=record.backend==='rpm';

 const state=rpm&&record.state==='query_failed'?'Package provenance: the RPM query failed on the host.':STARTUP_PROVENANCE_STATE[record.state];
 if(record.state!=='evaluated')return `<section class="startup-request-key-provenance"><h4>Package provenance</h4><p class="help">${esc(state||'Package provenance: not collected.')}</p>${gapList}</section>`;
 const strength={none:'none',unauthenticated:'unauthenticated package database',authenticated:'authenticated vendor artifact'}[record.verification]||record.verification||'none';
 return `<section class="startup-request-key-provenance"><h4>Package provenance · ${esc(STARTUP_PROVENANCE[record.provenance]||'Unknown')}</h4><p class="help">${esc((rpm&&rpmBasis[record.basis])||STARTUP_PROVENANCE_BASIS[record.basis]||'No basis was recorded.')} Verification: ${esc(strength)}.${record.complete?'':' The package evidence for the request-key files is incomplete.'} This describes where the file came from, not whether its rules are safe, and it never authorizes a response.</p>${gapList}</section>`;
}

function startupRequestKey(row){
 const skipped={skipped_name:'request-key skips this entry: only names ending in .conf that do not start with a dot are read.',skipped_kind:'request-key skips this entry: symlinks and other non-regular drop-ins are not read.',skipped_subdirectory:'request-key skips this entry: drop-ins in subdirectories are not read.',not_followed:'request-key follows this symlink when it opens request-key.conf, but the inventory does not, so its rules are not shown.'};
 if(skipped[row.request_key_state])return `<p class="help">${esc(skipped[row.request_key_state])}</p>`;
 if(row.request_key_state==='not_reported')return '<p class="help">request-key rules: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 const tab=row.request_key;if(!tab)return '';
 const provenance=startupRequestKeyProvenance(tab.provenance);
 if(!tab.parsed)return '<h4>request-key rules</h4><p class="help">The file was over 64 KiB, was not UTF-8 or contained NUL bytes, so no rules are shown. Nothing was guessed.</p>'+provenance;
 const input={description:'%d description',callout_info:'%c callout information',keysub_payload:'%{type:description} key payload',stdin_callout_info:'callout information on standard input'};
 const failure={program_without_slash:'Program has no slash; request-key crashes',too_many_arguments:'Too many arguments',missing_macro_name:'Lone % argument',unsupported_macro:'Unknown % macro',malformed_keysub:'Malformed %{type:description}'};
 const lookups=tab.lookups||{universal_aborts:[],complete:false},aborting=lookups.universal_aborts.length>0;
 const runs=item=>item.code_runs==='never'?'Never: the kernel upcall uses the create operation':item.shadowed_by?`Never: ${item.shadowed_by} has the same patterns and is read first`:item.code_runs==='fails_when_selected'?`Fails when selected: ${failure[item.fails_when_selected]||item.fails_when_selected}`:aborting?'Not reached: every lookup aborts':'As root on a matching request';
 const details=item=>[item.pipe?'Piped: reads callout information on standard input and returns the payload':'',item.requester_controlled.length?'Requester controls '+item.requester_controlled.map(name=>input[name]||name).join(', '):'',item.redacted?'Credentials redacted':'',item.command_truncated?'Truncated':''].filter(Boolean).join(' · ');
 const abortNote=aborting?`<div class="notice warning startup-request-key-aborts" role="note"><strong>Every kernel key lookup aborts</strong> before any program runs, because of ${lookups.universal_aborts.map(esc).join(', ')}.</div>`:'';
 const notes=[tab.last_byte_dropped?'The final line has no newline, so request-key drops its last character, as shown':'',tab.truncated?'Pattern, rule or abort limit reached; later or longer values omitted':'',lookups.complete?'':'Another request-key file was not parsed, so lookups that abort there are not shown',lookups.read_order?'':'This agent version did not report the readdir() order of the drop-ins, so only rules within this file are compared for ties. Update the agent and collect a new integrity inspection'].filter(Boolean).join(' · ');
 const chain=lookups.read_order?lookups.read_order.map(path=>`<code>${esc(path)}</code>`).join(' → '):'';
 const order=lookups.read_order&&lookups.read_order.length>1&&lookups.read_order_complete&&tab.read_position?`<p class="help startup-request-key-order">Read ${esc(tab.read_position)} of ${esc(lookups.read_order.length)}: ${chain}. When two rules match a request equally well, the one read first wins.</p>`:lookups.read_order&&lookups.read_order.length>1&&!lookups.read_order_complete&&lookups.read_order.includes(row.path)?`<p class="help startup-request-key-order startup-request-key-order-partial">Observed order of the captured files: ${chain}. This inventory is incomplete, so other drop-ins may be read before or between them and read positions are not shown. When two rules match a request equally well, the one read first wins.</p>`:'';
 return `<h4>request-key rules (${esc(tab.rules.length)})</h4><p class="help">When the kernel asks for a missing key, /sbin/request-key runs the best-matching rule's program as root. The requester chooses the key description and callout information. Which key types unprivileged users may request is not evaluated.</p>${order}${abortNote}${tab.rules.length?`<div class="table-wrap"><table class="startup-request-key-rules"><thead><tr><th>Line</th><th>Operation</th><th>Key type</th><th>Description</th><th>Callout</th><th>Command</th><th>Runs</th></tr></thead><tbody>${tab.rules.map(item=>`<tr><td>${esc(item.line)}</td><td><code>${esc(item.op)}</code></td><td><code>${esc(item.type)}</code></td><td><code>${esc(item.description)}</code></td><td><code>${esc(item.callout_info)}</code></td><td><code>${item.pipe?'| ':''}${esc(item.command)}</code>${details(item)?`<br><small>${esc(details(item))}</small>`:''}</td><td>${esc(runs(item))}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No rules in this file.</p>'}${tab.aborts.length?`<h4>Lines that abort lookups (${esc(tab.aborts.length)})</h4><ul class="startup-request-key-abort-lines">${tab.aborts.map(item=>`<li>Line ${esc(item.line)}: ${item.reason==='line_too_long'?'4096 bytes or longer':'ends before the program'} · ${item.universal?'every kernel lookup':`lookups matching <code>${esc(item.scope.join(' '))}</code>`}</li>`).join('')}</ul>`:''}<p class="help">${esc(notes)}</p>${provenance}`;
}

function startupCronEnvironment(job){
 if(!('shell' in job))return '<small>Not reported by this agent version</small>';
 const value=(name,text,truncated)=>`<div><span>${name}</span> ${text===null?'<small>cron default, not evaluated</small>':text===''?'<small>set empty</small>':`<code>${esc(text)}</code>`}${truncated?' <small>Truncated</small>':''}</div>`;
 return value('SHELL',job.shell,job.shell_truncated)+value('PATH',job.path,job.path_truncated);
}

function startupCronJobs(row){
 const loading=startupCronLoading(row);
 if(row.jobs_state==='not_reported')return loading+'<p class="help">Cron jobs: not reported by this agent version. Update the agent and collect a new integrity inspection.</p>';
 const cron=row.cron;if(!cron)return loading;
 const notes=[cron.unparsed?cron.unparsed+' unparsed lines':'',cron.environment?cron.environment+' environment assignments (only SHELL and PATH values are shown)':'',cron.truncated?'Job limit reached; later jobs omitted':''].filter(Boolean).join(' · ');
 return `${loading}<h4>Cron jobs (${esc(cron.jobs.length)})</h4>${cron.jobs.length?`<div class="table-wrap"><table class="startup-cron-jobs"><thead><tr><th>Line</th><th>Schedule</th><th>Account</th><th>Command</th><th>Shell and PATH set by this file</th></tr></thead><tbody>${cron.jobs.map(job=>`<tr><td>${esc(job.line)}</td><td><code>${esc(job.schedule)}</code></td><td>${esc(job.account??'Unknown')}</td><td><code>${esc(job.command)}</code>${job.redacted||job.command_truncated||job.stdin?`<br><small>${[job.redacted?'Credentials redacted':'',job.command_truncated?'Truncated':'',job.stdin?'Standard input after % not shown':''].filter(Boolean).join(' · ')}</small>`:''}</td><td class="startup-cron-environment">${startupCronEnvironment(job)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No jobs found in this file.</p>'}${notes?`<p class="help">${esc(notes)}</p>`:''}`;
}

async function startupConflicts(root,hostId,alive){
 const status=root.querySelector('#startup-file-status'),view=root.querySelector('#startup-file-view');
 root.querySelector('p.help').textContent='Review scheduled automation that may interfere with maintenance.';
 const toolbar=root.querySelector('.startup-review-toolbar');
 toolbar.innerHTML='<label>Show entries<select id="conflict-filter"><option value="review">Observed and tagged</option><option value="observed">Observed interference</option><option value="all">All entries</option></select></label><button id="refresh-conflicts">Refresh findings</button>';
 const filter=toolbar.querySelector('select'),pager=panelPager(alive),size=10;
 const label=value=>esc(value.replaceAll('_',' '));
 const card=item=>{
  const evidence=item.evidence.map(ref=>`<li>${date(ref.observed_at)} · ${label(ref.kind)} during ${label(ref.operation)}${ref.job_id?' · Job '+esc(ref.job_id):''}</li>`).join('');
  return `<article class="card wrap-anywhere"><h3>${esc(item.entry_id)}</h3>
   <p>${item.state==='insufficient_evidence'?'Insufficient evidence':badge(item.state)} · ${label(item.mechanism)}</p>
   <p>${item.state==='insufficient_evidence'&&item.behaviors.length?'The stored command matches a rule. No linked job evidence establishes interference.':esc(item.reason)}</p>
   ${item.behaviors.length?'<p>Detected behavior · '+item.behaviors.map(label).join(', ')+'</p>':''}
   ${evidence?'<details><summary>Job evidence ('+item.evidence.length+')</summary><ul>'+evidence+'</ul></details>':''}
   </article>`;
 };
 const load=async()=>{
  const turn=pager.begin();
  filter.disabled=true;
  view.replaceChildren();
  status.textContent='Loading stored automation findings…';
  try{
   const data=await api('/hosts/'+encodeURIComponent(hostId)+'/security/automation-conflicts');
   if(!pager.live(turn))return;
   if(data.state!=='available'){
    status.textContent='No stored startup inventory. Run a security inspection with startup inventory enabled.';
    return;
   }
   const observed=data.findings.filter(item=>item.state==='observed');
   const others=data.findings.filter(item=>item.state!=='observed');
   const entries=observed.concat(others.filter(item=>item.behaviors.length),others.filter(item=>!item.behaviors.length));
   filter.disabled=false;
   const show=offset=>{
    const rows=filter.value==='observed'?observed:filter.value==='all'?entries:entries.filter(item=>item.state==='observed'||item.behaviors.length);
    status.textContent=`Inventory from ${date(data.collected)} · ${observed.length} observed · ${data.unlinked_evidence} unlinked evidence records · ${entries.length} entries reviewed`;
    view.innerHTML=`<p class="help">A detected command alone does not prove interference. This review uses stored data and cannot disable jobs.</p>
     <details><summary>Review limits</summary><ul>${data.gaps.map(gap=>'<li>'+esc(gap)+'</li>').join('')}</ul></details>
     ${rows.length?`<div class="actions"><button data-prev ${offset?'':'disabled'}>Previous</button><span>${offset+1}–${Math.min(rows.length,offset+size)} of ${rows.length}</span><button data-next ${offset+size>=rows.length?'disabled':''}>Next</button></div>`:'<p>No entries match this filter.</p>'}
     ${rows.slice(offset,offset+size).map(card).join('')}`;
    if(rows.length){
     view.querySelector('[data-prev]').onclick=()=>show(offset-size);
     view.querySelector('[data-next]').onclick=()=>show(offset+size);
    }
   };
   filter.onchange=()=>show(0);
   show(0);
  }catch(error){
   if(pager.live(turn)){status.textContent='';panelError(view,'Automation conflicts',error,load);}
  }
 };
 toolbar.querySelector('button').onclick=load;
 await load();
}

async function startupFiles(revision,context){
 const {root,hostId,host}=context,base=serverLink(hostId,'startup'),requested=location.hash.split('/')[3],tab=['coverage','conflicts'].includes(requested)?requested:'files';
 const saved=startupViewContext.get(hostId)||{q:'',offset:0,digest:''};
 let {q,offset,digest}=saved,timer;
 const alive=()=>currentView(revision,'servers')&&root.isConnected,pager=panelPager(alive);
 root.innerHTML=`<p class="help">Stored startup file metadata, plus individual jobs parsed from crontab-format files, queued at jobs, /etc/anacrontab, TCP wrappers spawn, twist and aclexec commands, /etc/kdump.conf crash-capture hooks, keyutils request-key rules and ClamAV event commands with credentials redacted, and the autofs master-map entries in /etc/auto.master. Referenced scripts, run-parts directories, package-default authenticity and AI classification are not assessed. Viewing this page never scans, approves a baseline or sends AI requests.</p><nav class="overview-sections" aria-label="Startup review pages">${[['files','Files'],['coverage','Coverage'],['conflicts','Conflicts']].map(([key,label])=>`<a href="${base}/${key}" ${key===tab?'class="active" aria-current="page"':''}>${label}</a>`).join('')}</nav><div class="toolbar startup-review-toolbar"><label>Find a path, mechanism, account or command<input id="startup-file-search" type="search" maxlength="200" value="${esc(q)}"></label><button id="startup-latest">Refresh latest inventory</button></div><p id="startup-file-status" role="status"></p><section id="startup-file-view"></section>`;
 if(tab==='conflicts')return startupConflicts(root,hostId,alive);
 const status=root.querySelector('#startup-file-status'),view=root.querySelector('#startup-file-view'),search=root.querySelector('#startup-file-search');
 const load=async()=>{
  const turn=pager.begin();startupViewContext.set(hostId,{q,offset,digest});status.textContent='Loading stored startup metadata…';
  try{
   const data=await api('/hosts/'+encodeURIComponent(hostId)+'/security/startup-inventory?offset='+offset+'&q='+encodeURIComponent(q)+'&expected_digest='+encodeURIComponent(digest));
   if(!pager.live(turn))return;digest=data.digest;startupViewContext.set(hostId,{q,offset,digest});
   status.textContent=data.inspection_id?'Receipt '+data.inspection_id+' · '+date(data.created)+' · '+data.total+' matching files · '+data.state:'No stored startup inventory. '+(host.enabled===false||host.deleted_at?'Retained history only; management is inactive.':'Collect an integrity inspection from File integrity first.');
   if(tab==='coverage'){
    view.innerHTML=`<article class="card"><h3>Coverage and limitations</h3><p>${esc(data.note||'No stored coverage receipt is available.')}</p><p>Baseline: ${esc(data.baseline_state)}</p><p>Cron jobs: ${data.cron?`${esc(data.cron.jobs)} parsed from ${esc(data.cron.files)} crontab files · ${esc(data.cron.unparsed)} unparsed lines${data.cron.truncated?' · job limit reached':''}${data.cron.not_reported?` · ${esc(data.cron.not_reported)} crontab files without parsed jobs (older agent)`:''}${data.cron.skipped_files?` · ${esc(data.cron.skipped_files)} system crontab files cron would skip`:''}${data.cron.unknown_loading?` · ${esc(data.cron.unknown_loading)} system crontab files with unassessed loading`:''}`:'Not recorded'}</p><div class="table-wrap"><table><thead><tr><th>Mechanism</th><th>Observed files</th></tr></thead><tbody>${data.catalog.map(c=>`<tr><td>${esc(c.label)}</td><td>${esc(c.observed_files)}</td></tr>`).join('')}</tbody></table></div><h4>Receipt scope</h4><ul>${data.scope.map(value=>`<li><code>${esc(value)}</code></li>`).join('')||'<li>Not recorded</li>'}</ul><h4>Missing roots</h4><ul>${(data.missing_roots||[]).map(value=>`<li><code>${esc(value)}</code></li>`).join('')||'<li>None recorded; absence is not proof of coverage.</li>'}</ul><p>Skipped entries: ${esc(data.skipped??'Unknown')}</p><h4>Coverage gaps</h4><ul>${data.gaps.map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul></article>`;
   }else{
    const runit=data.runit?`<article class="card startup-file">${startupRunit({runit:data.runit})}</article>`:'';
    const cloudInit=startupCloudInit(data.cloud_init);
    const ifplugd=startupIfplugdEvidence(data.ifplugd_evidence);
    const dbusSystem=data.dbus_system?`<article class="card startup-file">${startupDbusSystem({dbus_system:data.dbus_system})}</article>`:'';
    view.innerHTML=`<div id="startup-file-items">${cloudInit}${runit}${dbusSystem}${ifplugd}${data.items.map(row=>`<article class="card startup-file"><h3>${esc(row.path)}</h3><p>${esc(row.mechanism_label)} · ${badge(row.change)}</p><p>Origin: ${esc(startupRequestKeyOrigin(row))}</p><dl class="ai-run-facts"><div><dt>Kind</dt><dd>${esc(row.kind)}</dd></div><div><dt>Owner</dt><dd>UID ${esc(row.uid)} · GID ${esc(row.gid)}</dd></div><div><dt>Mode</dt><dd>${Number(row.mode).toString(8)}</dd></div></dl><p class="help">${row.sha256?'SHA-256':'Symlink target (not followed)'}</p><pre class="ai-run-message">${esc(row.sha256||row.target||'Not recorded')}</pre>${startupCronJobs(row)}${startupAtJob(row)}${startupAnacronJobs(row)}${startupTcpWrappers(row)}${startupKdump(row)}${startupExim(row)}${startupTuned(row)}${startupMercurial(row)}${startupRequestKey(row)}${startupAutofs(row)}${startupClamav(row)}${startupLvm(row)}${startupDovecot(row)}${startupStrongswan(row)}${startupIpsecConf(row)}${startupRunit(row)}${startupPostgresql(row)}${startupDhcpd(row)}${startupDhcpdDefaults(row)}${startupIfplugd(row)}${startupSyslogNgService(row)}${startupSyslogNg(row)}${startupRsnapshot(row)}${startupRsnapshotInvocations(row)}${startupGitSystem(row)}${startupLighttpd(row)}${startupSamba(row)}${startupCollectd(row)}${startupCups(row)}${startupPamNamespace(row)}${startupSquid(row)}${startupHaproxy(row)}${startupDkms(row)}${startupFail2ban(row)}${startupDbusSystem(row)}${startupGdm(row)}</article>`).join('')||(cloudInit||ifplugd||runit||dbusSystem?'':empty('No matching stored files',data.inspection_id?'Change the search or review Coverage for collection limits.':'No startup metadata receipt is available.'))}</div><div class="actions"><button id="startup-file-prev" ${offset?'':'disabled'}>Previous files</button><span>Page ${Math.floor(offset/25)+1}</span><button id="startup-file-next" ${data.more?'':'disabled'}>Next files</button></div>`;
    for(const [id,next] of [['#startup-file-prev',Math.max(0,offset-25)],['#startup-file-next',offset+25]])view.querySelector(id).onclick=()=>{offset=next;load();};
   }
  }catch(error){if(pager.live(turn)){status.textContent=error.message;view.innerHTML=PatchyUI.error('Unable to load startup inventory','If the receipt or baseline changed, refresh latest inventory to review the new snapshot.');}}
 };
 search.oninput=()=>{q=search.value;offset=0;startupViewContext.set(hostId,{q,offset,digest});clearTimeout(timer);timer=setTimeout(()=>{if(alive())load();},250);};
 root.querySelector('#startup-latest').onclick=()=>{clearTimeout(timer);q=search.value;offset=0;digest='';load();};
 await load();
}
