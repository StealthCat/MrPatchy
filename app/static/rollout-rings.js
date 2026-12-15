'use strict';
/* Saved rollout ring definitions (Settings → Alerts & sign-in, #2709, part of #339).
 Lists, creates, edits and deletes the revisioned definitions stored by #1946 through
 the existing /api/operations/rollout-ring-definitions endpoints. A definition is a
 plan only: saving or deleting one never queues, schedules or approves a rollout. */

const RolloutRings=(()=>{
 const BASE='/operations/rollout-ring-definitions',PAGE=50;
 const MAX_RINGS=20,MAX_LIMITS=200,MAX_SOAK_SECONDS=7*24*3600;
 const NOTE='Saved ring definitions are plans only. Saving, editing or deleting one does not start, schedule or approve a rollout or change any server.';
 const plural=(n,word)=>`${n} ${word}${n===1?'':'s'}`;
 // Exact, never rounded: the API stores whole seconds and a lossy label would misstate the plan.
 const soakText=seconds=>!seconds?'no soak':seconds%3600===0?plural(seconds/3600,'hour')+' soak':seconds%60===0?plural(seconds/60,'minute')+' soak':plural(seconds,'second')+' soak';

 // Fleet names for server IDs. IDs that are no longer in the fleet stay visible as unknown.
 async function fleet(){
  const hosts=await api('/hosts');
  return (Array.isArray(hosts)?hosts:[]).filter(h=>h&&typeof h.id==='string'&&!h.deleted_at);
 }
 const label=(byId,id)=>byId.has(id)?byId.get(id).name:'Unknown server '+id;

 async function preview(row){
  modal('Rollout preview · '+row.name,'<div class="ring-preview" role="status">Checking current targets…</div>');
  const request=modalRequest(),box=document.querySelector('#modal .ring-preview');
  try{
   const plan=await api(BASE+'/'+encodeURIComponent(row.id)+'/preview');
   if(!request.active()||!box.isConnected)return;
   if(plan.definition_revision!==row.revision){
    box.textContent='This definition changed. Reload saved rollout rings before previewing it.';
    return;
   }
   const list=items=>'<ul>'+items.map(text=>'<li>'+esc(text)+'</li>').join('')+'</ul>';
   const targets=plan.rings.map(r=>`<h3>${esc(r.name)} · ${esc(plural(r.targets.length,'target'))}</h3>`+
    (r.targets.length?'<ul>'+r.targets.map(t=>'<li>'+esc(t.server_name)+hostUpgradeBadge(t.server_id)+' ('+esc(t.server_id)+')</li>').join('')+'</ul>':'<p>No enabled targets.</p>')).join('');
   box.innerHTML=`<p class="help">Revision ${esc(row.revision)} · Read only. No jobs will be queued.</p>
    <strong>${plan.plannable?'No planning blockers':'Planning blocked'}</strong>
    ${plan.blockers.length?list(plan.blockers):''}${targets}
    ${plan.excluded.length?'<h3>Excluded entries</h3>'+list(plan.excluded.map(e=>e.ring+' · '+e.entry+' — '+e.reason.replaceAll('_',' '))):''}
    <h3>Availability limits</h3>
    <p class="help">Existing outages, contact older than two minutes and active holds count once per server. This preview does not reserve capacity or confirm application health.</p>
    ${Object.keys(plan.unavailable||{}).length?list(Object.entries(plan.unavailable).map(([id,reason])=>id+' · '+reason.replaceAll('_',' '))):''}
    ${plan.limits.length?list(plan.limits.map(l=>l.scope+' '+l.name+' — '+l.status+' · '+plural(l.members.length,'member')+
     (Array.isArray(l.unavailable)?' · '+l.unavailable.length+' unavailable · '+(l.remaining==null?'remaining capacity unknown':l.remaining+' remaining'):'')+
     (l.unknown_membership.length?' · unknown membership for '+l.unknown_membership.join(', '):'')+
     l.violations.map(v=>' · '+v.ring+' — '+v.reason).join(''))):'<p>None configured.</p>'}
    <details><summary>Plan digest</summary><code>${esc(plan.digest)}</code></details>`;
  }catch(error){if(request.active())box.textContent='Unable to preview this definition. '+error.message;}
 }

 async function render(root){
  const admin=isAdmin();
  root.innerHTML=`<div class="card-head"><div><h2 id="rollout-rings-title">Saved rollout rings</h2><p class="help">Named canary-first ring plans with per-ring parallelism, soak time and failure thresholds, plus site and service availability limits.</p></div>${admin?'<button type="button" id="rollout-ring-new">+ New ring definition</button>':''}</div>
   <p class="help" role="note">${esc(NOTE)}</p><p class="help" role="status" id="rollout-ring-status">Loading saved rollout rings…</p><div id="rollout-ring-list"></div><button type="button" id="rollout-ring-more" hidden>Show more</button>`;
  const status=root.querySelector('#rollout-ring-status'),target=root.querySelector('#rollout-ring-list'),more=root.querySelector('#rollout-ring-more');
  let rows=[],hosts=[],generation=0;
  const reload=()=>load(false);
  const draw=()=>{
   const byId=new Map(hosts.map(h=>[h.id,h]));
   status.textContent=rows.length?`${plural(rows.length,'saved definition')} shown, sorted by name.`:'No rollout ring definitions are saved.';
   target.innerHTML=rows.length?`<div class="table-wrap" tabindex="0" role="region" aria-labelledby="rollout-rings-title"><table class="rollout-ring-table"><thead><tr><th scope="col">Name</th><th scope="col">Rings</th><th scope="col">Availability limits</th>${admin?'<th scope="col"><span class="sr-only">Actions</span></th>':''}</tr></thead><tbody>${rows.map(r=>{
    const d=r.definition;
    const rings=d?`<ol class="rollout-ring-summary">${d.rings.map(ring=>`<li><strong>${esc(ring.name)}</strong>${ring.canary?' <span class="badge">canary</span>':''} · ${esc(plural(ring.hosts.length,'server'))}, ${esc(ring.max_parallel)} at a time, ${esc(soakText(ring.soak_seconds))}, ${esc(plural(ring.max_failures,'allowed failure'))}<br><small>${ring.hosts.map(id=>byId.has(id)?esc(label(byId,id)):`<span class="unknown-server">${esc(label(byId,id))}</span>`).join(', ')}</small></li>`).join('')}</ol>`:'<span class="help">Unable to load this definition.</span>';
    const limits=d?(d.limits.length?d.limits.map(l=>`${esc(l.scope)} ${esc(l.name)}: at most ${esc(l.max_unavailable)} unavailable`).join('<br>'):'None'):'';
    return `<tr data-ring="${esc(r.id)}"><td><strong>${esc(r.name)}</strong><small>Revision ${esc(r.revision)}</small><button type="button" data-ring-preview="${esc(r.id)}">Preview</button></td><td>${rings}</td><td>${limits}</td>${admin?`<td class="actions"><button type="button" data-ring-edit="${esc(r.id)}" ${d?'':'disabled'}>Edit</button><button type="button" class="danger" data-ring-delete="${esc(r.id)}">Delete</button></td>`:''}</tr>`;
   }).join('')}</tbody></table></div>`:'';
   const byRing=new Map(rows.map(r=>[r.id,r]));
   target.querySelectorAll('[data-ring-preview]').forEach(b=>b.onclick=()=>preview(byRing.get(b.dataset.ringPreview)));
   target.querySelectorAll('[data-ring-edit]').forEach(b=>b.onclick=()=>edit(byRing.get(b.dataset.ringEdit),hosts,reload));
   target.querySelectorAll('[data-ring-delete]').forEach(b=>b.onclick=()=>remove(byRing.get(b.dataset.ringDelete),reload));
  };
  async function load(append){
   const ticket=++generation;more.disabled=true;
   try{
    const [page,fleetHosts]=await Promise.all([api(`${BASE}?limit=${PAGE}&offset=${append?rows.length:0}`),append?Promise.resolve(hosts):fleet()]);
    // The list carries only name and revision; read each definition so the rings can be shown.
    const details=await Promise.all(page.map(r=>api(`${BASE}/${encodeURIComponent(r.id)}`).catch(()=>({...r,definition:null}))));
    if(!root.isConnected||ticket!==generation)return;
    hosts=fleetHosts;rows=append?rows.concat(details):details;more.hidden=page.length<PAGE;draw();
   }catch(error){if(root.isConnected&&ticket===generation)status.textContent='Unable to load saved rollout rings: '+error.message;}
   finally{if(root.isConnected&&ticket===generation)more.disabled=false;}
  }
  more.onclick=()=>load(true);
  root.querySelector('#rollout-ring-new')?.addEventListener('click',async()=>{
   try{hosts=await fleet();}catch(error){toast(error.message);return;}
   edit(null,hosts,reload);
  });
  await load(false);
 }

 // Server picker for one ring. Stored order is kept for servers that stay selected;
 // newly selected servers follow in fleet order. Unknown stored IDs remain selectable.
 function serverOptions(hosts,selected){
  const byId=new Map(hosts.map(h=>[h.id,h])),chosen=new Set(selected);
  const unknown=selected.filter(id=>!byId.has(id));
  return unknown.map(id=>`<option value="${esc(id)}" selected>${esc(label(byId,id))}</option>`).join('')
   +hosts.map(h=>`<option value="${esc(h.id)}" ${chosen.has(h.id)?'selected':''}>${esc(PatchyUI.upgradeOption(h))}</option>`).join('');
 }
 const ringRow=(ring,index,hosts)=>`<fieldset class="rollout-ring-row" data-ring-index="${index}"><legend>${index?'Ring '+(index+1):'Ring 1 (canary)'}</legend>
  <div class="form-grid"><label>Ring name<input name="ring-name" required maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}" value="${esc(ring.name||'')}" placeholder="${index?'wave-'+index:'canary'}"></label>
  <label>Servers<select name="ring-hosts" multiple required size="${Math.min(6,Math.max(3,hosts.length))}" data-stored="${esc(JSON.stringify(ring.hosts||[]))}">${serverOptions(hosts,ring.hosts||[])}</select><small class="help">Hold Ctrl or ⌘ to choose several. Saved order is kept.</small></label>
  <label>Servers at a time<input name="ring-parallel" type="number" min="1" max="100" required value="${esc(ring.max_parallel??1)}"></label>
  <label>Soak time after the ring (seconds)<input name="ring-soak" type="number" min="0" max="${MAX_SOAK_SECONDS}" step="1" required value="${esc(ring.soak_seconds??0)}"><small class="help">3600 is one hour; 86400 is one day.</small></label>
  <label>Allowed failures<input name="ring-failures" type="number" min="0" max="1000" required value="${esc(ring.max_failures??0)}"><small class="help">At least one server must succeed. Every successful server must pass the health check after the soak.</small></label></div>
  ${index?`<button type="button" class="danger" data-remove-ring="${index}">Remove ring ${index+1}</button>`:'<p class="help">The first ring is always the canary.</p>'}</fieldset>`;
 const limitRow=(limit,index)=>`<fieldset class="rollout-limit-row" data-limit-index="${index}"><legend>Limit ${index+1}</legend><div class="form-grid">
  <label>Scope<select name="limit-scope"><option value="site" ${limit.scope==='site'?'selected':''}>Site</option><option value="service" ${limit.scope==='service'?'selected':''}>Service</option></select></label>
  <label>Name<input name="limit-name" required maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}" value="${esc(limit.name||'')}"></label>
  <label>Max unavailable<input name="limit-max" type="number" min="0" max="1000" required value="${esc(limit.max_unavailable??0)}"></label></div>
  <button type="button" class="danger" data-remove-limit="${index}">Remove limit ${index+1}</button></fieldset>`;

 function edit(row,hosts,reload){
  const draft=row?JSON.parse(JSON.stringify(row.definition)):{version:1,rings:[{name:'canary',canary:true,hosts:[],max_parallel:1,soak_seconds:3600,max_failures:0}],limits:[]};
  modal(row?'Edit rollout ring definition':'New rollout ring definition',`<form id="rollout-ring-form" novalidate><p class="help" role="note">${esc(NOTE)}</p>
   <label>Definition name<input name="name" required maxlength="64" pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}" value="${esc(row?.name||'')}" placeholder="production-web"></label>
   <p class="help">Names use letters, digits, dot, dash or underscore and are saved in lowercase. Each server may appear in only one ring.</p>
   <div id="rollout-ring-rows"></div><button type="button" id="rollout-ring-add">+ Add ring</button>
   <h3>Availability limits</h3><p class="help">Site and service limits cap how many servers in that group may be unavailable at once.</p>
   <div id="rollout-limit-rows"></div><button type="button" id="rollout-limit-add">+ Add limit</button>
   <div class="actions"><button class="primary" type="submit">${row?'Save changes':'Create definition'}</button></div><p class="help" role="status" id="rollout-ring-form-status"></p></form>`);
  const form=$('#rollout-ring-form'),formStatus=$('#rollout-ring-form-status'),revision=modalRevision;
  const ringRows=form.querySelector('#rollout-ring-rows'),limitRows=form.querySelector('#rollout-limit-rows');
  // Read the current inputs back into the draft so adding or removing a row keeps typed values.
  const ordered=select=>{
   const stored=JSON.parse(select.dataset.stored||'[]'),picked=[...select.selectedOptions].map(o=>o.value),set=new Set(picked);
   return stored.filter(id=>set.has(id)).concat(picked.filter(id=>!stored.includes(id)));
  };
  const num=(input)=>input.value.trim()===''?NaN:Number(input.value);
  const collect=()=>{
   draft.rings=[...ringRows.querySelectorAll('.rollout-ring-row')].map((fs,index)=>({name:fs.querySelector('[name=ring-name]').value.trim(),canary:index===0,
    hosts:ordered(fs.querySelector('[name=ring-hosts]')),max_parallel:num(fs.querySelector('[name=ring-parallel]')),
    soak_seconds:num(fs.querySelector('[name=ring-soak]')),max_failures:num(fs.querySelector('[name=ring-failures]'))}));
   draft.limits=[...limitRows.querySelectorAll('.rollout-limit-row')].map(fs=>({scope:fs.querySelector('[name=limit-scope]').value,
    name:fs.querySelector('[name=limit-name]').value.trim(),max_unavailable:num(fs.querySelector('[name=limit-max]'))}));
  };
  const drawRows=()=>{
   ringRows.innerHTML=draft.rings.map((ring,i)=>ringRow(ring,i,hosts)).join('');
   limitRows.innerHTML=draft.limits.length?draft.limits.map(limitRow).join(''):'<p class="help">No availability limits.</p>';
   form.querySelector('#rollout-ring-add').disabled=draft.rings.length>=MAX_RINGS;
   form.querySelector('#rollout-limit-add').disabled=draft.limits.length>=MAX_LIMITS;
   ringRows.querySelectorAll('[data-remove-ring]').forEach(b=>b.onclick=()=>{collect();draft.rings.splice(Number(b.dataset.removeRing),1);drawRows();});
   limitRows.querySelectorAll('[data-remove-limit]').forEach(b=>b.onclick=()=>{collect();draft.limits.splice(Number(b.dataset.removeLimit),1);drawRows();});
  };
  form.querySelector('#rollout-ring-add').onclick=()=>{collect();draft.rings.push({name:'',hosts:[],max_parallel:1,soak_seconds:3600,max_failures:0});drawRows();ringRows.querySelector('.rollout-ring-row:last-of-type [name=ring-name]')?.focus();};
  form.querySelector('#rollout-limit-add').onclick=()=>{collect();draft.limits.push({scope:'site',name:'',max_unavailable:1});drawRows();limitRows.querySelector('.rollout-limit-row:last-of-type [name=limit-name]')?.focus();};
  drawRows();
  form.onsubmit=async event=>{
   event.preventDefault();collect();
   // Browser checks catch empty fields early; the API remains the authority on every rule.
   const invalid=[...form.elements].find(el=>el.willValidate&&!el.checkValidity());
   if(invalid){formStatus.textContent=(invalid.labels?.[0]?.firstChild?.textContent||'A field')+': '+invalid.validationMessage;invalid.focus();return;}
   const button=form.querySelector('button[type=submit]');button.disabled=true;formStatus.textContent='Saving…';
   const body={name:form.elements.name.value.trim(),definition:{version:draft.version||1,rings:draft.rings,limits:draft.limits}};
   try{
    if(row)await api(`${BASE}/${encodeURIComponent(row.id)}`,'PUT',{...body,expected_revision:row.revision});
    else await api(BASE,'POST',body);
    if(revision===modalRevision)$('#modal').close();
    toast(row?'Ring definition saved':'Ring definition created');await reload();
   }catch(error){if(form.isConnected)formStatus.textContent=error.message;}
   finally{if(button.isConnected)button.disabled=false;}
  };
 }

 function remove(row,reload){
  modal('Delete rollout ring definition',`<p>Delete <strong>${esc(row.name)}</strong> (revision ${esc(row.revision)})? No server, job or schedule is changed.</p><div class="actions"><button class="danger" id="rollout-ring-delete-confirm">Delete definition</button></div><p class="help" role="status" id="rollout-ring-delete-status"></p>`);
  const confirm=$('#rollout-ring-delete-confirm'),status=$('#rollout-ring-delete-status'),revision=modalRevision;
  confirm.onclick=async()=>{
   confirm.disabled=true;
   try{await api(`${BASE}/${encodeURIComponent(row.id)}?expected_revision=${encodeURIComponent(row.revision)}`,'DELETE');if(revision===modalRevision)$('#modal').close();toast('Ring definition deleted');await reload();}
   catch(error){if(status.isConnected)status.textContent=error.message;confirm.disabled=false;}
  };
 }

 return {render};
})();
