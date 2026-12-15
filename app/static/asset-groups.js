'use strict';
// Saved descriptive groups. The server recomputes membership on review and save.
async function assetGroupManager(){
 const path='/asset-groups',active=hosts.filter(h=>h.enabled!==false&&!h.deleted_at);
 modal('Asset groups','<p role="status">Loading groups…</p>');
 const request=modalRequest();
 let saved;
 try{saved=await api(path);}catch(error){request.error(error);return;}
 if(!request.active())return;
 const root=$('#modal-body');
 let groups=saved.groups,revision=saved.revision;
 const option=(id,name)=>`<option value="${esc(id)}">${esc(name)}</option>`;
 const options=active.map(h=>option(h.id,PatchyUI.upgradeOption(h))).join('');
 const field=(name,label,options)=>`<label>${label}<select name="${name}">${options.map(v=>option(v,v)).join('')}</select></label>`;
 const table=rows=>rows.map(row=>`<details><summary>${esc(row.id)} · ${row.count} members</summary>
  <p>${row.members.map(h=>esc(h.name)+hostUpgradeBadge(h.id)).join(', ')||'No active members'}${row.truncated?' (first 200 shown)':''}</p></details>`).join('');
 function directory(data){
  root.innerHTML=`<p>Group active servers by asset details or by name. Policies here are descriptive. Saving does not grant access, change schedules or start work.</p>
   <div class="actions"><button id="new-group" class="primary">New group</button></div>
   ${groups.map((g,i)=>`<article class="notice"><h3>${esc(g.id)}</h3><p>${esc(g.kind)} · priority ${g.priority}${g.parent?' · inherits '+esc(g.parent):''}</p>
    ${table(data.membership.filter(m=>m.id===g.id))}
    <div class="actions"><button data-group-edit="${i}">Edit</button><button data-group-delete="${i}">Remove</button></div></article>`).join('')||'<p>No groups saved.</p>'}
   <div id="group-work"></div>`;
  $('#new-group').onclick=()=>editor();
  root.querySelectorAll('[data-group-edit]').forEach(b=>b.onclick=()=>editor(Number(b.dataset.groupEdit)));
  root.querySelectorAll('[data-group-delete]').forEach(b=>b.onclick=()=>review(groups.filter((g,i)=>i!==Number(b.dataset.groupDelete)),'Remove '+groups[b.dataset.groupDelete].id));
  if(groups.length)review(groups,'Inspect effective policy',false);
 }
 function editor(index=-1){
  const group=groups[index]||{id:'',kind:'rule',priority:0,policy:{},conditions:[]};
  const box=$('#group-work');
  box.innerHTML=`<form id="asset-group-form">
   <h3 tabindex="-1">${index<0?'New group':'Edit '+esc(group.id)}</h3>
   <div class="form-grid"><label>Group ID<input name="identifier" maxlength="32" required value="${esc(group.id)}" ${index>=0?'readonly':''}></label>
   ${field('kind','Membership',['rule','static'])}
   <label>Inherit from<select name="parent"><option value="">No parent</option>${groups.filter(g=>g.id!==group.id).map(g=>option(g.id,g.id)).join('')}</select></label>
   <label>Priority<input type="number" name="priority" min="-1000" max="1000" required value="${group.priority}"></label></div>
   <p class="help">Use lowercase letters, digits, dots, underscores, colons or hyphens in IDs. Children override parents. Higher priority wins across unrelated groups. Conflicting ties leave the key unset.</p>
   <fieldset id="static-group"><legend>Static members</legend><label>Servers<select name="servers" multiple size="5">${options}</select></label>
   <p class="help">Saving a static group retains only the selected active servers.</p></fieldset>
   <fieldset id="rule-group"><legend>Membership rules</legend>${field('match','Match',['all','any'])}
    <p class="help">Use eq for exact values, has for a tag, min for criticality or in for a comma-separated list or JSON array.</p>
    <div id="group-rules"></div><button type="button" id="add-group-rule">Add condition</button></fieldset>
   <label>Policy values (JSON object)<textarea name="policy" rows="4" spellcheck="false"></textarea></label>
   <p class="help">Use text, whole numbers or true and false. Example <code>{"window":"sunday"}</code>. Keep secrets out of policies and audit records.</p>
   <button class="primary">Preview changes</button><p role="status"></p></form><div id="group-review"></div>`;
  const form=$('#asset-group-form'),f=form.elements;
  f.identifier.value=group.id;f.kind.value=group.kind;f.parent.value=group.parent||'';
  f.match.value=group.match||'all';f.policy.value=JSON.stringify(group.policy,null,2);
  for(const opt of f.servers.options)opt.selected=(group.hosts||[]).includes(opt.value);
  const clear=()=>$('#group-review').replaceChildren();
  function condition(c={field:'tag',op:'has',value:''}){
   const row=document.createElement('div');row.className='form-grid';
   row.innerHTML=field('attribute','Field',['tag','site','owner','environment','criticality'])+field('operator','Operator',['eq','has','in','min'])+'<label>Value<input required></label><button type="button">Remove condition</button>';
   row.querySelector('[name=attribute]').value=c.field;row.querySelector('[name=operator]').value=c.op;
   row.querySelector('input').value=Array.isArray(c.value)?JSON.stringify(c.value):c.value;
   row.querySelector('button').onclick=()=>{row.remove();clear();};
   $('#group-rules').append(row);
  }
  if(group.conditions?.length)group.conditions.forEach(condition);else condition();
  $('#add-group-rule').onclick=()=>{condition();clear();};
  f.kind.onchange=()=>{
   for(const kind of ['static','rule']){
    const panel=$('#'+kind+'-group');
    panel.hidden=panel.disabled=kind!==f.kind.value;
   }
  };
  f.kind.onchange();form.oninput=clear;
  form.onsubmit=e=>{
   e.preventDefault();
   const status=form.querySelector('[role=status]');
   clear();status.textContent='';
   let policy;
   try{policy=JSON.parse(f.policy.value);}catch{status.textContent='Enter valid JSON for the policy.';return;}
   const item={id:f.identifier.value.trim(),priority:Number(f.priority.value),parent:f.parent.value,kind:f.kind.value,policy};
   if(item.kind==='static')item.hosts=[...f.servers.selectedOptions].map(o=>o.value);
   else{
    item.match=f.match.value;
    item.conditions=[...$('#group-rules').children].map(r=>{
     const op=r.querySelector('[name=operator]').value,value=r.querySelector('input').value.trim();
     let input=value;
     if(op==='in'){
      try{input=value.startsWith('[')?JSON.parse(value):value.split(',').map(v=>v.trim());}
      catch{status.textContent='Enter a valid list of alternatives.';}
     }
     return {field:r.querySelector('[name=attribute]').value,op,value:input};
    });
    if(status.textContent)return;
   }
   const draft=groups.slice();draft[index<0?groups.length:index]=item;
   review(draft,'Review changes',true,$('#group-review'));
  };
  form.querySelector('h3').focus();
 }
 function review(draft,title,canSave=true,box=$('#group-work')){
  box.innerHTML=`<h3 tabindex="-1">${esc(title)}</h3><label>Effective policy for<select id="group-host">${options||option('','No active servers')}</select></label><div id="group-result" aria-live="polite"></div>`;
  const picker=$('#group-host'),output=$('#group-result');
  let ticket=0;
  picker.onchange=async()=>{
   const current=++ticket,body={groups:draft,expected_revision:revision,host_id:picker.value};
   output.textContent='Checking membership…';
   try{
    const data=await api(path+'/review','POST',body);
    if(!request.active()||!output.isConnected||current!==ticket)return;
    const host=data.host;
    output.innerHTML=`${host?`<p>Matches ${host.groups.map(esc).join(', ')||'no groups'}</p>
     <ul>${Object.entries(host.policy).map(([k,v])=>`<li>${esc(k)} = ${esc(String(v.value))} · from ${esc(v.source)}</li>`).join('')}</ul>
     ${host.conflicts.map(c=>`<p class="notice">Conflict on ${esc(c.key)} · ${c.groups.map(esc).join(', ')}. Key left unset.</p>`).join('')}`:''}
     ${data.changes.map(c=>`<p>${esc(c.id)} · ${c.added} added · ${c.removed} removed</p>`).join('')}
     ${canSave?table(data.membership)+'<button class="primary" id="save-groups">Save reviewed changes</button>':''}`;
    if(canSave)output.querySelector('button').onclick=async event=>{
     const controls=[...root.querySelectorAll('button,input,select,textarea')].filter(node=>!node.disabled);
     controls.forEach(node=>{node.disabled=true;});
     try{
      const result=await api(path,'PUT',{...body,review:data.review});
      if(!request.active())return;
      groups=result.groups;revision=result.revision;directory(result);toast('Asset groups saved');
     }catch(error){output.textContent=error.message;controls.forEach(node=>{node.disabled=false;});}
    };
   }catch(error){if(current===ticket)output.textContent=error.message;}
  };
  picker.onchange();if(canSave)box.querySelector('h3').focus();
 }
 directory(saved);
}
