'use strict';
const assessmentOffsets=new Map();

async function requestInvestigationRetriage(id){
 const view=renderRevision,session=sessionRevision,startedModal=modalRevision;
 try{
  const data=await api('/investigations/'+encodeURIComponent(id)+'/history');
  if(view!==renderRevision||session!==sessionRevision||startedModal!==modalRevision)return;
  const current=data.current;
  if(!current.can_retriage)return toast('Only completed assessments on active servers can be re-triaged. Pending or failed work uses Retry.');
  modal('Request fresh AI triage',`<p>Investigate <strong class="assessment-artifact">${esc(current.executable)}</strong> again on ${esc(hostName(current.host_id))}? The saved ${esc(current.verdict)} result stays in Assessment history. This queues a new investigation, may incur provider charges, and does not approve any response.</p><p class="help">This requests fresh work for this observation only. AI pause, data sharing, saved model and admission limits still apply. No fleet trust is changed.</p><form id="retriage-form"><label>Reason<textarea name="reason" minlength="10" maxlength="4000" required></textarea></label>${current.approved?'<label class="check"><input name="withdraw" type="checkbox" required>I withdraw this behavior’s current approval until it is reviewed again.</label>':''}<button class="primary">Queue fresh triage</button></form>`);
  const form=$('#retriage-form'),dialog=modalRevision;
  const active=()=>form.isConnected&&dialog===modalRevision&&view===renderRevision&&session===sessionRevision;
  form.onsubmit=async event=>{
   event.preventDefault();const button=form.querySelector('button');if(button.disabled)return;button.disabled=true;
   try{
    const values=new FormData(form);
    const result=await api('/investigations/'+encodeURIComponent(id)+'/retriage','POST',{expected_revision:current.revision,reason:values.get('reason'),withdraw_approval:values.has('withdraw')});
    if(!active())return;$('#modal').close();toast(result.detail);await render();
   }catch(error){if(active())toast(error.message);}finally{if(active())button.disabled=false;}
  };
 }catch(error){if(view===renderRevision&&session===sessionRevision)toast(error.message);}
}

const RETRIAGE_COMPLETE=['low','medium','high','unknown'];
function retriageEligible(row){return RETRIAGE_COMPLETE.includes(row.verdict)&&/^[a-f0-9]{64}$/.test(row.revision||'');}
// The endpoint accepts at most 50 items, so a selection kept across pages stops there.
const RETRIAGE_SELECTION_LIMIT=50;
const retriageSelections=new Map();
// One selection per Investigations view (fleet or one server), discarded when the session changes.
function retriageSelection(key){let entry=retriageSelections.get(key);if(!entry||entry.session!==sessionRevision){entry={session:sessionRevision,items:new Map()};retriageSelections.set(key,entry);}return entry.items;}
// A returning row whose revision or verdict changed is no longer the state the administrator selected.
function reconcileRetriageSelection(key,rows){const items=retriageSelection(key);for(const row of rows){const item=items.get(row.id);if(item&&(!retriageEligible(row)||item.expected_revision!==row.revision))items.delete(row.id);}return items;}
function retriageCheckbox(row,selection=new Map()){return `<label class="check retriage-select"><input type="checkbox" data-retriage-select data-id="${esc(row.id)}" data-revision="${esc(row.revision)}" data-approved="${row.approved?'true':'false'}" data-executable="${esc(row.evidence?.executable||row.id)}" data-host="${esc(row.host_id)}"${selection.has(row.id)?' checked':''}>Select for Re-triage</label>`;}
function bulkRetriageBar(){return `<div class="actions retriage-bulk" data-admin><button type="button" id="bulk-retriage" disabled aria-describedby="bulk-retriage-help bulk-retriage-scope">Re-triage selected (<span id="bulk-retriage-count">0</span>)</button><button type="button" id="bulk-retriage-all">Select all matching</button><button type="button" id="bulk-retriage-clear" disabled>Clear selection</button><span class="help" id="bulk-retriage-help">Select completed investigations to request fresh AI triage for all of them at once. The selection is kept across pages and filters in this view, up to ${RETRIAGE_SELECTION_LIMIT}.</span><span class="help" id="bulk-retriage-scope" role="status"></span></div>`;}
function bindBulkRetriage(root,key='fleet',cachedOnly=false){
 const button=root.querySelector('#bulk-retriage');if(!button)return;
 const items=retriageSelection(key);
 const clear=root.querySelector('#bulk-retriage-clear'),scope=root.querySelector('#bulk-retriage-scope'),boxes=()=>[...root.querySelectorAll('[data-retriage-select]')];
 const sync=()=>{
  const count=items.size,visible=new Set(boxes().map(box=>box.dataset.id)),elsewhere=[...items.keys()].filter(id=>!visible.has(id)).length,full=count>=RETRIAGE_SELECTION_LIMIT;
  root.querySelector('#bulk-retriage-count').textContent=count;button.disabled=!count;clear.disabled=!count;
  boxes().forEach(box=>{box.disabled=full&&!box.checked;});
  const all=root.querySelector('#bulk-retriage-all');if(all)all.disabled=full;
  scope.textContent=[elsewhere?`${elsewhere} selected on other pages or filters.`:'',full?`Selection limit reached: at most ${RETRIAGE_SELECTION_LIMIT} investigations can be re-triaged at once.`:''].filter(Boolean).join(' ');
 };
 boxes().forEach(box=>{box.onchange=()=>{
  if(box.checked){if(items.size>=RETRIAGE_SELECTION_LIMIT&&!items.has(box.dataset.id))box.checked=false;else items.set(box.dataset.id,{id:box.dataset.id,expected_revision:box.dataset.revision,approved:box.dataset.approved==='true',executable:box.dataset.executable,host_id:box.dataset.host});}
  else items.delete(box.dataset.id);
  sync();
 };});
 clear.onclick=()=>{items.clear();boxes().forEach(box=>{box.checked=false;});sync();};
 button.onclick=()=>requestBulkRetriage([...items.values()],()=>items.clear());
 // Fill the selection from every page of this view (and filter) without visiting each page.
 // The server returns only rows Re-triage would accept now, each with its exact revision.
 const all=root.querySelector('#bulk-retriage-all'),session=sessionRevision;
 if(all)all.onclick=async()=>{
  all.disabled=true;
  try{
   const query=[key!=='fleet'?'host_id='+encodeURIComponent(key):'',cachedOnly?'cached=true':''].filter(Boolean).join('&');
   const found=await api('/investigations/retriage-candidates'+(query?'?'+query:''));
   if(session!==sessionRevision||!root.isConnected)return;
   const shown=new Map(boxes().map(box=>[box.dataset.id,box.dataset.revision]));
   let added=0,skipped=0,changed=0;
   for(const item of found.items){
    if(items.has(item.id))continue;
    // A row on this page that changed since it loaded is left for the administrator to review.
    if(shown.has(item.id)&&shown.get(item.id)!==item.expected_revision){changed++;continue;}
    if(items.size>=RETRIAGE_SELECTION_LIMIT){skipped++;continue;}
    items.set(item.id,{id:item.id,expected_revision:item.expected_revision,approved:!!item.approved,executable:item.executable||item.id,host_id:item.host_id});added++;
   }
   boxes().forEach(box=>{box.checked=items.has(box.dataset.id);});
   sync();
   const notes=[found.items.length?`Added ${added} matching investigation(s) to the selection.`:'No investigation in this view can be re-triaged right now.'];
   if(changed)notes.push(`${changed} investigation(s) on this page changed since it loaded and were not selected. Reload the page to review them.`);
   if(skipped||found.more)notes.push(`More investigations match than can be re-triaged at once (at most ${RETRIAGE_SELECTION_LIMIT}). Re-triage this selection, then select again for the rest.`);
   scope.textContent=[scope.textContent,...notes].filter(Boolean).join(' ');
  }catch(error){if(root.isConnected)scope.textContent=`Could not select matching investigations: ${error.message}`;}
  finally{if(root.isConnected)all.disabled=items.size>=RETRIAGE_SELECTION_LIMIT;}
 };
 sync();
}
function requestBulkRetriage(selected,onQueued=()=>{}){
 if(!selected.length)return;
 const view=renderRevision,session=sessionRevision,approved=selected.filter(item=>item.approved).length;
 const list=selected.slice(0,10).map(item=>`<li><strong class="assessment-artifact">${esc(item.executable)}</strong> · ${esc(hostName(item.host_id))}${item.approved?' · approved':''}</li>`).join('')+(selected.length>10?`<li>and ${selected.length-10} more</li>`:'');
 modal('Request fresh AI triage for selected investigations',`<p>Investigate these ${selected.length} selected investigation(s) again? Each saved result stays in its Assessment history. This queues new investigations, may incur provider charges, and does not approve any response.</p><ul class="retriage-bulk-list">${list}</ul><p class="help">All or nothing: if any selected item changed or cannot be re-triaged, nothing is queued. AI pause, data sharing, saved model and admission limits still apply when the work runs. No fleet trust is changed.</p><form id="bulk-retriage-form"><label>Reason<textarea name="reason" minlength="10" maxlength="4000" required></textarea></label>${approved?`<label class="check"><input name="withdraw" type="checkbox" required>I withdraw the current approval of ${approved} selected behavior(s) until they are reviewed again.</label>`:''}<button class="primary">Queue fresh triage for ${selected.length}</button></form>`);
 const form=$('#bulk-retriage-form'),dialog=modalRevision;
 const active=()=>form.isConnected&&dialog===modalRevision&&view===renderRevision&&session===sessionRevision;
 form.onsubmit=async event=>{
  event.preventDefault();const button=form.querySelector('button');if(button.disabled)return;button.disabled=true;
  try{
   const values=new FormData(form);
   const result=await api('/investigations/retriage','POST',{items:selected.map(({id,expected_revision})=>({id,expected_revision})),reason:values.get('reason'),withdraw_approval:values.has('withdraw')});
   onQueued();
   if(!active())return;$('#modal').close();toast(result.detail);await render();
  }catch(error){if(active())toast(error.message);}finally{if(active())button.disabled=false;}
 };
}

function requestKnownGoodRevocation(fingerprint,version,linked){
 const view=renderRevision,session=sessionRevision;
 modal('Revoke fleet safe candidate',`<p>Stop all future reuse of exact fingerprint <code class="known-good-fingerprint">${esc(fingerprint)}</code>? ${esc(linked)} linked assessment(s) will be marked for review without changing their saved results.</p><p class="help">This does not re-run AI, remove historical evidence, approve a response or suppress deterministic protection. Do not enter credentials or raw endpoint evidence.</p><form id="known-good-revoke-form"><label>Reason<textarea name="reason" minlength="10" maxlength="1000" required></textarea></label><label class="check"><input name="confirm" type="checkbox" required>I understand this invalidates the candidate across the fleet.</label><button class="primary">Revoke fleet candidate</button></form>`);
 const form=$('#known-good-revoke-form'),dialog=modalRevision;
 const active=()=>form.isConnected&&dialog===modalRevision&&view===renderRevision&&session===sessionRevision;
 form.onsubmit=async event=>{
  event.preventDefault();const button=form.querySelector('button');if(button.disabled)return;button.disabled=true;
  try{
   const values=new FormData(form);
   const result=await api('/ai/known-good/'+encodeURIComponent(fingerprint)+'/revoke','POST',{expected_version:Number(version),reason:values.get('reason')});
   if(!active())return;$('#modal').close();toast(result.detail);await render();
  }catch(error){if(active())toast(error.message);}finally{if(active())button.disabled=false;}
 };
}

function requestKnownGoodReview(fingerprint,version,revokedAt,linked){
 const view=renderRevision,session=sessionRevision;
 modal('Record fleet candidate review',`<p>Record that you reviewed the ${esc(linked)} assessment(s) linked to revoked fingerprint <code class="known-good-fingerprint">${esc(fingerprint)}</code>?</p><p class="help">The candidate stays revoked. This does not reactivate reuse, approve a behavior, change any saved result or authorize a response. If more assessments become linked later, review is required again. Do not enter credentials or raw endpoint evidence.</p><form id="known-good-review-form"><label>Review note<textarea name="note" minlength="10" maxlength="1000" required></textarea></label><label class="check"><input name="confirm" type="checkbox" required>I reviewed the linked assessments for this revocation.</label><button class="primary">Record review</button></form>`);
 const form=$('#known-good-review-form'),dialog=modalRevision;
 const active=()=>form.isConnected&&dialog===modalRevision&&view===renderRevision&&session===sessionRevision;
 form.onsubmit=async event=>{
  event.preventDefault();const button=form.querySelector('button');if(button.disabled)return;button.disabled=true;
  try{
   const values=new FormData(form);
   const result=await api('/ai/known-good/'+encodeURIComponent(fingerprint)+'/review','POST',{expected_version:Number(version),expected_revoked_at:Number(revokedAt),note:values.get('note')});
   if(!active())return;$('#modal').close();toast(result.detail);await render();
  }catch(error){if(active())toast(error.message);}finally{if(active())button.disabled=false;}
 };
}

function assessmentContextCoverage(item){
 const details=item.snapshot?.investigation?.details,context=details?.context;
 const labels={original_observation_process_not_identified:'The original observation’s process is not identified.',package_authentication_missing:'Package ownership is not authenticated vendor provenance.',configuration_not_collected:'Relevant configuration is not collected.',startup_not_collected:'Startup and trigger context is not collected.',network_history_not_collected:'Historical network behavior is not collected.',arguments_and_environment_not_collected:'Arguments and environment are not collected.',script_execution_not_attested:'Script file identity does not attest executed content.',memory_not_attested:'Process memory is not attested.',artifact_coverage_incomplete:'Some script or mapped-file identities are unavailable.'};
 if(details?.version!==2||details.identity_verified!==true||context?.version!==1||!Array.isArray(context.coverage?.gaps))return '<section class="notice"><h3>Follow-up context unavailable</h3><p>No identity-bound context is recorded for this result. A follow-up may not have been requested, the helper may predate context collection, or the process could not be verified. This result is ineligible for fleet reuse.</p></section>';
 const artifacts=Array.isArray(context.artifacts)?context.artifacts:[],verified=artifacts.filter(a=>a?.identity_verified===true).length;
 const recorded=context.coverage.scope==='recorded_process_identity'&&!context.coverage.gaps.includes('original_observation_process_not_identified');
 return `<section class="notice assessment-context"><h3>Follow-up context sampled</h3><p>${recorded?'The recorded process identity was found and rechecked.':'One current matching executable was sampled and rechecked; the original observation is not identified.'} This does not certify safety. <strong>Fleet reuse unavailable.</strong></p><dl class="ai-run-facts"><div><dt>Context collected</dt><dd>${date(item.snapshot.investigation.collected)}</dd></div><div><dt>${recorded?'Recorded':'Sampled'} PID</dt><dd>${esc(context.process?.pid)}</dd></div><div><dt>Start identity</dt><dd>${esc(context.process?.start_ticks)}</dd></div><div><dt>Effective UID</dt><dd>${esc(context.credentials?.Uid?.[1])}</dd></div><div><dt>Artifact identities</dt><dd>${verified} / ${artifacts.length} verified</dd></div></dl><details><summary>Context coverage gaps</summary><ul>${context.coverage.gaps.map(g=>`<li>${esc(labels[g]||g)}</li>`).join('')}</ul><p class="help">Matching before/after samples are not an atomic snapshot. Evidence relies on the target kernel and local files.</p></details></section>`;
}

function assessmentKnownGood(item){
 const value=item.known_good;
 if(!value)return '<section class="notice"><h3>Fleet match readiness unavailable</h3><p>This assessment predates canonical fingerprint evaluation. It is not reusable across servers.</p></section>';
 const revoke=value.published?`<button data-admin data-action="revoke-known-good" data-fingerprint="${esc(value.fingerprint)}" data-version="${esc(value.version)}" data-linked="${esc(value.linked_assessments||1)}">Revoke fleet candidate</button>`:'';
 if(value.eligible&&value.active===false&&value.review_completed_at&&!value.review_required){return `<section class="notice assessment-known-good"><h3>Fleet candidate revoked · review recorded</h3><p>Fingerprint v${esc(value.version)} <code>${esc(value.fingerprint)}</code> was revoked by ${esc(value.revoked_by||'an administrator')} on ${date(value.revoked_at)} and stays revoked. ${esc(value.review_completed_by)} recorded review of ${esc(value.reviewed_linked_assessments)} linked assessment(s) on ${date(value.review_completed_at)}.</p><pre class="ai-run-message">${esc(value.review_note)}</pre><details><summary>Revocation reason</summary><pre class="ai-run-message">${esc(value.revoked_reason||'No revocation reason recorded.')}</pre></details><p class="help">The review approves nothing, does not reactivate reuse and does not authorize a response. Re-triage requests a fresh provider assessment under current controls.</p></section>`;}
 if(value.review_required){const record=value.eligible&&value.active===false?`<button data-admin data-action="review-known-good" data-fingerprint="${esc(value.fingerprint)}" data-version="${esc(value.version)}" data-revoked-at="${esc(value.revoked_at)}" data-linked="${esc(value.linked_assessments||0)}">Record review</button>`:'';const source=value.reused?`<a class="button" href="#investigations/item/${encodeURIComponent(value.source_subject)}/history/${encodeURIComponent(value.source_assessment_id)}">Review original assessment</a>`:'';const contradiction=value.contradiction_assessment_id?`<a class="button" href="#investigations/item/${encodeURIComponent(value.contradiction_subject)}/history/${encodeURIComponent(value.contradiction_assessment_id)}">Review contradictory assessment</a>`:'';return `<section class="notice assessment-known-good"><h3>Fleet candidate revoked · review required</h3><p>Fingerprint v${esc(value.version)} <code>${esc(value.fingerprint)}</code> was revoked by ${esc(value.revoked_by||'an administrator')} on ${date(value.revoked_at)}. Future exact matches cannot reuse it. ${esc(value.linked_assessments||0)} linked assessment(s) retain their original result but now require review.</p>${contradiction?`<p>A retained ${esc(value.contradiction_risk)}-risk provider result contradicted this exact verified context. The result is advisory and does not authorize a response.</p>`:''}<pre class="ai-run-message">${esc(value.revoked_reason||'No revocation reason recorded.')}</pre>${source||contradiction||record?`<p>${source} ${contradiction} ${record}</p>`:''}<p class="help">This historical result is unchanged and does not authorize a response. Re-triage requests a fresh provider assessment under current controls.</p></section>`;}
 if(value.reused){const source=`#investigations/item/${encodeURIComponent(value.source_subject)}/history/${encodeURIComponent(value.source_assessment_id)}`;return `<section class="notice assessment-known-good"><h3>Reused exact safe candidate</h3><p>Mr Patchy matched the complete verified context to fingerprint v${esc(value.version)} <code>${esc(value.fingerprint)}</code> from assessment <code>${esc(value.source_assessment_id)}</code> on ${esc(hostName(value.source_host_id))}. No provider request was sent for this assessment. <strong>This advisory result grants no approval and authorizes no response.</strong></p><p><a class="button" href="${source}">Review original assessment</a> ${revoke}</p><p class="help">Original candidate recorded ${date(value.source_created)}. Re-triage bypasses reuse and remains subject to AI pause, sharing and admission controls.</p></section>`;}
 if(value.eligible&&value.published){return `<section class="notice assessment-known-good"><h3>Published safe candidate</h3><p>The complete verified context produced fingerprint v${esc(value.version)} <code>${esc(value.fingerprint)}</code> and its minimal provenance is durably recorded. <strong>This candidate has not been reused and grants no approval.</strong> Contradiction review remains a separate safeguard.</p>${revoke}</section>`;}
 if(value.eligible){return `<section class="notice assessment-known-good"><h3>Canonical match candidate</h3><p>The verified context produced fingerprint v${esc(value.version)} <code>${esc(value.fingerprint)}</code>. <strong>No safe candidate has been durably published or reused.</strong> Publication, lookup, revocation and contradiction review remain separate safeguards.</p></section>`;}
 const reasons=Array.isArray(value.reasons)?value.reasons:[];
 return `<section class="notice assessment-known-good"><h3>Fleet match unavailable</h3><p>This result remains host-specific and cannot avoid a provider investigation.</p>${reasons.length?`<details><summary>Why this is a cache miss</summary><ul>${reasons.map(reason=>`<li>${esc(reason.detail||reason.code||'Incomplete evidence')}</li>`).join('')}</ul></details>`:''}<p class="help">A hash, filename, low-risk result, or locally reported package owner is never sufficient by itself.</p></section>`;
}

async function investigationAssessmentPage(revision,context,base){
 const root=context?.root||$('#content'),view=context?'servers':'investigations';
 if(!isAdmin()){root.innerHTML=PatchyUI.error('Administrator access required','Assessment history contains retained evidence.');return;}
 const raw=location.hash.slice((base+'/item/').length).split('/');let id,record;
 try{id=decodeURIComponent(raw[0]||'');record=decodeURIComponent(raw[2]||'');}catch{id='';}
 const back=`<a class="button" href="${investigationListAddress.get(context?.hostId||'fleet')||base}">← Investigations</a>`;
 if(!id||id.length>64||id.includes('/')||raw[1]!=='history'||record.length>36){root.innerHTML=PatchyUI.error('Invalid assessment link','Return to investigations and select a saved assessment.',back);return;}
 const historyBase=base+'/item/'+encodeURIComponent(id)+'/history';
 const scope=context?'&host_id='+encodeURIComponent(context.hostId):'';
 const key=(context?.hostId||'fleet')+':'+id,offset=assessmentOffsets.get(key)||0;
 let data,item;
 try{
  data=await api('/investigations/'+encodeURIComponent(id)+'/history?offset='+offset+scope);
  if(record)item=await api('/investigations/'+encodeURIComponent(id)+'/history/'+encodeURIComponent(record)+'?'+scope.slice(1));
 }catch(error){if(currentView(revision,view)&&root.isConnected)root.innerHTML=PatchyUI.error('Unable to open assessment history',esc(error.message),back+'<button id="retry-assessment-view">Retry</button>');const retry=root.querySelector('#retry-assessment-view');if(retry)retry.onclick=render;return;}
 if(!currentView(revision,view)||!root.isConnected)return;
 const current=data.current;
 document.title='Assessment history · Mr Patchy';$('#breadcrumb').textContent+=' / Assessment history';
 const intro=(context?'':heading('Process assessment history','Retained process assessments and explicit refresh requests.'))+back+`<section class="card assessment-summary"><h2>Assessment history</h2><p><code>${esc(current.executable)}</code></p><p>Current behavior on ${esc(hostName(current.host_id))} · ${badge(current.approved?'approved':current.verdict)}</p><p class="help">Saved assessments are advisory. History never approves a behavior, certifies safety or changes fleet trust. Older results captured before retained history have no verified model/input binding.</p>${current.refresh?.id?`<p class="notice">Fresh triage requested by ${esc(current.refresh.actor)} · ${date(current.refresh.created)}. Previous result retained; failed attempts use the existing retry workflow.${current.approved?' A subsequent approval holds this refresh; revoke that approval to resume.':''}</p>`:''}${current.can_retriage?`<button data-action="retriage-investigation" data-id="${esc(id)}">Re-triage</button>`:''}</section>`;
 if(item){
  const explanation=item.source==='legacy'?item.result.saved_analysis:item.result.explanation;
  const reused=item.source==='known_good',provider=item.source==='ai';
  root.innerHTML=intro+`<a class="button" href="${historyBase}">← Assessment list</a><section class="card"><h2>${item.source==='legacy'?'Preserved legacy result':reused?'Reused exact-match assessment':'Recorded AI assessment'}</h2><dl class="ai-run-facts"><div><dt>Recorded</dt><dd>${date(item.created)}</dd></div><div><dt>Risk</dt><dd>${esc(item.result.risk)}</dd></div><div><dt>Requested model</dt><dd>${esc(item.model||'Not recorded')}</dd></div><div><dt>Assessment ID</dt><dd><code>${esc(item.id)}</code></dd></div></dl><pre class="ai-run-message">${esc(explanation||'No explanation saved.')}</pre>${provider||reused?`<h3>Recommended checks</h3><pre class="ai-run-message">${esc(item.result.recommended_checks)}</pre>`:'<p class="notice">Preserved at refresh request time, not a reconstructed original assessment timestamp. Original model, run and exact inputs are unavailable.</p>'}${item.refresh?.id?`<p class="help">Refresh requested by ${esc(item.refresh.actor)} · ${date(item.refresh.created)}${item.refresh.withdrew_approval?' · Prior approval explicitly withdrawn':''}</p><pre class="ai-run-message">${esc(item.refresh.reason)}</pre>`:''}${assessmentContextCoverage(item)}${assessmentKnownGood(item)}<details><summary>Evidence snapshot and supplied inputs</summary>${provider||reused?`<p class="help assessment-policy">Recorded policy digest: <code>${esc(item.policy_hash)}</code>. ${reused?'No provider input was sent; the exact candidate context was revalidated locally.':'Inputs retain their original collection limits; this is not verified fleet-wide matching.'}</p>`:''}<pre class="ai-run-message">${esc(JSON.stringify({snapshot:item.snapshot,inputs:item.inputs},null,2))}</pre></details>${item.run_id?`<a class="button" href="${context?serverLink(context.hostId,'ai'):'#ai-logs'}/run/${encodeURIComponent(item.run_id)}/summary">Original run diagnostics</a><p class="help">Diagnostics may expire under normal retention. This assessment and evidence remain available.</p>`:''}</section>`;
  loadKnownGoodLinks(root,item.known_good,revision,view);
 }else{
  root.innerHTML=intro+`<section class="card">${data.items.length?`<div class="table-wrap"><table><thead><tr><th>Recorded</th><th>Source</th><th>Risk</th><th>Requested model</th><th></th></tr></thead><tbody>${data.items.map(r=>`<tr><td>${date(r.created)}</td><td>${esc(r.source==='legacy'?'Preserved legacy result':r.source==='known_good'?'Exact-match reuse':'AI assessment')}</td><td>${badge(r.risk)}</td><td>${esc(r.model||'Not recorded')}</td><td><a class="button" href="${historyBase}/${encodeURIComponent(r.id)}">Review assessment</a></td></tr>`).join('')}</tbody></table></div>`:empty('No retained assessments yet','History starts with the next completed triage or a preserved result when Re-triage is requested. Existing AI diagnostics remain separate.')}</section><div class="actions"><button id="assessment-previous" ${offset?'':'disabled'}>Previous assessments</button><button id="assessment-next" ${data.more?'':'disabled'}>Next assessments</button></div>`;
  root.querySelector('#assessment-previous').onclick=()=>{assessmentOffsets.set(key,Math.max(0,offset-20));render();};root.querySelector('#assessment-next').onclick=()=>{assessmentOffsets.set(key,offset+20);render();};
 }
}
// Fleet views share the same API, escaping, role and modal helpers as app.js.
function assessmentCell(value){
 if(!value)return '—';
 const scored=value.state==='complete'&&Number.isInteger(value.score);
 return `<details class="package-assessment"><summary>${scored?`<span class="score ${value.score>=80?'urgent':value.score>=60?'important':''}">${value.score}<small>/100</small></span>`:badge(value.state)} <span>${value.historical?'Historical AI score':scored?'Why this score':'Details'}</span></summary><p>${esc(value.explanation)}</p>${value.historical?`<p class="help">Assessed update: ${esc(value.from_version)} → ${esc(value.to_version)}. This is a saved update-importance assessment, not a current security verdict.</p>`:''}${value.limitations?`<p class="help">${esc(value.limitations)}</p>`:''}${value.next_at?`<p class="help">Next eligible scoring attempt: ${date(value.next_at)}. The saved package evidence remains queued.</p>`:''}${scored?`<small>${esc(value.confidence)} confidence · ${esc(value.model)} · ${date(value.completed)}</small>`:''}</details>`;
}
function installationCell(value){
 if(!value)return '—';
 return `<strong>${value.at?date(value.at):esc(value.state==='unscheduled'?'Not scheduled':value.state==='installing'?'In progress':value.state==='blocked'?'Blocked':'Waiting')}</strong><small>${esc(value.schedule||value.state)}</small><details><summary>Timing details</summary><p class="help">${esc(value.reason)}</p>${value.at?'<p class="help">Estimated earliest start, not a guaranteed completion time.</p>':''}</details>`;
}
// Describes the admission control that actually gates new AI work. The legacy
// hourly limit applies only in legacy mode; other modes must not advertise it.
function aiAdmissionControl(status){
 const count=value=>Number.isSafeInteger(value)&&value>=0?value:'Unavailable';
 const admission=status?.admission||{mode:'legacy'};
 if(['rate','rate_and_daily'].includes(admission.mode))return `${count(admission.rate_per_hour)} shared starts/hour`+(admission.mode==='rate_and_daily'?' + daily spend cap':'');
 if(admission.mode==='unthrottled')return 'Unthrottled by Mr Patchy';
 if(admission.mode==='daily_cap')return 'Daily spend cap';
 return `${count(status?.recent_attempts||0)} / ${count(status?.hourly_limit)} legacy attempts`;
}
// Shared AI start gates (#727): renders the administrator-only control snapshot
// from /api/settings/ai-control-status (#546). Display-only; never a promise that
// a specific call will start.
const AI_GATE_LABELS={paused:'Workspace AI paused',disabled:'Central AI disabled',configuration:'Configuration incomplete',credential:'Saved API key unreadable',pricing:'Verified pricing unavailable',provider_backoff:'Shared provider backoff',rate_throttle:'Smooth-rate throttle',daily_cap:'Daily spend cap',daily_cap_below_minimum:'Daily cap below smallest call'};
const aiGateTime=value=>Number.isFinite(value)&&value>0?date(value):null;
function aiGateItems(blockers){
 return blockers.map(blocker=>{
  const code=typeof blocker?.code==='string'?blocker.code:'unknown';
  const next=aiGateTime(blocker?.next_at),recheck=aiGateTime(blocker?.recheck_at);
  const timing=next?`Next eligible ${next}`:recheck?`Recheck at ${recheck}. This is not a promised start`:'No scheduled end. An administrator must change this';
  const settingsLink=code==='paused'?' <a href="#settings/ai">Open AI settings</a>':'';
  return `<li><strong>${esc(AI_GATE_LABELS[code]||code.replaceAll('_',' '))}</strong> · ${esc(blocker?.message||'')}<br><small>${esc(timing)}.</small>${settingsLink}</li>`;
 }).join('');
}
function hasAiGateSnapshot(snapshot){
 return snapshot&&!snapshot.unavailable&&typeof snapshot.can_start_now==='boolean'&&Array.isArray(snapshot.blockers);
}
function aiControlGates(snapshot){
 const head=state=>`<div class="card-head"><h2 id="ai-control-gates-title">Shared AI start gates</h2>${badge(state)}</div>`;
 if(!hasAiGateSnapshot(snapshot)){
  return head('unavailable')+`<p class="notice" role="status">Shared AI start gates are unavailable right now. The rest of the queue status is unaffected, and an unavailable snapshot never means AI work may start.</p><div class="actions"><button type="button" data-ai-control-retry>Retry start gates</button></div>`;
 }
 const limitations=Array.isArray(snapshot.limitations)&&snapshot.limitations.length?`<ul class="help">${snapshot.limitations.map(item=>`<li>${esc(item)}</li>`).join('')}</ul>`:'';
 const refresh=`<div class="actions"><button type="button" data-ai-control-retry>Refresh start gates</button></div>`;
 const purposes=aiPurposeLimits(snapshot.purpose_limits,aiGateTime);
 if(snapshot.can_start_now&&!snapshot.blockers.length){
  return head('open')+`<p>All shared global gates are open now. Queued work can start when a worker slot is free, subject to the remaining checks below.</p>${purposes}${limitations}${refresh}`;
 }
 const items=aiGateItems(snapshot.blockers);
 const nextStart=aiGateTime(snapshot.next_start_at);
 const summary=nextStart?`<p><strong>Next eligible start:</strong> ${nextStart}. This is the latest time among the blocking gates. Work may still wait after it.</p>`:`<p><strong>No automatic next start.</strong> At least one hold has no scheduled end, or its time is only a recheck boundary.</p>`;
 return head('blocked')+`<p>New AI provider calls are held by ${snapshot.blockers.length} shared ${snapshot.blockers.length===1?'gate':'gates'}. Queued work stays queued until the gates open.</p><ul>${items}</ul>${summary}${purposes}${limitations}${refresh}`;
}
// Legacy per-purpose hourly allowances (#860). Each holds only its own purpose.
const AI_PURPOSE_LABELS={triage:'Process triage',update_scoring:'Update scoring',automatic_plans:'Automatic incident and startup plans'};
function aiPurposeLimits(limits,when){
 if(!Array.isArray(limits)||!limits.length)return '';
 const count=value=>Number.isSafeInteger(value)&&value>=0?String(value):'Unavailable';
 const rows=limits.map(item=>{
  const purpose=typeof item?.purpose==='string'?item.purpose:'unknown';
  const label=AI_PURPOSE_LABELS[purpose]||purpose.replaceAll('_',' ');
  const used=`${count(item?.used)} of ${count(item?.limit)} in the last hour`;
  let state;
  if(item?.state==='disabled')state='Disabled in Settings, so this allowance is not in use';
  else if(item?.state==='available')state='Allowance available';
  else{const next=when(item?.next_at);state=next?`Allowance used up. Next eligible ${next}`:'Allowance used up. No scheduled reopening';}
  return `<li><strong>${esc(label)}</strong> · ${esc(used)}<br><small>${esc(state)}.</small></li>`;
 }).join('');
 return `<h3>Legacy hourly allowances</h3><p class="help">This installation still uses the legacy per-purpose hourly limits. Each one holds only its own purpose and is not one of the shared gates above.</p><ul data-ai-purpose-limits>${rows}</ul>`;
}
async function loadAiControlGates(root,revision,view='investigations'){
 const section=root.querySelector('#ai-control-gates');if(!section)return;
 const token=(Number(section.dataset.request)||0)+1;section.dataset.request=String(token);
 section.setAttribute('aria-busy','true');
 let snapshot;try{snapshot=await api('/settings/ai-control-status');}catch{snapshot={unavailable:true};}
 if(!currentView(revision,view)||!section.isConnected||section.dataset.request!==String(token))return;
 section.innerHTML=aiControlGates(snapshot);section.removeAttribute('aria-busy');
 section.querySelectorAll('[data-ai-control-retry]').forEach(button=>button.onclick=()=>loadAiControlGates(root,revision,view));
}

// The fleet AI activity page shows the same admin-only start-gate snapshot as
// Investigations, so blocked reasons and the next eligible start are visible
// where deferred runs are listed. Display-only; it grants no admission.
function bindAiControlGates(root,revision){
 const toolbar=root.querySelector('.toolbar');if(!toolbar||root.querySelector('#ai-control-gates'))return;
 const section=document.createElement('section');
 section.className='card';section.id='ai-control-gates';
 section.setAttribute('aria-labelledby','ai-control-gates-title');section.setAttribute('aria-live','polite');
 section.innerHTML='<div class="card-head"><h2 id="ai-control-gates-title">Shared AI start gates</h2></div><p class="help" role="status">Loading shared AI start gates…</p>';
 toolbar.before(section);
 loadAiControlGates(root,revision,'ai-logs');
}
// Shared read-only update-scoring queue text (#917, #926) for Settings → AI and AI activity.
// Counts and times only; never a promise that a batch starts now.
function scoringQueueSummary(q, serverScoped=false){
 if(!q||!q.counts)return '<strong>Scoring queue</strong> · Unavailable right now. This never means scoring may start; shared start gates and pause still apply.';
 if(serverScoped&&q.server_inactive)return '<strong>Scoring queue</strong> · Server management is inactive. There are no eligible updates for scoring on this server.';
 if(serverScoped&&q.paused_server_updates){
  const count=q.paused_server_updates;
  return '<strong>Scoring queue</strong> · AI scoring is paused on this server. '+esc(count)+' pending update'+(count===1?' is':'s are')+' excluded from the queue.';
 }
 const c=q.counts,stopped={ai_paused:'Workspace AI is paused. Resume it in Settings → AI & models to start new scoring batches.',ai_disabled:'Central AI provider calls are disabled, so no scoring batch starts.',scoring_disabled:'Automatic update scoring is off, so no scoring batch starts.',not_configured:'A saved model and API key are required before scoring can start.'}[q.scheduler];
 return `<strong>Scoring queue</strong> · ${esc(q.current_updates)} current pending update${q.current_updates===1?'':'s'}: ${esc(c.complete)} scored · ${esc(c.running)} running · ${esc(c.eligible)} eligible now · ${esc(c.deferred)} deferred by shared admission${Number.isSafeInteger(q.budget_deferred)&&q.budget_deferred>0?` (${q.budget_deferred} waiting for daily-cap headroom)`:''} · ${esc(c.retry_wait)} waiting for the hourly retry · ${esc(c.blocked)} blocked${q.paused_server_updates?' · '+esc(q.paused_server_updates)+' on AI-paused servers (not queued)':''}.${q.unscored?'<br>Oldest unscored since '+esc(date(q.oldest_waiting_since))+(q.next_eligible_at?' · next timed eligibility '+esc(date(q.next_eligible_at)):''):''}${stopped?'<br>'+esc(stopped):''}<br><span class="help">Shared start gates, per-server pause and the daily cap still decide when a batch starts. Scores are advisory.</span>`;
}
// Daily-cap window on the Investigations worker card (#876). Display-only, from
// the same admin-only ai_budget.status payload that Settings shows.
function aiBudgetStatus(budget){
 if(!budget||budget.enabled!==true)return '';
 const usd=value=>typeof value==='string'&&/^\d{1,12}(\.\d{1,12})?$/.test(value)?'$'+value:'Unavailable';
 const when=value=>Number.isFinite(value)&&value>0?date(value):null;
 const zone=typeof budget.timezone==='string'&&budget.timezone?budget.timezone:'timezone unavailable';
 const resetAt=when(budget.next_reset);
 const reset=!resetAt?'Next reset unavailable.':budget.next_reset_authoritative===false
  ?`Configured reset ${resetAt} (${esc(zone)}) is only a recheck boundary: spend admitted before a timezone change stays counted, so headroom may not refill then.`
  :`Resets ${resetAt} (${esc(zone)}).`;
 const count=budget.unreconciled_call_count;
 const pending=Number.isSafeInteger(count)&&count>0
  ?`<p class="help" data-ai-budget-unreconciled><strong>${count} transmitted AI ${count===1?'call awaits':'calls await'} reconciliation.</strong> Oldest reservation ${when(budget.oldest_unreconciled_reservation_at)||'time unavailable'}. Their full reserved ceiling stays counted until a usage receipt reconciles them.</p>`
  :Number.isSafeInteger(count)&&count===0?'':'<p class="help" data-ai-budget-unreconciled>Calls awaiting reconciliation: Unavailable.</p>';
 const facts=[['cap',budget.cap_usd],['counted',budget.counted_usd],['settled',budget.settled_usd],['reserved',budget.reserved_usd],['uncertain',budget.uncertain_usd],['remaining',budget.remaining_usd]]
  .map(([label,value])=>`<span><strong>${esc(usd(value))}</strong> ${label}</span>`).join('');
 return `<section class="ai-budget-status" data-ai-budget-status aria-labelledby="ai-budget-status-title"><h3 id="ai-budget-status-title">Daily AI spend cap</h3><div class="status-facts">${facts}</div><p class="help">${reset} Counted includes settled, reserved and uncertain charges. Reserved covers admitted calls that are not yet reconciled. Public price estimates are not provider invoices.</p>${pending}</section>`;
}
function triageStatus(status){
 const count=value=>Number.isSafeInteger(value)&&value>=0?value:'Unavailable';
 const control=aiAdmissionControl(status);
 const spend=aiBudgetStatus(status.budget);
 const plans=status.plan_deferred_by_action;
 const hasPlanEligibility=Object.hasOwn(status,'plan_next_eligible_at');
 const planTime=hasPlanEligibility?status.plan_next_eligible_at:status.plan_next_at;
 const planTiming=Number.isFinite(planTime)&&planTime>0
  ?' · '+(hasPlanEligibility?'Advisory plans eligible after: ':'Advisory plan recorded retry: ')+date(planTime):'';
 const waitAge=seconds=>{const s=Math.max(0,Math.floor(seconds));if(s<60)return s+'s';const m=Math.floor(s/60);if(m<60)return m+'m';const h=Math.floor(m/60);if(h<48)return h+'h '+(m%60)+'m';return Math.floor(h/24)+'d '+(h%24)+'h';};
 const planDetails=plans&&status.plan_deferred>0?`<details><summary>Deferred plans by purpose</summary>
 <p class="help">Queue-ready means the job is due and server AI is active. Shared controls can still delay a start. Recorded retry times may belong to paused servers. Queued-since times are job age, not time since the latest deferral.</p>
 <ul>${[['release-plan','Release plans'],['security-plan','Incident plans'],['startup-plan','Startup plans']].map(([action,label])=>{
  const row=plans[action]||{};
  const queued=Number.isFinite(row.oldest_queued_at)&&row.oldest_queued_at>0&&row.deferred>0?` · oldest queued since ${date(row.oldest_queued_at)} (about ${waitAge(Date.now()/1000-row.oldest_queued_at)} ago)`:'';
  return `<li><strong>${label}</strong> · ${count(row.deferred)} deferred · ${count(row.ready)} queue-ready${queued}${row.next_at?' · Recorded retry '+date(row.next_at):''}</li>`;
 }).join('')}</ul></details>`:'';
 const provider=status.provider_backoff||{};const providerWait=provider.blocked?`<p class="help"><strong>Shared provider backoff:</strong> ${esc(provider.failures)} consecutive transient failure(s) · next eligible ${date(provider.next_at)}. New calls are blocked before rate or budget admission.</p>`:'';
 const leaseExpiry=status.active_lease_expires_at?`<p class="help"><strong>Earliest live lease expiry:</strong> ${date(status.active_lease_expires_at)}. If no renewal arrives, expiry permits fenced recovery; it does not prove that a provider request stopped or was not billed.</p>`:'';
 const minimum=count(status.per_server_limit_min??1),maximum=count(status.per_server_limit_max??status.per_server_limit);
 const oldestUnclaimed=status.oldest_eligible_unclaimed_observation_at;
 const unclaimedWait=Number.isFinite(oldestUnclaimed)&&oldestUnclaimed>0?`<p class="help"><strong>Oldest eligible unclaimed observation:</strong> first seen ${date(oldestUnclaimed)} (about ${waitAge(Date.now()/1000-oldestUnclaimed)} ago). This is observation age, not time since it became eligible. Shared rate, budget and provider admission and available worker capacity may still delay dispatch.</p>`:'';
 return `<div class="card"><div class="card-head"><h2>AI worker status</h2>${badge(status.reason||'unknown')}</div><p>${esc(status.message||'Refresh to see worker status.')}</p><div class="status-facts"><span><strong>${status.pending||0}</strong> pending</span><span><strong>${count(status.active)}</strong> active investigations</span><span><strong>${count(status.queued)}</strong> queued</span><span><strong>${count(status.scoring_deferred)}</strong> scoring deferred</span><span><strong>${count(status.scoring_ready)}</strong> scoring eligible now</span><span><strong>${count(status.plan_deferred)}</strong> plans deferred</span><span><strong>${count(status.plan_ready)}</strong> plans eligible now</span><span><strong>${count(status.reported_capacity)}</strong> reported AI slots</span><span><strong>${status.ready||0}</strong> investigations eligible now</span><span><strong>${count(status.eligible_unclaimed)}</strong> eligible, unclaimed</span><span><strong>${status.blocked||0}</strong> need review</span><span><strong>${count(status.budget_deferred)}</strong> daily-cap waits</span><span><strong>${status.paused||0}</strong> paused</span><span><strong>${esc(control)}</strong></span></div><p class="help">Independent investigations can run in parallel. Each server is configurable from ${minimum} to ${maximum} process investigations (default ${count(status.per_server_limit)}), still bounded by global capacity. Update scoring and advisory plans retain their exact next eligibility after a shared refusal. Reported capacity includes draining workers; it does not guarantee available capacity.</p>${spend}${providerWait}${planDetails}${leaseExpiry}${unclaimedWait}<p class="help">Worker heartbeat: ${date(status.worker_seen)}${status.retry_at?' · Next eligibility: '+date(status.retry_at):''}${status.scoring_next_at?' · Scoring: '+date(status.scoring_next_at):''}${planTiming}</p>${status.last_error?`<div class="notice">${esc(status.last_error)}</div>`:''}<div class="actions"><a href="#ai-logs" class="button" data-admin>View AI run logs</a><a href="#settings/ai" class="button" data-admin>AI settings &amp; connection test</a></div></div>`;
}
function aiMoney(amount){
 if(amount===null||amount===undefined||!Number.isFinite(Number(amount)))return 'Unavailable';
 const value=Number(amount);return value>0&&value<0.000001?'<$0.000001':'$'+value.toFixed(6);
}
function aiCost(cost){
 if(!cost)return '<strong>Unavailable</strong><small>No usage recorded</small>';
 const note=cost.in_progress?' · In progress':'';
 if(cost.status==='no_calls')return `<strong>$0.000000</strong><small>No API calls${note}</small>`;
 if(cost.status==='unavailable')return `<strong>Unavailable</strong><small>Usage or pricing missing${note}</small>`;
 return `<strong>${aiMoney(cost.estimated_usd)}</strong><small>${cost.status==='partial'?`Partial · ${cost.priced_calls} of ${cost.total_calls} calls`:'Estimated'}${note}</small>`;
}
function aiCostDetails(run){
 const cost=run.cost,calls=run.api_calls||[];
 const tokens=value=>Number.isInteger(value)?value.toLocaleString():'Unavailable';
 return `<section class="ai-cost-detail"><h2>Estimated API cost (USD)</h2><div class="ai-cost-total">${aiCost(cost)}</div><p class="help">Public token-rate estimates, not an OpenAI invoice. Partial amounts cover only priced calls. Failed responses can still incur charges. Output tokens include reasoning.</p>${calls.map(c=>`<section class="ai-call"><h3>API call ${c.number} · ${c.status==='estimated'?aiMoney(c.pricing.estimated_usd):'Cost unavailable'}</h3><p class="help">${esc(c.response_model||c.requested_model)} · ${esc(c.service_tier||'Processing tier unavailable')}</p><div class="ai-token-grid"><span>Input<strong>${tokens(c.usage.input_tokens)}</strong></span><span>Cached input<strong>${tokens(c.usage.cached_tokens)}</strong></span><span>Cache writes<strong>${tokens(c.usage.cache_write_tokens)}</strong></span><span>Output<strong>${tokens(c.usage.output_tokens)}</strong></span><span>Reasoning (included in output)<strong>${tokens(c.usage.reasoning_tokens)}</strong></span></div>${c.status==='estimated'?`<details><summary>Rates used · ${esc(c.pricing.version)}</summary><p class="help">USD per million tokens: input $${esc(c.pricing.per_million.input)} · cached input $${esc(c.pricing.per_million.cached_input)} · output $${esc(c.pricing.per_million.output)} · cache writes $${esc(c.pricing.per_million.cache_write)}${c.pricing.cache_ttl?' ('+esc(c.pricing.cache_ttl)+')':''}. Rates are saved with this call.</p></details>`:`<p class="help">${esc(c.reason)}</p>`}</section>`).join('')}${!calls.length&&run.calls?'<p class="help">No token receipts were stored for this run. Historical costs cannot be reconstructed.</p>':''}</section>`;
}
// Fetched separately (#926) so the scoring queue's exact-identity pass never delays AI activity.
async function loadAiActivityScoringQueue(root,revision,context){
 const target=root.querySelector('#ai-scoring-queue');if(!target)return;
 const query=context?'?'+new URLSearchParams({host_id:context.hostId}):'';
 let q;try{q=await api('/update-scores/status'+query);}catch{q=null;}
 if(!currentView(revision,context?'servers':'ai-logs')||!target.isConnected)return;
 target.innerHTML=scoringQueueSummary(q,Boolean(context));
}
async function aiDiagnostics(revision=renderRevision,context=null){
 const root=context?.root||$('#content');
 const base=context?serverLink(context.hostId,'ai'):'#ai-logs',parts=location.hash.slice(1).split('/'),index=context?3:1;
 if(parts[index]==='run')return aiRunPage(revision,context,base,parts.slice(index+1));
 const key=context?.hostId||'fleet',saved=aiListContext.get(key)||{purpose:'',state:'',offset:0};
 const status=context?null:await api('/investigation-status');if(!currentView(revision,context?'servers':'ai-logs')||!root.isConnected)return;
 root.innerHTML=(context?'<p class="help">AI activity linked to this server. Shared scoring batches show the whole batch cost, not a per-server charge. Older runs without a server association remain in fleet AI logs.</p>':heading('AI run logs','Persistent run stages, provider errors, retries, and worker health.')+triageStatus(status))+(isAdmin()?'<div class="notice" id="ai-scoring-queue" role="status" aria-live="polite"><strong>Scoring queue</strong> · Loading…</div>':'')+`<div class="toolbar"><label>Purpose<select id="ai-log-purpose"><option value="">All logged AI activity</option><option value="triage">Process triage</option><option value="update_scoring">Update importance</option><option value="connection_test">Connection tests</option><option value="release_configuration">Release configuration</option><option value="security_plan">Security response plans</option><option value="worker">Worker failures</option></select></label><label>State<select id="ai-log-state"><option value="">All run states</option><option value="running">Running</option><option value="complete">Complete</option><option value="error">Failed</option><option value="deferred">Deferred</option><option value="interrupted">Interrupted</option></select></label><p class="help">API keys, raw prompts and provider bodies are excluded.</p></div><p class="help">Costs are estimated in USD from returned token usage and saved public rates. Older activity and calls without usage or known pricing show Unavailable.</p><div class="card" id="ai-log-table"></div><div class="actions"><button id="ai-log-prev">Previous</button><button id="ai-log-next">Next</button></div>`;
 if(isAdmin())loadAiActivityScoringQueue(root,revision,context);
 if(!context&&isAdmin()){bindAiControlGates(root,revision);bindTriageTimingSummary(root,revision);bindTriageQueueServers(root,revision);bindTrustedVerification(root,revision);bindKnownGoodSummary(root,revision);bindKnownGoodLookups(root,revision);}
 let offset=saved.offset,ticket=0;
 const table=$('#ai-log-table'),purposeFilter=$('#ai-log-purpose'),stateFilter=$('#ai-log-state');
 purposeFilter.value=saved.purpose;stateFilter.value=saved.state;
 const load=async()=>{
  const turn=++ticket,purpose=purposeFilter.value,state=stateFilter.value;
  aiListContext.set(key,{purpose,state,offset});
  const params=new URLSearchParams({purpose,offset});
  if(state)params.set('state',state);
  if(context)params.set('host_id',context.hostId);
  try{const data=await api('/ai/runs?'+params);if(turn!==ticket||!table.isConnected)return;
 table.innerHTML=data.items.length?`<div class="table-wrap"><table><thead><tr><th>Started</th><th>Purpose / model</th><th>State</th><th>Est. API cost (USD)</th><th>Last diagnostic</th><th></th></tr></thead><tbody>${data.items.map(r=>`<tr><td>${date(r.started)}</td><td>${esc(r.purpose)}<small>${esc(r.model)} · ${r.calls} API calls${r.shared_batch?' · Shared batch':''}</small></td><td>${badge(r.state)}</td><td class="ai-cost-cell">${aiCost(r.cost)}</td><td class="log-message">${esc(r.message)}</td><td><a class="button" data-ai-run="${esc(r.id)}" href="${base}/run/${encodeURIComponent(r.id)}/summary">Inspect run</a></td></tr>`).join('')}</tbody></table></div>`:purpose||state?empty('No matching AI runs','Change the purpose or state filter to see more activity.'):empty('No AI runs recorded yet',context?'No saved AI runs are linked to this server yet. Older unlinked activity is available in fleet AI logs.':'Check worker status above. Disabled or misconfigured AI does not send requests.');
 $('#ai-log-prev').disabled=offset===0;$('#ai-log-next').disabled=!data.more;

 }catch(e){if(turn===ticket&&table.isConnected)toast(e.message);}};
 if(context&&isAdmin())bindTriageTimingSummary(root,revision,context);
 purposeFilter.onchange=stateFilter.onchange=()=>{offset=0;load();};$('#ai-log-prev').onclick=()=>{offset=Math.max(0,offset-50);load();};$('#ai-log-next').onclick=()=>{offset+=50;load();};await load();
}
function bindTriageTimingSummary(root,revision,context=null){
 const panel=document.createElement('section');
 panel.className='card';
 panel.setAttribute('aria-labelledby','ai-triage-timing-title');
 panel.innerHTML='<h2 id="ai-triage-timing-title">AI stage timings</h2><p class="help">Compare elapsed times across recent completed and failed runs of one AI activity. Stages can overlap. Retained diagnostics may have gaps.</p><div class="ai-timing-controls"><label>Activity<select id="ai-timing-purpose"><option value="triage">Process triage</option><option value="update_scoring">Update importance</option><option value="security_plan">Security plans</option><option value="release_configuration">Release configuration reviews</option></select></label><button type="button">Load timing summary</button></div><p class="help" role="status"></p><div class="table-wrap" tabindex="0" role="region" aria-label="Timing percentiles by stage" hidden></div>';
 if(context)panel.querySelector('.help').textContent='Compare elapsed times across recent finished AI runs linked to this server. Stages can overlap. Older unlinked runs are available in fleet AI logs.';
 root.querySelector('.toolbar').before(panel);
 const button=panel.querySelector('button'),select=panel.querySelector('select'),status=panel.querySelector('[role=status]'),table=panel.querySelector('.table-wrap');
 const active=()=>panel.isConnected&&currentView(revision,context?'servers':'ai-logs')&&isAdmin();
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'Unavailable';
 const duration=value=>Number.isFinite(value)&&value>=0?value.toLocaleString(undefined,{maximumFractionDigits:3}):'—';
 const label=()=>select.selectedOptions[0]?.textContent||'AI';
 let ticket=0;
 const reset=()=>{table.hidden=true;table.innerHTML='';status.textContent='';button.textContent='Load timing summary';};
 select.onchange=()=>{ticket++;reset();button.disabled=false;};
 button.onclick=async()=>{
  if(!active()||button.disabled)return;
  const turn=++ticket,purpose=select.value,name=label();
  button.disabled=true;status.textContent=`Loading ${name.toLowerCase()} timing summary…`;
  const current=()=>active()&&turn===ticket;
  try{
   const params=new URLSearchParams({purpose});
   if(context)params.set('host_id',context.hostId);
   const data=await api('/ai/triage/timings?'+params);
   if(!current())return;
   if(data.purpose!==purpose)throw new Error('Unexpected timing summary activity');
   const rows=Object.entries(data.stages).map(([stage,row])=>`<tr><th scope="row">${esc(stage.replaceAll('_',' '))}</th><td>${count(row.samples)}</td><td>${count(row.errors)}</td><td>${duration(row.p50_ms)}</td><td>${duration(row.p95_ms)}</td></tr>`);
   const hasSamples=Object.values(data.stages).some(row=>row.samples>0);
   table.innerHTML=hasSamples?`<table><caption>${esc(name)}</caption><thead><tr><th scope="col">Stage</th><th scope="col">Samples</th><th scope="col">Errors</th><th scope="col">p50 (ms)</th><th scope="col">p95 (ms)</th></tr></thead><tbody>${rows.join('')}</tbody></table>`:'';
   table.hidden=!hasSamples;
   status.textContent=`${name}: `+(hasSamples?'':'No retained timing samples. ')+`${count(data.sampled_runs)} runs sampled. ${count(data.runs_without_samples)} without valid samples. ${count(data.discarded_events)} malformed events discarded.`+(data.events_truncated?` Sample limited to the latest ${count(data.event_limit)} timing events.`:'');
   const firstSample=aiGateTime(data.first_sample_at),lastSample=aiGateTime(data.last_sample_at);
   if(hasSamples&&firstSample&&lastSample){
    status.textContent+=firstSample===lastSample
     ?` Timing samples recorded at ${firstSample}.`
     :` Timing samples recorded from ${firstSample} to ${lastSample}.`;
   }
   if(purpose==='update_scoring'&&Object.hasOwn(data.stages,'oldest_update_age')){
    status.textContent+=' Oldest update age measures time from first observed pending availability to batch selection.';
   }
   if(context&&purpose==='update_scoring'&&hasSamples){
    status.textContent+=' Timings cover entire scoring batches. A batch can include several servers.';
   }
   button.textContent='Refresh timing summary';
  }catch{
   if(!current())return;
   table.hidden=true;table.innerHTML='';
   status.textContent=`${name} timing summary is unavailable. You can still inspect individual AI runs.`;
   button.textContent='Retry timing summary';
  }finally{if(current())button.disabled=false;}
 };
}

// Per-server process-triage backlog (#975), read on demand from the admin-only breakdown.
function bindTriageQueueServers(root,revision){
 const panel=document.createElement('section');
 panel.className='card';
 panel.setAttribute('aria-labelledby','ai-triage-servers-title');
 panel.innerHTML='<h2 id="ai-triage-servers-title">Servers holding the triage backlog</h2><p class="help">See which servers have process investigations waiting, and why each one is waiting. This is a point-in-time read. It starts no investigation and changes no limit, pause or budget.</p><button type="button">Load server backlog</button><p class="help" role="status"></p><div class="table-wrap" tabindex="0" role="region" aria-label="Pending process investigations by server" hidden></div><ul class="help triage-servers-limits" hidden></ul>';
 root.querySelector('.toolbar').before(panel);
 const button=panel.querySelector('button'),status=panel.querySelector('[role=status]'),table=panel.querySelector('.table-wrap'),limits=panel.querySelector('.triage-servers-limits');
 const active=()=>panel.isConnected&&currentView(revision,'ai-logs')&&isAdmin();
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'Unavailable';
 const when=value=>Number.isFinite(value)&&value>0?date(value):'—';
 const state=s=>[s.paused?'AI paused':'',s.at_investigation_limit?`At limit (${count(s.active_leases)} of ${count(s.investigation_limit)})`:`${count(s.active_leases)} of ${count(s.investigation_limit)} leases`].filter(Boolean).join(' · ');
 const clear=()=>{table.hidden=true;table.innerHTML='';limits.hidden=true;limits.innerHTML='';};
 button.onclick=async()=>{
  if(!active()||button.disabled)return;
  button.disabled=true;status.textContent='Loading server backlog…';
  try{
   const data=await api('/investigation-status/servers');
   if(!active())return;
   const servers=Array.isArray(data?.servers)?data.servers.filter(s=>s&&typeof s.host_id==='string'):[];
   table.innerHTML=servers.length?`<table><thead><tr><th scope="col">Server</th><th scope="col">Pending</th><th scope="col">Active</th><th scope="col">Eligible now</th><th scope="col">Retry wait</th><th scope="col">Blocked</th><th scope="col">Admission</th><th scope="col">Oldest observation</th><th scope="col">Next retry</th></tr></thead><tbody>${servers.map(s=>`<tr><td><a href="${serverLink(s.host_id,'investigations')}">${esc(s.name||hostName(s.host_id))}${hostUpgradeBadge(s.host_id)}</a></td><td>${count(s.pending)}</td><td>${count(s.active)}</td><td>${count(s.eligible)}</td><td>${count(s.retry_wait)}</td><td>${count(s.blocked)}</td><td>${esc(state(s))}</td><td>${when(s.oldest_pending_observation_at)}</td><td>${when(s.next_retry_at)}</td></tr>`).join('')}</tbody></table>`:'';
   table.hidden=!servers.length;
   const notes=Array.isArray(data?.limitations)?data.limitations.filter(n=>typeof n==='string'):[];
   limits.innerHTML=notes.map(n=>`<li>${esc(n)}</li>`).join('');limits.hidden=!servers.length||!notes.length;
   const total=Number.isSafeInteger(data?.servers_with_backlog)?data.servers_with_backlog:servers.length;
   status.textContent=servers.length?`${count(total)} server${total===1?'':'s'} with pending process investigations.`+(data?.truncated?` Showing the ${count(servers.length)} largest backlogs.`:''):'No server has pending process investigations.';
   button.textContent='Refresh server backlog';
  }catch{
   if(!active())return;
   clear();
   status.textContent='Server backlog is unavailable. Fleet queue totals above still apply.';
   button.textContent='Retry server backlog';
  }finally{if(active())button.disabled=false;}
 };
}

// Deterministic trusted repository verification before AI (#1980), read on demand (#2712).
const TRUSTED_VERIFICATION_STATUS={verified:'Verified, awaiting resolution',unverified:'Not verified',mismatch:'Content differs from the trusted source'};
const TRUSTED_VERIFICATION_GAPS={
 executable_identity_unverified:'Executable identity not verified by the agent',
 library_identity_unverified:'A mapped library identity not verified by the agent',
 script_identity_unverified:'Script identity not verified by the agent',
 provenance_malformed:'File provenance record is malformed',
 remote_network_activity:'Remote network activity',
 network_activity_malformed:'Network activity record is malformed',
 interpreter_or_dual_use_network_activity:'Interpreter or dual-use tool with network activity',
 interpreter_program_unverified:'Program run by an interpreter is not a verified script',
 executable_unowned:'Executable not owned by an installed package',library_unowned:'Library not owned by an installed package',script_unowned:'Script not owned by an installed package',
 executable_unchecked:'Executable ownership not checked yet',library_unchecked:'Library ownership not checked yet',script_unchecked:'Script ownership not checked yet',
 executable_mismatch:'Executable differs from the trusted source',library_mismatch:'Library differs from the trusted source',script_mismatch:'Script differs from the trusted source',
 executable_artifact_unavailable:'Executable package version not available from a trusted source',library_artifact_unavailable:'Library package version not available from a trusted source',script_artifact_unavailable:'Script package version not available from a trusted source',
 executable_not_in_artifact:'Executable missing from its trusted package',library_not_in_artifact:'Library missing from its trusted package',script_not_in_artifact:'Script missing from its trusted package',
};
function bindTrustedVerification(root,revision){
 const panel=document.createElement('section');
 panel.className='card';
 panel.setAttribute('aria-labelledby','ai-trusted-verification-title');
 panel.innerHTML='<h2 id="ai-trusted-verification-title">Trusted verification before AI</h2><p class="help">Pending process investigations whose files match an authenticated trusted source are resolved as low without a provider call. This shows how many were resolved and why the rest still need AI. A verified result is not an administrator approval and authorizes no response. This read starts no verification and changes no limit, pause or budget.</p><button type="button">Load verification status</button><p class="help" role="status"></p><div class="status-facts" hidden></div><div class="trusted-verification-gaps" hidden><h3 id="ai-trusted-verification-gaps-title">Most common reasons AI is still needed</h3><p class="help">Counted from a bounded sample of checked pending investigations. One investigation can have several reasons.</p><div class="table-wrap" tabindex="0" role="region" aria-labelledby="ai-trusted-verification-gaps-title"></div></div>';
 root.querySelector('.toolbar').before(panel);
 const button=panel.querySelector('button'),status=panel.querySelector('[role=status]'),facts=panel.querySelector('.status-facts'),gaps=panel.querySelector('.trusted-verification-gaps'),table=gaps.querySelector('.table-wrap');
 const active=()=>panel.isConnected&&currentView(revision,'ai-logs')&&isAdmin();
 const valid=value=>Number.isSafeInteger(value)&&value>=0;
 const count=value=>valid(value)?value.toLocaleString():'Unavailable';
 const clear=()=>{facts.hidden=true;facts.innerHTML='';gaps.hidden=true;table.innerHTML='';};
 button.onclick=async()=>{
  if(!active()||button.disabled)return;
  button.disabled=true;status.textContent='Loading verification status…';
  try{
   const data=await api('/investigation-status/trusted-verification');
   if(!active())return;
   const value=data&&typeof data==='object'&&!Array.isArray(data)?data:{};
   const plain=v=>v&&typeof v==='object'&&!Array.isArray(v)?Object.entries(v).filter(([key])=>typeof key==='string'&&key):[];
   const unverified=plain(value.unverified).sort(([a],[b])=>a.localeCompare(b));
   facts.innerHTML=[[value.pending,'pending process investigations'],[value.awaiting_check,'not yet checked'],...unverified.map(([key,n])=>[n,(TRUSTED_VERIFICATION_STATUS[key]||key).toLowerCase()]),[value.resolved_without_ai,'resolved without AI']].map(([n,label])=>`<span><strong>${esc(count(n))}</strong> ${esc(label)}</span>`).join('');
   facts.hidden=false;
   const sample=plain(value.top_gaps_sample).filter(([,n])=>valid(n)&&n>0).sort(([a,x],[b,y])=>y-x||a.localeCompare(b));
   table.innerHTML=sample.length?`<table><thead><tr><th scope="col">Reason</th><th scope="col">In sample</th></tr></thead><tbody>${sample.map(([key,n])=>`<tr><td>${esc(TRUSTED_VERIFICATION_GAPS[key]||key)}${TRUSTED_VERIFICATION_GAPS[key]?`<small><code>${esc(key)}</code></small>`:''}</td><td>${count(n)}</td></tr>`).join('')}</tbody></table>`:'';
   gaps.hidden=!sample.length;
   status.textContent=valid(value.pending)&&value.pending===0?'No process investigation is pending. Resolved counts are retained records.':'Point-in-time read. Resolved counts are retained records.';
   button.textContent='Refresh verification status';
  }catch{
   if(!active())return;
   clear();
   status.textContent='Verification status is unavailable. You can still inspect individual AI runs.';
   button.textContent='Retry verification status';
  }finally{if(active())button.disabled=false;}
 };
}

function avoidedEstimate(value){
 const keys=['reuse_with_priced_source','reuse_with_unpriced_source','reuse_with_unavailable_source','estimated_calls'];
 if(!value||typeof value!=='object'||keys.some(key=>!Number.isSafeInteger(value[key])||value[key]<0))return 'Avoided provider work estimate is unavailable.';
 const usd=value.estimated_usd;
 if(usd!==null&&!(typeof usd==='string'&&/^\d{1,12}(\.\d{1,12})?$/.test(usd))||value.currency!=='USD')return 'Avoided provider work estimate is unavailable.';
 const priced=value.reuse_with_priced_source,unpriced=value.reuse_with_unpriced_source,missing=value.reuse_with_unavailable_source,n=v=>v.toLocaleString();
 if(!priced&&!unpriced&&!missing)return 'Estimated avoided provider work: none yet. No retained reuse assessments.';
 const spend=usd===null?'no priced spend estimate':'about '+(Number(usd)>0&&Number(usd)<0.0001?'less than $0.0001':'$'+Number(usd).toFixed(4))+' USD from '+n(priced)+' reuse(s) of fully priced investigations';
 const gaps=[unpriced&&n(unpriced)+' reuse(s) have unpriced or partly priced source receipts',missing&&n(missing)+' have no retained source receipts (pruned, unlinked or still running)'].filter(Boolean);
 return 'Estimated avoided provider work: about '+n(value.estimated_calls)+' provider call(s) and '+spend+'.'+(gaps.length?' '+gaps.join('; ')+', so these figures are lower bounds.':'')+' Estimated from originating investigation receipts, not a provider invoice.';
}
function bindKnownGoodSummary(root,revision){
 const panel=document.createElement('section');
 panel.className='card';
 panel.setAttribute('aria-labelledby','ai-known-good-title');
 panel.innerHTML='<h2 id="ai-known-good-title">Fleet known-good cache</h2><p class="help">Counts of retained exact-match safe candidates and the assessments that reused them. Counts describe retained records only. They do not verify current context; cache misses are counted separately under Cache lookup outcomes. Avoided provider work is estimated from each candidate’s originating investigation receipts; it is not a provider invoice. Reuse grants no approval and authorizes no response.</p><button type="button">Load cache summary</button><p class="help" role="status"></p><div class="status-facts" hidden></div><p class="help known-good-estimate" hidden></p><p class="help known-good-review" hidden></p>';
 root.querySelector('.toolbar').before(panel);
 const button=panel.querySelector('button'),status=panel.querySelector('[role=status]'),facts=panel.querySelector('.status-facts'),review=panel.querySelector('.known-good-review'),estimate=panel.querySelector('.known-good-estimate');
 const active=()=>panel.isConnected&&currentView(revision,'ai-logs')&&isAdmin();
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'Unavailable';
 button.onclick=async()=>{
  if(!active()||button.disabled)return;
  button.disabled=true;status.textContent='Loading cache summary…';
  try{
   const data=await api('/ai/known-good/summary');
   if(!active())return;
   const value=data&&typeof data==='object'?data:{};
   facts.innerHTML=[['active_entries','active safe candidates'],['revoked_entries','revoked candidates'],['retained_reuse_assessments','retained reuse assessments'],['reuse_assessments_on_revoked_entries','reuse assessments on revoked candidates'],...(Number.isSafeInteger(value.reuse_assessments_pending_review)?[['reuse_assessments_pending_review','still awaiting recorded review']]:[])].map(([key,label])=>`<span><strong>${esc(count(value[key]))}</strong> ${label}</span>`).join('');
   facts.hidden=false;
   estimate.textContent=avoidedEstimate(value.avoided_estimate);estimate.hidden=false;
   const flagged=Number.isSafeInteger(value.reuse_assessments_pending_review)?value.reuse_assessments_pending_review:value.reuse_assessments_on_revoked_entries;
   review.hidden=!(Number.isSafeInteger(flagged)&&flagged>0);
   review.textContent=review.hidden?'':`${count(flagged)} retained reuse assessment(s) are linked to revoked candidates and need review. Their original results are unchanged. Open an assessment's history to record review or request Re-triage.`;
   status.textContent='Summary of retained records. Cache misses are not measured.';
   button.textContent='Refresh cache summary';
  }catch{
   if(!active())return;
   facts.hidden=true;facts.innerHTML='';review.hidden=true;review.textContent='';estimate.hidden=true;estimate.textContent='';
   status.textContent='Cache summary is unavailable. You can still inspect individual AI runs.';
   button.textContent='Retry cache summary';
  }finally{if(active())button.disabled=false;}
 };
 bindKnownGoodCandidates(panel,revision);
}
// On-demand fleet list of known-good candidates. Rows show provenance metadata
// only and link to the origin assessment, where Revoke and Linked servers live.
function bindKnownGoodCandidates(panel,revision){
 const section=document.createElement('section');
 section.className='known-good-candidates';
 section.setAttribute('aria-labelledby','known-good-candidates-title');
 section.innerHTML='<h3 id="known-good-candidates-title">Candidates</h3><p class="help">Each candidate is one exact verified context. Listing grants no approval and authorizes no response. Open the origin assessment to review linked servers or revoke a candidate.</p><div class="known-good-candidate-controls"><label>Show<select name="known-good-state"><option value="active">Active</option><option value="revoked">Revoked</option><option value="all">All</option></select></label><button type="button" data-known-good-candidates="load">Load candidates</button></div><p class="help" role="status" aria-live="polite"></p><div class="known-good-candidate-table"></div><div class="actions" hidden><button type="button" data-known-good-candidates="previous">Previous candidates</button><button type="button" data-known-good-candidates="next">Next candidates</button></div>';
 panel.append(section);
 const select=section.querySelector('select'),load=section.querySelector('[data-known-good-candidates=load]'),status=section.querySelector('[role=status]'),table=section.querySelector('.known-good-candidate-table'),pager=section.querySelector('.actions'),previous=section.querySelector('[data-known-good-candidates=previous]'),next=section.querySelector('[data-known-good-candidates=next]');
 const count=v=>Number.isSafeInteger(v)&&v>=0?v.toLocaleString():'Unavailable';
 const fingerprint=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)?v:'';
 let offset=0,ticket=0;
 const active=()=>section.isConnected&&currentView(revision,'ai-logs')&&isAdmin();
 const row=item=>{
  const value=item&&typeof item==='object'?item:{},origin=value.origin&&typeof value.origin==='object'?value.origin:{};
  const print=fingerprint(value.fingerprint),name=origin.host_name||origin.host_id||'Unknown server';
  const link=value.origin_subject&&value.origin_assessment_id?`<a class="button" href="#investigations/item/${encodeURIComponent(value.origin_subject)}/history/${encodeURIComponent(value.origin_assessment_id)}">Origin assessment</a>`:'<span class="help">Origin assessment not retained</span>';
  const state=value.active===true?badge('active'):`${badge('revoked')}<small>${date(value.revoked_at)} · ${esc(value.revoked_by||'unknown')}</small>${value.revoked_reason?`<small class="known-good-reason">${esc(value.revoked_reason)}</small>`:''}`;
  return `<tr><td><code class="known-good-fingerprint">${esc(print||'Invalid fingerprint')}</code><small>v${esc(value.version)} · ${esc(value.model||'model not recorded')}</small></td><td>${esc(name)}${origin.host_active===true?hostUpgradeBadge(origin.host_id):''}${origin.host_active===true?'':' <span class="badge">Inactive server</span>'}<small>${date(value.created)}</small></td><td>${state}</td><td>${esc(count(value.linked))} linked<small>${esc(count(value.reused))} exact-match reuse(s)</small></td><td>${link}</td></tr>`;
 };
 const fetchPage=async()=>{
  if(!active())return;
  const turn=++ticket,state=select.value;
  load.disabled=previous.disabled=next.disabled=true;status.textContent='Loading candidates…';
  try{
   const data=await api('/ai/known-good/candidates?state='+encodeURIComponent(state)+'&offset='+offset+'&limit=20');
   if(turn!==ticket||!active())return;
   const items=Array.isArray(data?.items)?data.items:[];
   table.innerHTML=items.length?`<div class="table-wrap"><table><thead><tr><th>Fingerprint</th><th>Origin</th><th>State</th><th>Links</th><th></th></tr></thead><tbody>${items.map(row).join('')}</tbody></table></div>`:`<p class="help">No ${state==='all'?'':esc(state)+' '}candidates on this page.</p>`;
   pager.hidden=!(offset||data?.more);previous.disabled=!offset;next.disabled=data?.more!==true;
   status.textContent=(items.length?`Showing ${state==='all'?'':state+' '}candidates ${offset+1}–${offset+items.length}.`:'No candidates on this page.')+' Retained records only; current context is rechecked at every lookup.';
   load.textContent='Refresh candidates';
  }catch{
   if(turn!==ticket||!active())return;
   table.innerHTML='';pager.hidden=true;
   status.textContent='Candidates are unavailable. The summary and individual AI runs remain usable.';
   load.textContent='Retry candidates';
  }finally{if(turn===ticket&&active())load.disabled=false;}
 };
 load.onclick=()=>{offset=0;fetchPage();};
 select.onchange=()=>{offset=0;if(load.textContent!=='Load candidates')fetchPage();};
 previous.onclick=()=>{offset=Math.max(0,offset-20);fetchPage();};
 next.onclick=()=>{offset+=20;fetchPage();};
}
const KNOWN_GOOD_MISS_LABELS=[['no_candidate','no candidate for the exact fingerprint'],['context_ineligible','exact verified context incomplete'],['candidate_revoked','matching candidate revoked'],['candidate_unverified','candidate not reusable at lookup time'],['bypassed_refresh','bypassed by administrator Re-triage'],['bypassed_changed','bypassed by an authenticated artifact change'],['miss_unclassified','reason unavailable']];
function bindKnownGoodLookups(root,revision){
 const panel=document.createElement('section');
 panel.className='card';
 panel.setAttribute('aria-labelledby','ai-known-good-lookups-title');
 panel.innerHTML='<h2 id="ai-known-good-lookups-title">Cache lookup outcomes</h2><p class="help">Durable daily counts of process-triage lookups in the fleet known-good cache, by fixed outcome. Counting starts when this version is installed and is kept separately from pruned AI run logs. A miss means a provider investigation was needed; a hit grants no approval and authorizes no response.</p><button type="button">Load lookup outcomes</button><p class="help" role="status"></p><div class="status-facts" hidden></div><ul class="help known-good-misses" hidden></ul>';
 root.querySelector('.toolbar').before(panel);
 const button=panel.querySelector('button'),status=panel.querySelector('[role=status]'),facts=panel.querySelector('.status-facts'),misses=panel.querySelector('.known-good-misses');
 const active=()=>panel.isConnected&&currentView(revision,'ai-logs')&&isAdmin();
 const valid=value=>Number.isSafeInteger(value)&&value>=0;
 const count=value=>valid(value)?value.toLocaleString():'Unavailable';
 button.onclick=async()=>{
  if(!active()||button.disabled)return;
  button.disabled=true;status.textContent='Loading lookup outcomes…';
  try{
   const data=await api('/ai/known-good/lookups');
   if(!active())return;
   const value=data&&typeof data==='object'?data:{},reasons=value.misses&&typeof value.misses==='object'?value.misses:{};
   const days=valid(value.window_days)?value.window_days:30;
   facts.innerHTML=[[value.hits,'cache hits'],[value.total_misses,'cache misses']].map(([n,label])=>`<span><strong>${esc(count(n))}</strong> ${label}</span>`).join('');
   facts.hidden=false;
   const rows=KNOWN_GOOD_MISS_LABELS.filter(([key])=>valid(reasons[key])&&reasons[key]>0);
   misses.innerHTML=rows.map(([key,label])=>`<li><strong>${esc(count(reasons[key]))}</strong> ${label}</li>`).join('');
   misses.hidden=!rows.length;
   const since=typeof value.counted_since_day==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(value.counted_since_day)?value.counted_since_day:'';
   status.textContent=`Last ${days} UTC days of process triage. `+(since?`Counted since ${since} (UTC).`:'No lookups have been counted yet.');
   button.textContent='Refresh lookup outcomes';
  }catch{
   if(!active())return;
   facts.hidden=true;facts.innerHTML='';misses.hidden=true;misses.innerHTML='';
   status.textContent='Lookup outcomes are unavailable. You can still inspect individual AI runs.';
   button.textContent='Retry lookup outcomes';
  }finally{if(active())button.disabled=false;}
 };
}
async function packageHistory(revision=renderRevision,context=null){
 const root=context?.root||$('#content');
 root.innerHTML=(context?'':heading('Package history','Observed installations, version changes, removals, and package-state changes.'))+`<div class="toolbar">${context?'':`<label>Server<select id="history-host"><option value="">All servers</option>${hosts.map(h=>`<option value="${esc(h.id)}">${esc(PatchyUI.upgradeOption(h))}</option>`).join('')}</select></label>`}<label>Package<input id="history-search" placeholder="Filter package names"></label></div><p class="help">Baseline means present when history began, not installed at that time. Dates are observation times; external changes may have happened earlier. Job links show the operation during which a change was observed, including dependencies.</p><div class="card" id="package-history-table"></div><div class="actions"><button id="package-history-prev">Previous</button><button id="package-history-next">Next</button></div>`;
 let offset=0,ticket=0,timer;const table=$('#package-history-table');
 const load=async()=>{const turn=++ticket;try{const data=await api('/package-history?host_id='+encodeURIComponent(context?.hostId||$('#history-host').value)+'&q='+encodeURIComponent($('#history-search').value)+'&offset='+offset);if(turn!==ticket||!currentView(revision,context?'servers':'history')||!table.isConnected)return;
 table.innerHTML=data.items.length?`<div class="table-wrap"><table><thead><tr><th>Observed</th><th>Server / package</th><th>Change</th><th>Before → after</th><th>Origin</th><th>Historical AI importance</th></tr></thead><tbody>${data.items.map(r=>`<tr><td>${date(r.observed)}<small>Recorded ${date(r.recorded)}</small></td><td>${esc(r.name)}<small>${esc(hostName(r.host_id))}${hostUpgradeBadge(r.host_id)}</small></td><td>${badge(r.action)}</td><td>${esc(r.before.join(', ')||'—')} → ${esc(r.after.join(', ')||'—')}${r.state_before!==r.state_after?`<small>${esc(r.state_before||'—')} → ${esc(r.state_after||'—')}</small>`:''}</td><td>${esc(r.source)}<small>${esc(r.actor||'Observed; actor unknown')}</small>${r.job_id?`<button data-history-job="${r.job_id}">View operation</button>`:''}</td><td>${r.assessment?assessmentCell(r.assessment):'No saved assessment'}</td></tr>`).join('')}</tbody></table></div>`:empty('No package changes recorded','History begins with the next inventory collected after this version is deployed.');
 $('#package-history-prev').disabled=offset===0;$('#package-history-next').disabled=!data.more;
 table.querySelectorAll('[data-history-job]').forEach(button=>button.onclick=async()=>{const rev=modalRevision;try{const j=await api('/jobs/'+button.dataset.historyJob);if(rev!==modalRevision||!table.isConnected)return;modal('Package operation',`<p>${esc(j.action)} · ${badge(j.state)} · ${date(j.created)}</p>${PatchyUI.commandOutput(j.output,'Package operation output','Awaiting execution')}`);}catch(e){toast(e.message);}});
 }catch(e){if(table.isConnected)toast(e.message);}};
 if(!context)$('#history-host').onchange=()=>{offset=0;load();};$('#history-search').oninput=()=>{clearTimeout(timer);timer=setTimeout(()=>{if(table.isConnected){offset=0;load();}},250);};$('#package-history-prev').onclick=()=>{offset=Math.max(0,offset-100);load();};$('#package-history-next').onclick=()=>{offset+=100;load();};await load();
}
async function users(revision=renderRevision){
 const rows=await api('/users');if(!currentView(revision,'users'))return;
 $('#content').innerHTML=heading('User management','Named accounts, explicit roles, and personal passwords.','<button class="primary" id="new-user">+ Add user</button>')+`<div class="card"><h2>Accounts</h2><p class="help">Each person signs in with their own username and password. They can change their password under <strong>Account → Change password</strong>; this revokes their existing sessions. MFA stays enabled. SSO identities use the same roles.</p><div class="table-wrap"><table><thead><tr><th>Username</th><th>Role</th><th>Access</th><th>MFA</th><th></th></tr></thead><tbody>${rows.map(u=>`<tr><td>${esc(u.username)}${u.username===currentUser.username?'<small>Your account</small>':''}</td><td>${esc(u.role)}</td><td>${badge(u.enabled?'enabled':'disabled')}</td><td>${u.mfa?'Enabled':'Not configured'}</td><td><button data-edit-user="${esc(u.username)}">Edit user</button></td></tr>`).join('')}</tbody></table></div></div><div class="card"><h2>Choose the right access</h2><div class="role-grid"><section><h3>Viewer</h3><p class="help">Read monitoring, package inventory and package history.</p></section><section><h3>Operator</h3><p class="help">Viewer access, plus reviewed patch installation and repository refresh.</p></section><section><h3>Administrator</h3><p class="help">Manage servers, settings, users, AI logs, schedules and trust decisions.</p></section></div></div><section class="card" id="sso-bindings"></section>`;
 AdminTools.ssoBindings($('#sso-bindings'));
 const edit=user=>{
 modal(user?'Edit user · '+user.username:'Add a user',`<form id="user-form"><label>Username<input name="username" value="${esc(user?.username||'')}" ${user?'readonly':''} pattern="[A-Za-z0-9_.-]{1,64}" required autocomplete="off"></label><label>${user?'Reset password (leave blank to keep it)':'Initial password'}<input name="password" type="password" ${user?'':'required'} minlength="12" maxlength="1024" autocomplete="new-password"></label><label>Confirm ${user?'reset':'initial'} password<input name="confirm_password" type="password" autocomplete="new-password"></label><p class="help">Share initial credentials through a trusted channel. The user can choose their own password in Account. Saving access changes revokes this user's existing sessions.</p><label>Role<select name="role"><option value="viewer">Viewer</option><option value="operator">Operator</option><option value="admin">Administrator</option></select></label><label class="check"><input name="enabled" type="checkbox" ${!user||user.enabled?'checked':''}>Enable sign-in</label><button class="primary">Save user</button></form>${user&&user.mfa&&user.username!==currentUser.username?`<form id="mfa-reset"><h3>Lost authenticator</h3><p class="help">Removes this user’s MFA enrollment and revokes their sessions. Confirm with your own password (and authenticator code if you use MFA).</p><label>Your password<input name="password" type="password" required autocomplete="current-password"></label><label>Your authenticator code<input name="otp" maxlength="6" autocomplete="one-time-code"></label><button>Reset MFA</button></form>`:''}`);
 const form=$('#user-form'),dialog=modalRevision,session=sessionRevision;const current=()=>session===sessionRevision&&dialog===modalRevision&&form.isConnected&&$('#modal').open&&currentView(revision,'users');form.elements.role.value=user?.role||'viewer';const reset=$('#mfa-reset');if(reset)reset.onsubmit=async event=>{event.preventDefault();const button=reset.querySelector('button');button.disabled=true;try{await api('/users/'+encodeURIComponent(user.username)+'/mfa/reset','POST',Object.fromEntries(new FormData(reset)));if(!current())return;$('#modal').close();await users(revision);toast('MFA reset. The user can enroll again after signing in.');}catch(error){if(current()){toast(error.message);button.disabled=false;}}};form.onsubmit=async event=>{event.preventDefault();const f=new FormData(form);if(f.get('password')!==f.get('confirm_password'))return toast('Passwords do not match');const button=form.querySelector('button');button.disabled=true;try{await api('/users','PUT',{username:f.get('username'),password:f.get('password'),role:f.get('role'),enabled:f.has('enabled'),create:!user});if(!current())return;$('#modal').close();if(f.get('username')===currentUser.username){showLogin();return;}await users(revision);toast('User saved. Existing sessions for that account were revoked.');}catch(error){if(current()){toast(error.message);button.disabled=false;}}};
 };
 $('#new-user').onclick=()=>edit();document.querySelectorAll('[data-edit-user]').forEach(b=>b.onclick=()=>edit(rows.find(u=>u.username===b.dataset.editUser)));
}


async function fleetSecurityCoverage(revision){
 const root=$('#content');let offset=0,query='',ticket=0;
 root.innerHTML=heading('Security coverage','Recorded scanner coverage across your fleet. Each engine stands on its own.')+'<section class="card"><p class="notice">Recorded results describe bounded scans, not a clean server or complete protection. This page reads stored data and does not contact targets.</p><form id="coverage-search"><label>Server name<input name="q" maxlength="200" type="search" placeholder="Find a server"></label><button>Find servers</button></form><div id="coverage-results" aria-live="polite"></div><div class="actions"><button id="coverage-prev">Previous servers</button><button id="coverage-next">Next servers</button><button id="coverage-refresh">Refresh coverage</button></div></section><section class="card" id="python-package-lookup" aria-labelledby="python-package-lookup-title"><h2 id="python-package-lookup-title">Find servers with a Python package</h2><p class="help">Searches stored Python dependency inventories only. Nothing is collected and no server is contacted.</p><form id="python-package-form" class="python-package-form"><label>Package name<input name="name" maxlength="200" required autocomplete="off" spellcheck="false" placeholder="requests"></label><label>Exact version (optional)<input name="version" maxlength="200" autocomplete="off" spellcheck="false" placeholder="Any version"></label><button>Search Python packages</button></form><div class="python-package-results" aria-live="polite"></div></section><section class="card" id="fleet-exposure" aria-labelledby="fleet-exposure-title"><h2 id="fleet-exposure-title">Open CVE exposure across the fleet</h2><div class="fleet-exposure-body"></div></section>'+(isAdmin()?'<section class="card" id="fleet-auto-plans" aria-labelledby="fleet-auto-plans-title"><h2 id="fleet-auto-plans-title">Automatic AI plans across the fleet</h2><div class="fleet-auto-plans-body"></div><div class="fleet-auto-plan-retry" hidden></div></section>':'');
 const current=()=>currentView(revision,'security')&&root.isConnected;
 const load=async()=>{const turn=++ticket;try{
  const data=await api('/security/coverage?offset='+offset+'&q='+encodeURIComponent(query));if(!current()||turn!==ticket)return;
  // Same report-only os_upgrade status as other server listings, from the loaded /api/hosts list (#2371).
  const known=new Map(hosts.map(h=>[h.id,h])),upgradeBadge=id=>PatchyUI.upgradeBadge(known.get(id));
  const labels={never_scanned:'No durable receipt',recorded:'Coverage recorded',attempt_failed:'Latest attempt failed',receipt_missing:'Receipt missing',pending:'Scan pending',overdue:'Scan overdue',incomplete:'Incomplete coverage',findings:'Findings recorded'};
  const engine=(name,r)=>'<section class="card"><h3>'+name+' · <span class="badge '+esc(r.state)+'">'+esc(labels[r.state]||r.state)+'</span>'+'</h3><p>'+date(r.created)+' · Signatures: '+esc(r.signatures)+(r.overdue?' · Coverage is overdue or absent':'')+'</p><p>'+r.scanned+' files scanned · '+r.findings+' findings in latest receipt</p><details><summary>Scope, gaps and latest attempt</summary><pre>'+esc(JSON.stringify({roots:r.roots,gaps:r.gaps,last_attempt:r.last_attempt,scan_id:r.scan_id},null,2))+'</pre></details></section>';
  const attention=item=>item.suppressed>0?' · '+esc(item.needs_attention)+' need attention · '+esc(item.suppressed)+' temporarily suppressed':'';
  const excess=data.summary.exceptions_evaluated===false?'<p class="notice">The exception limit was exceeded. All open findings count toward attention.</p>':'';
  root.querySelector('#coverage-results').innerHTML=excess+'<p>'+data.summary.servers+' servers on this page · '+data.summary.disabled+' disabled · '+data.summary.open_incidents+' open or acknowledged scanner incidents'+attention(data.summary)+'</p>'+data.items.map(h=>'<article class="card"><div class="card-head"><h2>'+esc(h.name)+upgradeBadge(h.id)+'</h2><a class="button" href="'+serverLink(h.id,'security')+'">Review server security</a></div><p>'+badge(h.enabled?'enabled':'disabled')+' · Last contact '+date(h.last_seen)+' · '+h.open_incidents+' open incidents'+attention(h)+' · ClamAV age limit '+h.expected_hours+' hours · YARA age limit 24 hours</p>'+(!h.enabled?'<p class="notice">Management is disabled. These results are historical; collection is suspended.</p>':'')+'<div class="server-grid">'+engine('ClamAV',h.engines.ClamAV)+engine('YARA',h.engines.YARA)+'</div></article>').join('')+(data.items.length?'':'<p>No matching managed servers.</p>');
  root.querySelector('#coverage-prev').disabled=!offset;root.querySelector('#coverage-next').disabled=!data.more;
 }catch(error){if(current()&&turn===ticket)root.querySelector('#coverage-results').innerHTML=PatchyUI.error('Unable to load coverage',esc(error.message));}};
 root.querySelector('#coverage-search').onsubmit=e=>{e.preventDefault();query=new FormData(e.currentTarget).get('q').trim();offset=0;load();};root.querySelector('#coverage-prev').onclick=()=>{offset=Math.max(0,offset-50);load();};root.querySelector('#coverage-next').onclick=()=>{offset+=50;load();};root.querySelector('#coverage-refresh').onclick=load;fleetPythonPackages(revision,root);await Promise.all([load(),fleetExposure(revision,root),fleetAutoPlans(revision,root),fleetAutoPlanRetry(revision,root)]);
}

// Stored Python dependency evidence only (#2702, API #2673). Viewer-readable; never collects, matches advisories or
// authorizes an action. Unknown and stale evidence is never presented as the package being absent today.
const PYTHON_LOOKUP_ROWS=200;
function fleetPythonPackages(revision,root){
 const card=root.querySelector('#python-package-lookup');if(!card)return;
 const form=card.querySelector('#python-package-form'),body=card.querySelector('.python-package-results');let ticket=0;
 form.onsubmit=async event=>{
  event.preventDefault();
  const values=new FormData(form),name=String(values.get('name')||'').trim(),version=String(values.get('version')||'').trim();
  if(!name)return;
  const turn=++ticket,current=()=>turn===ticket&&body.isConnected&&currentView(revision,'security');
  body.innerHTML='<p role="status">Searching stored inventories…</p>';
  try{
   const data=await api('/python-packages?name='+encodeURIComponent(name)+(version?'&version='+encodeURIComponent(version):''));
   if(current())body.innerHTML=pythonPackageContent(data);
  }catch(error){if(current())body.innerHTML='<div class="notice" role="alert"><p>'+esc(error.message||'The search failed.')+'</p></div>';}
 };
}
function pythonPackageContent(data){
 if(!data||typeof data!=='object'||!Array.isArray(data.servers))return '<div class="notice" role="status"><p>The search result is unavailable in this response.</p></div>';
 const text=value=>typeof value==='string'&&value?esc(value):'Unknown';
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'Unknown';
 const query=data.query&&typeof data.query==='object'?data.query:{},counts=data.counts&&typeof data.counts==='object'?data.counts:{};
 const label=text(query.name)+(typeof query.version==='string'&&query.version?' '+esc(query.version):' (any version)');
 const summary='<p class="python-package-query">Results for <strong>'+label+'</strong></p><div class="status-facts" role="status"><span><strong>'+count(counts.found)+'</strong>Found</span><span><strong>'+count(counts.unknown)+'</strong>Unknown</span><span><strong>'+count(counts.absent)+'</strong>Not present</span></div>';
 const matches=new Map();for(const raw of Array.isArray(data.matches)?data.matches:[]){if(!raw||typeof raw!=='object'||typeof raw.server!=='string')continue;if(!matches.has(raw.server))matches.set(raw.server,[]);matches.get(raw.server).push(raw);}
 const states={found:'Found',absent:'Not present',unknown:'Unknown'},order={found:0,unknown:1,absent:2};
 const evidence=raw=>{const e=raw&&typeof raw==='object'?raw:{},at=typeof e.collected_at==='number'&&Number.isFinite(e.collected_at)&&e.collected_at>0?date(e.collected_at):'an unknown time';
  if(e.state==='current')return 'Collected '+at;
  if(e.state==='stale')return 'Stale · the latest collection failed; last verified report from '+at;
  if(e.state==='unavailable')return 'No verified report is stored';
  if(e.state==='not_collected')return 'Never collected';
  return 'Evidence state unknown';};
 const servers=data.servers.filter(s=>s&&typeof s==='object'&&typeof s.server==='string').slice().sort((a,b)=>(order[a.state]??1)-(order[b.state]??1)||hostName(a.server).localeCompare(hostName(b.server)));
 const shown=servers.slice(0,PYTHON_LOOKUP_ROWS);
 const rows=shown.map(s=>{
  const state=Object.hasOwn(states,s.state)?s.state:'unknown',stale=s.evidence&&s.evidence.state==='stale';
  const found=(matches.get(s.server)||[]).map(m=>'<li>Version '+text(m.version)+' · '+text(m.scope)+(typeof m.workload==='string'&&m.workload?' · workload '+esc(m.workload):'')+' · <code>'+text(m.path)+'</code></li>').join('');
  const unknown=(Array.isArray(s.unknown)?s.unknown:[]).filter(u=>u&&typeof u==='object').map(u=>'<li>'+(typeof u.environment==='string'&&u.environment?'<code>'+esc(u.environment)+'</code> · ':'')+text(u.explanation)+'</li>').join('');
  const note=state==='absent'&&stale?'<p class="help">Not present in the last verified report only. The latest collection failed, so this does not show the package is absent today.</p>':'';
  return '<li class="python-package-server '+state+'"><div class="card-head"><a href="'+serverLink(s.server)+'">'+esc(hostName(s.server))+hostUpgradeBadge(s.server)+'</a><span class="badge '+state+'">'+states[state]+'</span></div><p class="help">'+evidence(s.evidence)+'</p>'+note+(found?'<ul class="python-package-matches">'+found+'</ul>':'')+(unknown?'<details><summary>Why some environments are unknown</summary><ul>'+unknown+'</ul></details>':'')+'</li>';
 }).join('');
 const more=servers.length>shown.length?'<div class="notice">Showing '+shown.length.toLocaleString()+' of '+servers.length.toLocaleString()+' servers. Found and unknown servers are listed first.</div>':'';
 const gaps=Array.isArray(data.gaps)?data.gaps.filter(g=>typeof g==='string'):[];
 const limits='<details class="python-package-gaps"><summary>Search limits</summary><ul>'+gaps.map(g=>'<li>'+esc(g)+'</li>').join('')+'</ul></details>';
 if(!servers.length)return summary+'<p>No readable enabled servers to search.</p>'+limits;
 return summary+more+'<ul class="python-package-servers">'+rows+'</ul>'+limits;
}

// Stored advisory-scan ledger only (#911): version applicability, never exploitation evidence, a clean-host verdict
// or verified patch activation. The endpoint is admin-only and reads stored rows; this card makes no outbound call.
async function fleetExposure(revision,root){
 const card=root.querySelector('#fleet-exposure');if(!card||!isAdmin())return;
 const body=card.querySelector('.fleet-exposure-body');let ticket=0;
 const load=async()=>{
  const turn=++ticket,current=()=>turn===ticket&&body.isConnected&&currentView(revision,'security');
  body.innerHTML='<p role="status">Loading fleet exposure…</p>';
  try{const data=await api('/cve-exposure/fleet');if(!current())return;body.innerHTML=fleetExposureContent(data);}
  catch(error){if(!current())return;body.innerHTML='<div class="notice" role="alert"><p>Fleet exposure is unavailable. The rest of this page is unaffected.</p><button type="button" class="fleet-exposure-retry">Retry fleet exposure</button></div>';}
  body.querySelectorAll('.fleet-exposure-retry,.fleet-exposure-refresh').forEach(button=>button.onclick=load);
 };
 await load();
}
function fleetExposureContent(data){
 const time=value=>typeof value==='number'&&Number.isFinite(value)&&value>0?date(value):'Unknown';
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'Unknown';
 const text=value=>typeof value==='string'&&value?esc(value):'Unknown';
 const limits='<p class="help">This is version applicability recorded by administrator-run advisory scans. It is not exploitation evidence, not a clean-host verdict and does not verify that a patch took effect. A server missing from this list may simply never have been scanned.</p>';
 const refresh='<div class="actions"><button type="button" class="fleet-exposure-refresh">Refresh fleet exposure</button></div>';
 if(!data||typeof data!=='object'||!Array.isArray(data.items))return '<div class="notice" role="status"><p>Fleet exposure is unavailable in this response.</p></div>'+limits+refresh;
 const totals=data.totals&&typeof data.totals==='object'?data.totals:{},coverage=typeof data.coverage==='string'?'<p class="help fleet-exposure-coverage">'+esc(data.coverage)+'</p>':'';
 const summary='<div class="status-facts" role="status"><span><strong>'+count(totals.open_exposures)+'</strong>Open exposures</span><span><strong>'+count(totals.servers)+'</strong>Servers affected</span><span><strong>'+count(totals.advisories)+'</strong>Advisories</span></div>';
 const truncated=data.truncated===true?'<div class="notice">Only the first '+count(data.items.length)+' advisories are shown, ordered by the number of affected servers. The totals above count every open exposure.</div>':'';
 if(!data.items.length)return summary+'<p>No open exposure is recorded on any current server. Servers that have never had an advisory scan also show nothing, so this is not a clean-fleet verdict.</p>'+limits+coverage+refresh;
 const rows=data.items.map(raw=>{
  const item=raw&&typeof raw==='object'?raw:{},cves=Array.isArray(item.cve_ids)?item.cve_ids.filter(c=>typeof c==='string'):[];
  const exposures=(Array.isArray(item.exposures)?item.exposures:[]).map(raw=>{const e=raw&&typeof raw==='object'?raw:{};
   const host=typeof e.host_id==='string'&&e.host_id?'<a href="'+serverLink(e.host_id,'patching')+'">'+text(e.host_name)+hostUpgradeBadge(e.host_id)+'</a>':text(e.host_name);
   const fixed=typeof e.fixed_version==='string'&&e.fixed_version?' · Vendor fix '+esc(e.fixed_version):'';
   const reopened=Number.isSafeInteger(e.reopened)&&e.reopened>0?' · Reopened '+e.reopened.toLocaleString()+' time'+(e.reopened===1?'':'s'):'';
   const disabled=e.enabled===false?' <span class="badge disabled">Management disabled · not refreshed</span>':'';
   return '<li><div>'+host+disabled+'</div><div class="help">Package '+text(e.package)+' · First affected '+esc(time(e.first_affected_at))+' at version '+text(e.first_affected_version)+' · Last affected '+esc(time(e.last_affected_at))+' at version '+text(e.last_affected_version)+fixed+reopened+'</div></li>';}).join('');
  const listed=Array.isArray(item.exposures)?item.exposures.length:0,total=Number.isSafeInteger(item.exposures_total)&&item.exposures_total>=listed?' of '+item.exposures_total.toLocaleString():'';
  const more=item.exposures_truncated===true?'<p class="help">Showing '+listed.toLocaleString()+total+' open exposures. Each exposure is one package on one server, so more affected packages or servers are not listed. Open each server\'s Patching page for its full history.</p>':'';
  return '<li><details><summary><span class="badge high">Open</span> <strong>'+text(item.advisory_id)+'</strong>'+(cves.length?' · '+esc(cves.join(', ')):'')+' · '+count(item.servers)+' server'+(item.servers===1?'':'s')+' · '+count(item.packages)+' package'+(item.packages===1?'':'s')+' · Earliest '+esc(time(item.first_affected_at))+'</summary><ul class="fleet-exposure-servers">'+exposures+'</ul>'+more+'</details></li>';
 }).join('');
 return summary+truncated+'<ul class="advisory-applicability fleet-exposure-list">'+rows+'</ul>'+limits+coverage+refresh;
}

// Read-only automatic AI plan status for opted-in servers (#936), the fleet form of the Security tab
// notice (#922). Admin-only; it reads stored rows and never implies a plan will start.
async function fleetAutoPlans(revision,root){
 const card=root.querySelector('#fleet-auto-plans');if(!card||!isAdmin())return;
 const body=card.querySelector('.fleet-auto-plans-body');let ticket=0;
 const load=async()=>{
  const turn=++ticket,current=()=>turn===ticket&&body.isConnected&&currentView(revision,'security');
  body.innerHTML='<p role="status">Loading automatic AI plan status…</p>';
  try{
   const data=await api('/security/auto-plan-status');if(!current())return;
   body.innerHTML=fleetAutoPlansContent(data);
   loadAutomaticPlanGates(body,data?.pacing?.mode,current);
  }
  catch(error){if(!current())return;body.innerHTML='<div class="notice" role="alert"><p>Automatic AI plan status is unavailable right now. This never means a plan will start; pause, holds and shared start gates still apply. The rest of this page is unaffected.</p><button type="button" class="fleet-auto-plans-refresh">Retry automatic plan status</button></div>';}
  body.querySelectorAll('.fleet-auto-plans-refresh').forEach(button=>button.onclick=load);
 };
 await load();
}
const AUTO_PLAN_SHARED_MODES=['rate','daily_cap','rate_and_daily','unthrottled'];
// Non-legacy pacing line for automatic AI plans (#2790). Names only the saved
// mode's own controls, like aiAdmissionControl; legacy text stays with each caller.
const AUTO_PLAN_MODE_CONTROLS={rate:'the shared rate throttle and provider backoff',daily_cap:'the daily spend cap and provider backoff',rate_and_daily:'the shared rate throttle, daily spend cap and provider backoff'};
function automaticPlanPacing(mode){
 if(mode==='unthrottled')return 'No plan-specific hourly limit; Mr Patchy rate and spend limits are off (Unthrottled), so only provider limits and backoff pace each plan.';
 return 'No plan-specific hourly limit; '+(Object.hasOwn(AUTO_PLAN_MODE_CONTROLS,mode)?AUTO_PLAN_MODE_CONTROLS[mode]:'the configured AI usage limits and provider backoff')+' pace each plan.';
}
function automaticPlanGateSlot(mode,announce=false){
 if(!AUTO_PLAN_SHARED_MODES.includes(mode))return '';
 return `<div class="help" data-auto-plan-gates${announce?' role="status"':''}>Loading shared AI start gates…</div>`;
}
async function loadAutomaticPlanGates(root,mode,current){
 const slot=root.querySelector('[data-auto-plan-gates]');
 if(!slot||!isAdmin())return;
 let snapshot;try{snapshot=await api('/settings/ai-control-status');}catch{snapshot=null;}
 if(!slot.isConnected||!current()||!isAdmin())return;
 if(!hasAiGateSnapshot(snapshot)||snapshot.mode!==mode||snapshot.can_start_now!==(snapshot.blockers.length===0)){
  slot.textContent='Shared AI start gates are unavailable right now. Plan readiness still depends on the shared controls.';
  return;
 }
 const otherChecks='Worker capacity, server readiness and plan-specific checks still apply.';
 if(snapshot.can_start_now){
  slot.textContent='The recorded shared AI start gates are open. '+otherChecks;
  return;
 }
 const next=aiGateTime(snapshot.next_start_at);
 const timing=next?`Next shared eligibility ${esc(next)}.`:'No scheduled shared start. Check the individual holds below.';
 slot.innerHTML=`<p>Shared AI start gates are holding new provider calls. ${timing} ${otherChecks}</p><ul>${aiGateItems(snapshot.blockers)}</ul>`;
}
const FLEET_AUTO_PLAN_STATES={off:['Off','disabled'],ai_disabled:['AI disabled','disabled'],not_configured:['Needs model and key','medium'],paused:['AI paused','medium'],held:['Response hold','medium'],inactive:['Server disabled','disabled'],ready:['Ready','low']};
function fleetAutoPlansContent(data){
 const count=value=>Number.isSafeInteger(value)&&value>=0?value.toLocaleString():'Unknown';
 const time=value=>typeof value==='number'&&Number.isFinite(value)&&value>0?date(value):'Unknown';
 const job=value=>value&&typeof value==='object'&&typeof value.state==='string'?value:null;
 const refresh='<div class="actions"><button type="button" class="fleet-auto-plans-refresh">Refresh automatic plan status</button></div>';
 const limits='<p class="help">Each server opts in on its Security tab. Plans are proposals for review and never execute automatically. Ready means a plan can be requested, not that one will start: AI pause, response holds and the shared AI start gates still decide.</p>';
 if(!data||typeof data!=='object'||!Array.isArray(data.items)||!data.totals||!data.pacing)return '<div class="notice" role="status"><p>Automatic AI plan status is unavailable in this response. This never means a plan will start.</p></div>'+limits+refresh;
 const t=data.totals,p=data.pacing;
 const pacing=p.mode==='legacy'?'Legacy fleet allowance: '+count(p.used)+' of '+count(p.limit)+' plan requests used this hour'+(typeof p.next_at==='number'?' · next free '+esc(time(p.next_at)):'')+'.':esc(automaticPlanPacing(p.mode));
 const summary='<div class="status-facts" role="status"><span><strong>'+count(t.servers)+'</strong>Servers opted in</span><span><strong>'+count(t.ready)+'</strong>Ready</span><span><strong>'+count(t.awaiting)+(t.awaiting_truncated?'+':'')+'</strong>Incidents awaiting an attempt</span><span><strong>'+count(t.active_plans)+'</strong>Plan jobs queued or running</span></div><p class="help">'+pacing+'</p>'+automaticPlanGateSlot(p.mode,true);
 const truncated=data.truncated===true?'<div class="notice">Only the first '+count(data.items.length)+' opted-in servers are shown, ordered by name. The totals count the listed servers only.</div>':'';
 if(!data.items.length)return summary+'<p>No server has automatic AI plans enabled. Turn them on from a server\'s Security tab.</p>'+limits+refresh;
 const rows=data.items.map(raw=>{
  const item=raw&&typeof raw==='object'?raw:{},state=FLEET_AUTO_PLAN_STATES[item.state]||['Unknown','unknown'];
  const name=typeof item.host_name==='string'&&item.host_name?esc(item.host_name):'Unknown server';
  const host=typeof item.host_id==='string'&&item.host_id?'<a href="'+serverLink(item.host_id,'security')+'">'+name+hostUpgradeBadge(item.host_id)+'</a>':name;
  const facts=[];
  facts.push(item.awaiting||item.awaiting_truncated?count(item.awaiting)+(item.awaiting_truncated?' or more':'')+' awaiting'+(item.oldest_awaiting_since?' · oldest updated '+esc(time(item.oldest_awaiting_since)):''):'Nothing awaiting');
  const active=job(item.active_plan),latest=job(item.latest_automatic);
  if(active)facts.push('Plan '+(active.state==='running'?'running':'queued')+' since '+esc(time(active.created)));
  facts.push(latest?'Latest automatic attempt: '+esc(latest.state)+' at '+esc(time(latest.created)):'No automatic attempt yet');
  return '<li><div>'+host+' <span class="badge '+state[1]+'">'+esc(state[0])+'</span></div><div class="help">'+facts.join(' · ')+'</div></li>';
 }).join('');
 return summary+truncated+'<ul class="fleet-auto-plans-list">'+rows+'</ul>'+limits+refresh;
}

// Fleet-wide release of failed automatic AI plan attempts (#1251). Admin-only; counts active servers only.
// Releasing sends no provider request: the automatic schedule retries each incident through the same gates.
async function fleetAutoPlanRetry(revision,root){
 const box=root.querySelector('.fleet-auto-plan-retry');if(!box||!isAdmin())return;let ticket=0;
 const load=async()=>{
  const turn=++ticket,current=()=>turn===ticket&&box.isConnected&&currentView(revision,'security')&&isAdmin();
  let data;try{data=await api('/security/auto-plan-failed');}catch{data=null;}
  if(!current())return;
  const failed=data&&Number.isSafeInteger(data.failed)&&data.failed>0?data.failed:0;
  if(!failed){box.hidden=true;box.innerHTML='';return;}
  box.innerHTML=`<p><strong>${esc(failed.toLocaleString())} open incident${failed===1?'':'s'}</strong> across enabled servers ${failed===1?'had its':'had their'} automatic AI plan attempt fail and will not be tried again automatically.</p><p class="help">Fix the cause first, such as the saved key, model or provider quota; the failed operations in Activity show the error. Retrying sends no provider request now: it lets the automatic schedule try each incident once more, one plan per server at a time, and AI pause, response holds and the shared AI start gates still apply. Disabled servers are not included.</p><div class="actions"><button type="button" class="fleet-auto-plan-retry-run">Retry failed automatic plans</button></div>`;
  box.hidden=false;
  box.querySelector('.fleet-auto-plan-retry-run').onclick=async e=>{const b=e.currentTarget;b.disabled=true;
   try{const r=await api('/security/auto-plan-failed/retry','POST');if(!current())return;
    const released=Number.isSafeInteger(r?.released)?r.released:0,left=Number.isSafeInteger(r?.remaining)?r.remaining:0;
    toast(released?`Released ${released.toLocaleString()} failed automatic plan attempt${released===1?'':'s'} for retry${left?`; ${left.toLocaleString()} still waiting, run it again`:''}`:'Nothing was released; the attempts may have changed');
    box.closest('#fleet-auto-plans')?.querySelector('.fleet-auto-plans-refresh')?.click();
    load();}
   catch(error){if(current())toast(error.message);}finally{if(b.isConnected)b.disabled=false;}};
 };
 await load();
}

async function aiRunPage(revision,context,base,parts){
 const root=context?.root||$('#content'),name=context?'servers':'ai-logs';
 const back=`<a class="button" href="${base}">← AI activity</a>`;
 let id;try{id=decodeURIComponent(parts[0]||'');}catch{id='';}
 if(!id||id.length>128||id.includes('/')){root.innerHTML=PatchyUI.error('Invalid AI run link','Return to AI activity and select a saved run.',back);return;}
 const tab=['summary','cost','timeline'].includes(parts[1])?parts[1]:'summary';
 let run;
 try{run=await api('/ai/runs/'+encodeURIComponent(id)+(context?'?host_id='+encodeURIComponent(context.hostId):''));}
 catch(error){if(!currentView(revision,name)||!root.isConnected)return;root.innerHTML=PatchyUI.error('Unable to open AI run',esc(error.message),back+'<button id="retry-ai-run">Retry</button>');const retry=root.querySelector('#retry-ai-run');if(retry)retry.onclick=render;return;}
 if(!currentView(revision,name)||!root.isConnected)return;
 document.title='AI run · '+run.purpose+' · Mr Patchy';$('#breadcrumb').textContent+=' / AI run / '+tab;
 const nav=`<nav class="overview-sections" aria-label="AI run pages">${[['summary','Summary'],['cost','Cost'],['timeline','Timeline']].map(([key,label])=>`<a href="${base}/run/${encodeURIComponent(id)}/${key}" ${key===tab?'class="active" aria-current="page"':''}>${label}</a>`).join('')}</nav>`;
 const summary=`<section class="card"><h2>Saved run</h2><dl class="ai-run-facts"><div><dt>Purpose</dt><dd>${esc(run.purpose)}</dd></div><div><dt>Model</dt><dd>${esc(run.model)}</dd></div><div><dt>Started</dt><dd>${date(run.started)}</dd></div><div><dt>Finished</dt><dd>${run.finished?date(run.finished):run.state==='running'?'Not yet':'Not recorded'}</dd></div><div><dt>API calls</dt><dd>${esc(run.calls)}</dd></div><div><dt>Run ID</dt><dd><code>${esc(run.id)}</code></dd></div></dl><h3>Last diagnostic</h3><pre class="ai-run-message">${esc(run.message||'No diagnostic saved.')}</pre><div class="ai-cost-total">${aiCost(run.cost)}</div></section>`;
 const timeline=`<section class="card"><h2>Run timeline</h2><p class="help">Saved stages describe processing at the recorded time; they do not certify current server health or response execution. Timing records use monotonic elapsed milliseconds and can overlap; do not add them together. Queue age includes policy/backoff waits. Older or interrupted runs may have incomplete timing coverage.</p><div class="timeline">${(run.events||[]).map(event=>`<div><section><h3>${esc(typeof event.stage==='string'&&event.stage.startsWith('timing_')?'Timing · '+event.stage.slice(7).replaceAll('_',' '):event.stage)}</h3><small>${date(event.created)}</small><pre class="ai-run-message">${esc(event.message)}</pre></section></div>`).join('')||'<p>No stage events were saved for this run.</p>'}</div></section>`;
 root.innerHTML=(context?'':heading('AI run detail','Saved AI processing, usage and diagnostic evidence.'))+back+`<div class="ai-run-title"><h2>AI run · ${esc(run.purpose)}</h2>${badge(run.state)}</div><p class="help">Read-only history. Browsing does not retry AI requests or approve actions. ${run.shared_batch?'Shared batch: displayed cost covers the whole run, not a per-server charge.':''}</p>`+nav+(tab==='cost'?`<section class="card">${aiCostDetails(run)}</section>`:tab==='timeline'?timeline:summary);
}
// Per-server linkage for one fleet known-good candidate. The page loads lazily
// below the candidate notice and only shows identifiers, never retained evidence.
function loadKnownGoodLinks(root,value,revision,view,offset=0){
 if(!value?.fingerprint||!(value.published||value.reused||value.review_required))return;
 const anchor=root.querySelector('.assessment-known-good');if(!anchor)return;
 let section=root.querySelector('#known-good-links');
 if(!section){section=document.createElement('section');section.id='known-good-links';section.className='known-good-links';section.setAttribute('aria-labelledby','known-good-links-title');section.setAttribute('aria-live','polite');anchor.after(section);}
 const token=String(Math.random());section.dataset.request=token;
 section.innerHTML='<h3 id="known-good-links-title">Linked servers</h3><p class="help" role="status">Loading linked assessments…</p>';
 const stale=()=>!currentView(revision,view)||!section.isConnected||section.dataset.request!==token;
 const roles={origin:'Published this candidate',reuse:'Exact-match reuse · no provider call',linked:'Independent AI assessment · same fingerprint'};
 api('/ai/known-good/'+encodeURIComponent(value.fingerprint)+'/observations?offset='+offset+'&limit=20').then(data=>{
  if(stale())return;
  const rows=data.items.map(i=>{const name=i.host_name||i.host_id;const link=`#investigations/item/${encodeURIComponent(i.subject)}/history/${encodeURIComponent(i.assessment_id)}`;return `<tr><td>${esc(name)}${i.host_active?hostUpgradeBadge(i.host_id):''}${i.host_active?'':' <span class="badge">Inactive server</span>'}</td><td>${esc(roles[i.role]||i.role)}</td><td>${date(i.created)}</td><td><a class="button" href="${link}">Review assessment</a></td></tr>`;}).join('');
  section.innerHTML=`<h3 id="known-good-links-title">Linked servers</h3><p class="help">${esc(data.total)} retained assessment(s) on the fleet are bound to fingerprint v${esc(data.version)}${data.active?'':' (revoked: each needs review)'}. Linkage is provenance only. It grants no approval and authorizes no response.</p>${rows?`<div class="table-wrap"><table><thead><tr><th>Server</th><th>Link</th><th>Recorded</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`:'<p class="help">No linked assessments are retained on this page.</p>'}<div class="actions"><button type="button" data-known-good-links="previous" ${data.offset?'':'disabled'}>Previous linked</button><button type="button" data-known-good-links="next" ${data.more?'':'disabled'}>Next linked</button></div>`;
  section.querySelector('[data-known-good-links="previous"]').onclick=()=>loadKnownGoodLinks(root,value,revision,view,Math.max(0,offset-20));
  section.querySelector('[data-known-good-links="next"]').onclick=()=>loadKnownGoodLinks(root,value,revision,view,offset+20);
 }).catch(error=>{
  if(stale())return;
  section.innerHTML=`<h3 id="known-good-links-title">Linked servers</h3>${PatchyUI.error('Unable to load linked assessments',esc(error.message),'<button type="button" data-known-good-links="retry">Retry</button>')}`;
  section.querySelector('[data-known-good-links="retry"]').onclick=()=>loadKnownGoodLinks(root,value,revision,view,offset);
 });
}
