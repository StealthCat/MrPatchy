'use strict';
/* UI for administrator features that previously had API endpoints only (#1684).
 Each panel reuses an existing endpoint, its role checks, revisions, validation
 and audit records. No panel starts a patch, response action or recovery step. */

const AdminTools=(()=>{

 const when=t=>t?new Date(t*1000).toLocaleString():'Not recorded';
 // datetime-local values are browser-local; the API requires an explicit UTC offset.
 const toLocalInput=epoch=>{if(!epoch)return '';const d=new Date(epoch*1000),pad=n=>String(n).padStart(2,'0');return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;};
 const toIsoInstant=value=>{const d=new Date(value);if(!value||Number.isNaN(d.getTime()))throw Error('Enter a complete date and time');if(toLocalInput(d.getTime()/1000)!==value.slice(0,16))throw Error('This local time does not exist. Choose another time.');return d.toISOString().replace('Z','+00:00');};
 const epochToIso=epoch=>new Date(epoch*1000).toISOString().replace('Z','+00:00');
 const list=value=>String(value||'').split(/[\n,]/).map(item=>item.trim()).filter(Boolean);
 // Disable a button while one request runs; report the outcome in the given status node.
 async function run(button,status,work,success){
  if(button)button.disabled=true;if(status)status.textContent='Saving…';
  try{const result=await work();if(status&&status.isConnected)status.textContent=success||'';return result;}
  catch(error){if(status&&status.isConnected)status.textContent=error.message;else toast(error.message);return undefined;}
  finally{if(button&&button.isConnected)button.disabled=false;}
 }

 /* ---------- Saved fleet queries (Servers page) ---------- */
 const filterSummary=f=>{
  const parts=[];if(f.os)parts.push('OS contains “'+f.os+'”');if(f.package)parts.push('package contains “'+f.package+'”');
  if(f.state)parts.push('state is '+f.state);if(f.enabled===true)parts.push('enabled only');if(f.enabled===false)parts.push('disabled only');
  if(f.overdue_only)parts.push('overdue updates');else if(f.updates_only)parts.push('pending updates');
  if(f.compliance)parts.push('compliance is '+f.compliance);if(f.overdue_age)parts.push('an update '+f.overdue_age+' days past its deadline');
  if(f.owner)parts.push('owner is “'+f.owner+'”');if(f.site)parts.push('site is “'+f.site+'”');if(f.environment)parts.push('environment is '+f.environment);if(f.criticality)parts.push('criticality is '+f.criticality);
  if(f.group_id)parts.push('group '+f.group_id);
  if(f.sha256)parts.push('retained SHA-256 '+f.sha256);
  if(f.cve)parts.push('open exposure to '+f.cve);
  return parts.join(' · ')||'All active servers';
 };
 async function savedFleetQueries(root){
  const admin=isAdmin();
  root.innerHTML=`<div class="card-head"><div><h2>Saved queries</h2><p class="help">Reusable server filters by OS, package, state, owner, site, environment, criticality and pending or overdue updates and open CVE exposure. Results are evaluated when you run them, and servers without a fresh observation are flagged rather than counted as compliant.</p></div>${admin?'<button id="fleet-query-new">+ New saved query</button>':''}</div><div id="fleet-query-list" role="status"><p class="help">Loading saved queries…</p></div>`;
  const target=root.querySelector('#fleet-query-list');
  let rows;
  try{rows=await api('/fleet/queries');}catch(error){if(target.isConnected)target.innerHTML=PatchyUI.error('Unable to load saved queries',esc(error.message));return;}
  if(!root.isConnected)return;
  target.innerHTML=rows.length?`<div class="table-wrap"><table class="fleet-query-table"><thead><tr><th>Name</th><th>Filter</th><th>Version</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows.map(q=>`<tr><td><strong>${esc(q.name)}</strong><small>By ${esc(q.created_by||'unknown')} · updated ${esc(when(q.updated))}</small></td><td>${esc(filterSummary(q.filter))}</td><td>v${q.version}</td><td><div class="actions">${q.filter.cve&&!admin?'<small>Administrators run CVE queries</small>':`<button data-query-run="${esc(q.id)}">Run</button>`}${admin?`<button data-query-edit="${esc(q.id)}">Edit</button><button class="danger" data-query-delete="${esc(q.id)}">Delete</button>`:''}</div></td></tr>`).join('')}</tbody></table></div>`:`<p class="help">No saved queries yet.${admin?' Create one to reuse a fleet filter.':' An administrator can create them.'}</p>`;
  const byId=new Map(rows.map(q=>[q.id,q]));
  const reload=()=>savedFleetQueries(root);
  root.querySelector('#fleet-query-new')?.addEventListener('click',()=>editFleetQuery(null,reload));
  root.querySelectorAll('[data-query-run]').forEach(b=>b.onclick=()=>runFleetQuery(byId.get(b.dataset.queryRun)));
  root.querySelectorAll('[data-query-edit]').forEach(b=>b.onclick=()=>editFleetQuery(byId.get(b.dataset.queryEdit),reload));
  root.querySelectorAll('[data-query-delete]').forEach(b=>b.onclick=()=>{
   const q=byId.get(b.dataset.queryDelete);
   modal('Delete saved query',`<p>Delete <strong>${esc(q.name)}</strong>? Servers and packages are not changed.</p><button class="primary" id="fleet-query-delete-confirm">Delete saved query</button>`);
   const confirm=$('#fleet-query-delete-confirm'),revision=modalRevision;
   confirm.onclick=async()=>{confirm.disabled=true;try{await api('/fleet/queries/'+encodeURIComponent(q.id),'DELETE');if(revision===modalRevision)$('#modal').close();toast('Saved query deleted');if(root.isConnected)await reload();}catch(error){toast(error.message);confirm.disabled=false;}};
  });
 }
 function editFleetQuery(query,reload){
  const f=query?.filter||{};
  modal(query?'Edit saved query':'New saved query',`<form id="fleet-query-form"><label>Name<input name="name" required maxlength="120" value="${esc(query?.name||'')}"></label>
   <div class="form-grid"><label>Operating system contains<input name="os" maxlength="120" value="${esc(f.os||'')}" placeholder="Ubuntu 24.04"></label><label>Package name contains<input name="package" maxlength="200" value="${esc(f.package||'')}" placeholder="openssl"></label>
   <label>Server state<input name="state" maxlength="40" value="${esc(f.state||'')}" list="fleet-query-states" placeholder="Any state"></label><label>Management<select name="enabled"><option value="">Enabled and disabled</option><option value="true">Enabled only</option><option value="false">Disabled only</option></select></label></div>
   <datalist id="fleet-query-states">${['online','offline','enrolling','error','unknown'].map(s=>`<option value="${s}">`).join('')}</datalist>
   <div class="form-grid"><label>Patch compliance<select name="compliance"><option value="">Any compliance</option><option value="compliant">Compliant</option><option value="overdue">Overdue</option><option value="unknown">Unknown (no fresh observation)</option></select></label><label>Update past its deadline by<select name="overdue_age"><option value="">Any time</option><option value="0-7">0–7 days</option><option value="8-30">8–30 days</option><option value="31+">Over 30 days</option></select></label></div>
   <div class="form-grid"><label>Owner is<input name="owner" maxlength="64" value="${esc(f.owner||'')}" placeholder="Any owner"></label><label>Site is<input name="site" maxlength="64" value="${esc(f.site||'')}" placeholder="Any site"></label>
   <label>Environment<select name="environment"><option value="">Any environment</option>${['production','staging','development','test'].map(v=>`<option value="${v}">${v[0].toUpperCase()+v.slice(1)}</option>`).join('')}</select></label><label>Criticality<select name="criticality"><option value="">Any criticality</option>${['low','medium','high','critical'].map(v=>`<option value="${v}">${v[0].toUpperCase()+v.slice(1)}</option>`).join('')}</select></label></div>
   <p class="help">Owner and site match the server's asset details exactly, including letter case. Servers without that detail do not match.</p>
   <div class="form-grid"><label>Asset group ID<input name="group_id" list="query-group-ids" maxlength="32" placeholder="Any group" value="${esc(f.group_id||'')}"><datalist id="query-group-ids"></datalist></label>
   <label>Recorded file SHA-256<input name="sha256" maxlength="64" pattern="[A-Fa-f0-9]{64}" value="${esc(f.sha256||'')}" placeholder="64 hex characters"></label></div>
   <p class="help">Group membership is evaluated when run. File matches come from retained trust observations and incidents and may be historical. Only administrators can see and run group or file hash queries.</p>
   <label>Open exposure to CVE<input name="cve" maxlength="40" value="${esc(f.cve||'')}" placeholder="CVE-2024-3094" pattern="\\s*[Cc][Vv][Ee]-[0-9]{4}-[0-9]{4,19}\\s*" aria-describedby="fleet-query-cve-help"></label>
   <p class="help" id="fleet-query-cve-help">Matches servers whose latest advisory scan of a package still classifies this CVE as affecting it. Servers that were never scanned do not match. Only administrators can run CVE queries.</p>
   <label class="check"><input type="checkbox" name="updates_only" ${f.updates_only?'checked':''}>Only servers with pending updates</label><label class="check"><input type="checkbox" name="overdue_only" ${f.overdue_only?'checked':''}>Only servers with updates past their priority deadline</label>
   <p class="help">Every field narrows the result. Leave a field empty to ignore it.</p><button class="primary">${query?'Save changes':'Create saved query'}</button><p class="help" role="status"></p></form>`);
  const ids=$('#query-group-ids');
  api('/asset-groups').then(data=>{if(ids.isConnected)ids.innerHTML=data.groups.map(g=>`<option value="${esc(g.id)}"></option>`).join('');}).catch(()=>{});
  const form=$('#fleet-query-form');form.elements.enabled.value=f.enabled===true?'true':f.enabled===false?'false':'';form.elements.compliance.value=f.compliance||'';form.elements.overdue_age.value=f.overdue_age||'';form.elements.environment.value=f.environment||'';form.elements.criticality.value=f.criticality||'';
  form.onsubmit=async event=>{
   event.preventDefault();const d=new FormData(form),revision=modalRevision;
   const body={name:d.get('name').trim(),filter:{os:d.get('os').trim(),package:d.get('package').trim(),state:d.get('state').trim(),enabled:d.get('enabled')===''?null:d.get('enabled')==='true',updates_only:d.has('updates_only'),overdue_only:d.has('overdue_only')}};
   // Optional criteria are sent only when set, so legacy definitions stay unchanged.
   for(const key of ['compliance','overdue_age','environment','criticality'])if(d.get(key))body.filter[key]=d.get(key);
   for(const key of ['owner','site','cve','group_id','sha256'])if(d.get(key).trim())body.filter[key]=d.get(key).trim();
   if(query)body.expected_version=query.version;
   const saved=await run(form.querySelector('button'),form.querySelector('[role=status]'),()=>api(query?'/fleet/queries/'+encodeURIComponent(query.id):'/fleet/queries',query?'PUT':'POST',body));
   if(saved&&revision===modalRevision){$('#modal').close();toast('Saved query stored');await reload();}
  };
 }
 function runFleetQuery(query){
  fleetResults('Saved query · '+query.name,filterSummary(query.filter),(offset,size)=>`/fleet/queries/${encodeURIComponent(query.id)}/results?offset=${offset}&limit=${size}`);
 }
 // One bounded, paginated results modal shared by saved queries and compliance drill-downs.
 function fleetResults(title,summary,url){
  modal(title,`<p class="help fleet-query-summary">${esc(summary)}</p><div id="fleet-query-results" role="status"><p class="help">Evaluating…</p></div><div class="actions"><button id="fleet-query-prev" disabled>Previous</button><button id="fleet-query-next" disabled>Next</button></div>`);
  const target=$('#fleet-query-results'),prev=$('#fleet-query-prev'),next=$('#fleet-query-next'),revision=modalRevision,size=50;let offset=0;
  const load=async()=>{
   prev.disabled=next.disabled=true;
   try{
    const data=await api(url(offset,size));
    if(revision!==modalRevision)return;
    const packages=h=>h.matching_packages.length?`<ul class="compact-list">${h.matching_packages.map(p=>`<li><code>${esc(p.name)}</code> ${esc(p.installed||'')}${p.candidate?' → '+esc(p.candidate):''} ${p.priority?badge(p.priority):''}${p.overdue?' <strong>overdue</strong>':''}</li>`).join('')}</ul>${h.matching_package_count>h.matching_packages.length?`<small>${h.matching_package_count-h.matching_packages.length} more matching packages</small>`:''}`:'<span class="help">No package criteria</span>';
    const cve=Boolean(data.cve_coverage),files=Boolean(data.file_coverage);
    const paths=h=>`<strong>${h.matching_file_count} observations</strong><ul class="compact-list">${h.matching_files.map(f=>`<li><code>${esc(f.path)}</code><small>${esc(f.kind)} · ${esc(f.source)} · ${esc(when(f.observed))}</small></li>`).join('')}</ul>`;
    const exposures=h=>`<ul class="compact-list">${h.matching_exposures.map(e=>`<li><code>${esc(e.package)}</code> ${esc(e.last_affected_version||'')} · ${esc(e.advisory_id)}${e.fixed_version?' · fixed in '+esc(e.fixed_version):''}<small>Affected in scans ${esc(when(e.first_affected_at))} to ${esc(when(e.last_affected_at))} · latest scan ${esc(when(e.last_observed_at))}${e.last_status&&e.last_status!=='affected'?' was '+esc(e.last_status)+', so this exposure is unresolved, not confirmed':''}</small></li>`).join('')}</ul>${h.matching_exposure_count>h.matching_exposures.length?`<small>${h.matching_exposure_count-h.matching_exposures.length} more open exposures</small>`:''}`;
    target.innerHTML=`<p><strong>${data.matched_hosts}</strong> matching servers · <strong>${data.stale_hosts}</strong> without a fresh observation · evaluated ${esc(when(data.as_of))}</p>${cve?`<p class="help">${esc(data.cve_coverage)}</p>`:''}${files?`<p class="help">${esc(data.file_coverage)}</p>`:''}${data.query?'<button id="export-query-page">Export current page as JSON</button><p class="help">Rechecks access and evaluates this page again at download time.</p>':''}${data.hosts.length?`<div class="table-wrap"><table><thead><tr><th>Server</th><th>State</th><th>Freshness</th>${files?'<th>File evidence</th>':''}${cve?'<th>Open exposures</th>':''}<th>Matching packages</th></tr></thead><tbody>${data.hosts.map(h=>`<tr><td><a href="${serverLink(h.id)}">${esc(h.name)}${hostUpgradeBadge(h.id)}</a>${h.enabled?'':'<small>Disabled</small>'}</td><td>${badge(h.state)}</td><td>${h.fresh?'Fresh':'<strong>Stale or missing</strong>'}<small>Last contact ${esc(when(h.last_seen))}</small></td>${files?`<td>${paths(h)}</td>`:''}${cve?`<td>${exposures(h)}</td>`:''}<td>${packages(h)}</td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No servers match this query.</p>'}`;
    const download=target.querySelector('#export-query-page');
    if(download)download.onclick=async()=>{
     download.disabled=true;
     try{
      const report=await api(url(data.offset,size));
      if(revision!==modalRevision||!download.isConnected)return;
      if(report.query.version!==data.query.version||report.group_revision!==data.group_revision)throw Error('Query or group changed. Run it again before exporting.');
      PatchyUI.downloadReport(report,'mrpatchy-query-v'+report.query.version+'-offset-'+report.offset+'-'+Math.floor(report.as_of)+'.json');
     }catch(error){if(revision===modalRevision)toast(error.message);}
     finally{download.disabled=false;}
    };
    prev.disabled=offset===0;next.disabled=offset+size>=data.matched_hosts;
   }catch(error){if(revision===modalRevision){target.innerHTML=PatchyUI.error('Unable to run this query',esc(error.message));prev.disabled=offset===0;}}
  };
  prev.onclick=()=>{offset=Math.max(0,offset-size);load();};next.onclick=()=>{offset+=size;load();};
  target.addEventListener('click',event=>{if(event.target.closest('a'))$('#modal').close();});
  load();
 }

 /* ---------- Fleet patch compliance (Servers page, #1950) ---------- */
 const hoursText=seconds=>{const h=Math.round(seconds/3600);return h===1?'1 hour':h+' hours';};
 function complianceCsvCell(value){
  let text=String(value??'');
  // Treat formula-like text as literal when a spreadsheet opens the report.
  if(typeof value==='string'&&(/^[=+\-@]/.test(text.trimStart())||/^[\t\r\n]/.test(text)))text="'"+text;
  return /[",\r\n]/.test(text)?'"'+text.replaceAll('"','""')+'"':text;
 }
 function downloadCompliance(data){
  const evaluatedAt=new Date(data.as_of*1000).toISOString();
  const freshAfter=new Date(data.freshness.fresh_after*1000).toISOString();
  const metadata=(key,value)=>['Report',key,'','','','','',value];
  const rows=[
   ['Section','Key','Label','Servers','Packages','Lower bound days (exclusive)','Upper bound days (inclusive)','Value'],
   metadata('evaluated_at_utc',evaluatedAt),metadata('definition_version',data.definition_version),
   metadata('enabled_servers',data.denominator.servers),metadata('population',data.denominator.description),
   metadata('freshness_window_seconds',data.freshness.window_seconds),metadata('fresh_after_utc',freshAfter),
   metadata('freshness_rule',data.freshness.description),metadata('bucket_scope',data.bucket_scope),
   ...Object.keys(data.deadlines_hours).sort().map(priority=>['Priority deadline (hours)',priority,'','','','','',data.deadlines_hours[priority]]),
   ...data.groups.map(group=>['Compliance',group.key,group.label,group.servers,'','','','']),
   ...data.overdue_age_buckets.map(bucket=>['Overdue age',bucket.key,bucket.label,bucket.servers,
    bucket.packages,bucket.min_days_overdue,bucket.max_days_overdue,'']),
  ];
  const csv=rows.map(row=>row.map(complianceCsvCell).join(',')).join('\r\n')+'\r\n';
  const url=URL.createObjectURL(new Blob(['\uFEFF',csv],{type:'text/csv;charset=utf-8'}));
  const link=document.createElement('a');
  link.href=url;
  link.download='mrpatchy-patch-compliance-'+evaluatedAt.slice(0,10)+'.csv';
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
 }
 // Server-side per-server rows (#2130), evaluated fresh with the summary's definition.
 async function downloadComplianceServers(button,status){
  const session=sessionRevision;
  button.disabled=true;status.textContent='Preparing per-server compliance CSV…';
  try{
   const response=await fetch('/api/fleet/patch-compliance/servers.csv',{headers:{'X-CSRF-Token':csrf}});
   if(session!==sessionRevision||!button.isConnected)return;
   if(!response.ok){
    let detail;try{detail=(await response.json()).detail;}catch{}
    // The error body can arrive after a sign-out or new sign-in; never act for a newer session.
    if(session!==sessionRevision||!button.isConnected)return;
    if(response.status===401)showLogin(csrf?'Session expired. Sign in again.':'');
    throw Error(apiErrorMessage(detail)||`Compliance export failed (HTTP ${response.status})`);
   }
   const truncated=response.headers.get('X-MrPatchy-Compliance-Export-Truncated')==='true';
   const limit=response.headers.get('X-MrPatchy-Compliance-Export-Max-Servers')||'';
   const blob=await response.blob();
   if(session!==sessionRevision||!button.isConnected)return;
   const url=URL.createObjectURL(new Blob([blob],{type:'text/csv'})),link=document.createElement('a');
   link.href=url;link.download='mrpatchy-patch-compliance-servers-'+new Date().toISOString().slice(0,10)+(truncated?'-partial':'')+'.csv';
   document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
   status.textContent=truncated?`Downloaded the first ${limit} servers by name. The file is marked partial. Download CSV for counts across all enabled servers.`:'Per-server compliance CSV downloaded. It was evaluated when downloaded, so counts can differ from the summary shown above.';
  }catch(error){if(session===sessionRevision&&button.isConnected)status.textContent='Download failed: '+error.message;}
  finally{if(button.isConnected)button.disabled=false;}
 }
 function exposureTiming(){
  modal('Time to fix',`<form id="timing-form"><label>Days since first affected scan<input name="days" type="number" value="30" min="1" max="365" required></label>
   <button class="primary">Refresh report</button></form><div id="timing-results" aria-live="polite"></div>`);
  const request=modalRequest(),form=$('#timing-form'),root=$('#timing-results');
  const labels={fixed:'Fixed version',resolved_after_reopen:'Resolved after reopening',resolved_not_listed:'No longer listed',open:'Open',stale:'Stale',invalid:'Invalid evidence'};
  const elapsed=seconds=>seconds==null?'Unknown':seconds<3600?Math.round(seconds/60)+' min':Math.round(seconds/360)/10+' h';
  const path='/cve-exposure/timing?';
  let ticket=0,days=30;
  const evidenceLabels={matches_resolution:'Installed source matches the resolved version',different_version:'Different source version installed',
   mixed_versions:'Multiple source versions installed',source_not_observed:'Source absent from installed records',inventory_unavailable:'Inventory unavailable or incomplete',
   package_unverified:'Incomplete package state',ecosystem_unverified:'Distribution mapping unavailable or changed',stale_inventory:'Inventory is stale or missing',
   inventory_predates_resolution:'Inventory predates resolution',no_explicit_resolution:'No explicit version resolution'};
  const markerLabels=new Map([
   ['binary_listed','A pending reboot names an installed binary from this source. The requesting version is unknown.'],
   ['no_match','The host needs a reboot. Its list names no installed binary from this source.'],
   ['incomplete','The host needs a reboot. Its package list is missing or incomplete.'],
   ['no_marker','No reboot marker was reported. A service restart may still be needed.'],
   ['unknown','Reboot evidence is unavailable.']
  ]);
  const kernelLabels=new Map([
   ['name_matches','The running kernel release matches an installed image name. The build and fix remain unverified.'],
   ['name_differs','The running kernel release differs from the installed image names for this source. Containers may share a host kernel.'],
   ['unknown','Running kernel release unavailable.']
  ]);
  const kernelDetail=s=>s?.state==='matches_resolution'&&kernelLabels.has(s.kernel_release)?
   `<small class="kernel-attribution">${esc(kernelLabels.get(s.kernel_release))}</small>`:'';
  const markerDetail=s=>s?.state==='matches_resolution'&&markerLabels.has(s.reboot_marker)?
   `<small class="reboot-attribution">${esc(markerLabels.get(s.reboot_marker))}</small>`:'';
  const sourceDetail=s=>s?`<small class="installed-source">${esc(evidenceLabels[s.state]||'Unverified')}${s.version?' · '+esc(s.version):''}${s.binary_count?' · '+esc(s.binary_count)+' binary records':''}</small>`:'';
  async function load(bucket='',offset=0,previous=null,inspect=''){
   const current=++ticket;
   const params=new URLSearchParams({days,bucket,offset,limit:25});
   if(inspect)params.set('inspect_id',inspect);
   if(previous){params.set('revision',previous.revision);params.set('as_of',previous.as_of);}
   root.textContent='Calculating from advisory scans…';
   try{
    const data=await api(path+params);
    if(current!==ticket||!request.active())return;
    const stats=data.time_to_fix;
    const bootDetail=i=>i.installed_source?.state!=='matches_resolution'?'':i.boot_change?
     `<small>Boot identity changed between ${esc(when(i.boot_change.before))} and ${esc(when(i.boot_change.after))} after version resolution. Running code remains unverified.</small>`:
     '<small>No confirmed boot change after version resolution.</small>';
    root.innerHTML=`<p>${esc(when(data.window.start))} – ${esc(when(data.as_of))}</p>
     ${Number.isFinite(data.inventory_fresh_after)&&Number.isFinite(data.inventory_checked_at)?
      `<p class="help timing-inventory">Inventory checked ${esc(when(data.inventory_checked_at))}. Both server contact and inventory collection must be on or after ${esc(when(data.inventory_fresh_after))}. Each page and export checks again.</p>`:''}
     <h3>${data.cohort} valid exposures · ${data.servers_in_window} servers in window</h3>
     <p>Each exposure is one server, package and advisory. Only enabled servers count. Open evidence older than seven days is stale. Invalid rows are excluded from the denominator.</p>
     <p>${stats?'Median '+elapsed(stats.median_seconds)+' · 90th percentile '+elapsed(stats.p90_seconds)+' · '+stats.count+' measured resolutions':'No measured resolutions'}</p>
     <p class="notice">Version evidence only. No effective fixes verified. A host reboot flag does not confirm a service restart.</p>
     <details><summary>Coverage and limits</summary><p>${esc(data.coverage)}</p><p>${esc(data.reboot_coverage)}</p></details>
     <div class="actions">${Object.entries({'':'All rows',...labels}).map(([key,label])=>`<button aria-pressed="${bucket===key}" data-timing="${key}">${label} · ${key?data[key]:data.cohort+data.invalid}</button>`).join('')}</div>
     <h3 tabindex="-1">${labels[bucket]||'All rows'} · ${data.matching_rows}</h3>
     ${data.items.length?`<div class="table-wrap"><table><thead><tr><th>Server and advisory</th><th>Version evidence</th><th>Last observation</th><th>Host reboot</th></tr></thead>
      <tbody>${data.items.map(i=>`<tr><td><a href="${serverLink(i.host_id)}">${esc(i.name)}${hostUpgradeBadge(i.host_id)}</a><small>${esc(i.advisory_id)} · ${esc(i.package)}</small></td>
      <td>${labels[i.category]}<small>${esc(i.first_affected_version||'Unknown')} · ${esc(when(i.first_affected_at))}</small>
      ${i.resolved_at?`<small>${esc(i.resolved_version||'Unknown')} · ${esc(when(i.resolved_at))}</small>`:''}
      ${i.category==='fixed'?elapsed(i.duration_seconds):''}
      ${['fixed','resolved_after_reopen'].includes(i.category)?`<div><button data-installed="${esc(i.id)}" aria-pressed="${!!i.installed_source}">${i.installed_source?'Recheck':'Check'} installed source</button></div>${sourceDetail(i.installed_source)}${markerDetail(i.installed_source)}${kernelDetail(i.installed_source)}${bootDetail(i)}`:''}</td>
      <td>${esc(when(i.last_observed_at))}</td><td>${esc(i.reboot_state.replaceAll('_',' '))}<small>${esc(when(i.reboot_observed))}</small></td></tr>`).join('')}</tbody></table></div>`:'<p>No matching exposure records.</p>'}
     <div class="actions"><button id="timing-prev" ${offset?'':'disabled'}>Previous</button><button id="timing-next" ${offset+data.limit>=data.matching_rows?'disabled':''}>Next</button>
     <button id="timing-download">Export summary and this page</button></div>
     <p class="help">Version 2 · Inventory checked ${esc(when(data.inventory_checked_at))}. Check one source at a time. Exports recheck access, current reboot flags and the selected source.</p>`;
    root.querySelectorAll('[data-timing]').forEach(b=>b.onclick=()=>load(b.dataset.timing,0,data));
    root.querySelectorAll('a').forEach(a=>a.onclick=()=>$('#modal').close());
    $('#timing-prev').onclick=()=>load(bucket,offset-data.limit,data);
    $('#timing-next').onclick=()=>load(bucket,offset+data.limit,data);
    root.querySelectorAll('[data-installed]').forEach(b=>b.onclick=()=>load(bucket,offset,data,b.dataset.installed));
    if(previous)(root.querySelector('[data-installed][aria-pressed=true]')||root.querySelector('[tabindex]')).focus();
    $('#timing-download').onclick=async event=>{
     const button=event.currentTarget;button.disabled=true;
     params.set('as_of',data.as_of);params.set('revision',data.revision);
     try{
      const report=await api(path+params);
      if(!request.active()||current!==ticket)return;
      const href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));
      const link=document.createElement('a');link.href=href;
      link.download='exposure-times-'+Math.floor(data.as_of)+'-'+(bucket||'all')+'-'+offset+'.json';
      document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(href),1000);
     }catch(error){request.error(error);}finally{button.disabled=false;}
    };
   }catch(error){if(current===ticket)root.textContent=error.message;}
  }
  form.onsubmit=e=>{e.preventDefault();days=Number(form.elements.days.value);load();};
  load();
 }
 async function patchCompliance(root){
  const head=(withDownload=false)=>`<div class="card-head"><div><h2>Patch compliance</h2><p class="help">Enabled servers grouped by update deadlines. A server without a fresh observation is counted as unknown, never as compliant.</p></div>${withDownload?'<div class="actions"><button type="button" id="compliance-download">Download CSV</button><button type="button" id="compliance-servers-download">Download server rows</button></div>':''}</div>`;
  root.innerHTML=head()+'<p class="help" role="status">Loading patch compliance…</p>';
  let data;
  try{data=await api('/fleet/patch-compliance');}catch(error){if(root.isConnected)root.innerHTML=head()+PatchyUI.error('Unable to load patch compliance',esc(error.message));return;}
  if(!root.isConnected)return;
  const total=data.denominator.servers,drill=new Map();
  const view=(item,label,summary)=>{drill.set(item.results,{label,summary});return item.servers?`<button type="button" data-compliance-results="${esc(item.results)}" aria-label="View ${item.servers} ${esc(label)} servers">View servers</button>`:'';};
  const share=n=>total?` <small>${Math.round(100*n/total)}%</small>`:'';
  root.innerHTML=head(true)+`<div class="table-wrap"><table class="compliance-table"><thead><tr><th>Group</th><th>Servers</th><th><span class="sr-only">Drill down</span></th></tr></thead><tbody>${data.groups.map(g=>`<tr><td><strong>${esc(g.label)}</strong><small>${esc(g.description)}</small></td><td>${g.servers}${share(g.servers)}</td><td>${view(g,g.label.toLowerCase(),g.description)}</td></tr>`).join('')}</tbody></table></div>
   <h3>Overdue updates by time past deadline</h3><div class="table-wrap"><table class="compliance-table"><thead><tr><th>Past deadline</th><th>Packages</th><th>Servers</th><th><span class="sr-only">Drill down</span></th></tr></thead><tbody>${data.overdue_age_buckets.map(b=>`<tr><td>${esc(b.label)}</td><td>${b.packages}</td><td>${b.servers}</td><td>${view(b,b.label.toLowerCase(),'Overdue servers with at least one update '+b.label.toLowerCase())}</td></tr>`).join('')}</tbody></table></div>
   <p class="help" id="compliance-servers-download-status" role="status"></p>
   <p class="help">Out of <strong>${total}</strong> enabled servers · fresh means contact and inventory within ${esc(hoursText(data.freshness.window_seconds))} · ${esc(data.bucket_scope)} · definition v${data.definition_version} · evaluated ${esc(when(data.as_of))}</p>`;
  if(isAdmin()){
   const timing=document.createElement('button');
   timing.id='time-to-fix';timing.textContent='View time to fix';timing.onclick=exposureTiming;
   root.append(timing);
  }
  root.querySelector('#compliance-download').onclick=()=>downloadCompliance(data);
  root.querySelector('#compliance-servers-download').onclick=event=>downloadComplianceServers(event.currentTarget,root.querySelector('#compliance-servers-download-status'));
  root.querySelectorAll('[data-compliance-results]').forEach(button=>button.onclick=()=>{
   const link=button.dataset.complianceResults,item=drill.get(link),sep=link.includes('?')?'&':'?';
   fleetResults('Patch compliance · '+item.label,item.summary,(offset,size)=>link.replace(/^\/api/,'')+`${sep}offset=${offset}&limit=${size}`);
  });
 }

 /* ---------- Change freezes (Patch schedules page) ---------- */
 function groupPicker(select,choices){
  const groups=new Map();
  for(const h of choices){
   const asset=h.asset||{};
   for(const [field,list] of [['Tag',asset.tags||[]],['Site',[asset.site]],['Environment',[asset.environment]],['Owner',[asset.owner]]]){
    for(const value of list.filter(Boolean)){
     const key=field+' · '+value;
     if(!groups.has(key))groups.set(key,new Set());
     groups.get(key).add(h.id);
    }
   }
  }
  if(!groups.size)return;
  const label=document.createElement('label');
  label.innerHTML=`Select a group snapshot<select><option value="">Choose a group</option>${[...groups].sort(([a],[b])=>a.localeCompare(b)).map(([key,ids])=>`<option value="${esc(key)}">${esc(key)} (${ids.size})</option>`).join('')}</select><small>Replaces the selection below. Later membership changes do not change the saved list.</small>`;
  select.closest('label').before(label);
  const picker=label.querySelector('select');
  picker.onchange=()=>{
   const ids=groups.get(picker.value);
   if(ids)for(const option of select.options)option.selected=ids.has(option.value);
   picker.value='';
  };
 }

 async function holidayCalendar(root,choices){
  const path='/operations/freezes/holidays',heading='<h3>Annual holiday calendar</h3>';
  let view;
  try{view=await api(path);}catch(error){if(root.isConnected)root.innerHTML=heading+PatchyUI.error('Cannot load holidays',esc(error.message));return;}
  if(!root.isConnected)return;
  const names=new Map(choices.map(h=>[h.id,h.name]));
  const draft=view.holidays||[];
  root.innerHTML=heading+`<p class="help">${esc(view.precedence)} Calendar edits invalidate emergency exceptions. Refresh Patch schedules after saving to update other panels.</p>
   ${view.policy_valid?'':`<p role="alert">${esc(view.error)} Saving replaces this invalid calendar.</p>`}
   ${view.ended_by_scope?.length?`<p>${view.ended_by_scope.length} holidays ended because all selected servers were deleted. Saving removes those entries.</p>`:''}
   <div id="holiday-list"></div>
   <form id="holiday-form"><fieldset><legend>Add a holiday</legend>
   <div class="form-grid"><label>Month<select name="month">${Array.from({length:12},(_,i)=>`<option value="${i+1}">${esc(new Date(2001,i,1).toLocaleString(undefined,{month:'long'}))}</option>`).join('')}</select></label>
   <label>Day of month<input type="number" name="day" min="1" max="31" required value="1"></label>
   <label>Duration in days<input type="number" name="days" min="1" max="31" required value="1"></label>
   <label>IANA timezone<input name="zone" required maxlength="64" value="${esc(Intl.DateTimeFormat().resolvedOptions().timeZone||'UTC')}"></label></div>
   <label>Reason<input name="holidayReason" required maxlength="200"></label>
   <label>Servers<select name="targets" multiple size="4">${choices.map(h=>`<option value="${esc(h.id)}">${esc(PatchyUI.upgradeOption(h))}</option>`).join('')}</select></label>
   <p class="help">An empty selection covers the entire fleet. Check the scope in the list before saving.</p>
   <button>Add holiday to list</button></fieldset></form>
   <button class="primary" id="save-holidays">Save holiday calendar</button><p id="holiday-status" role="status"></p>`;
  const list=root.querySelector('#holiday-list'),status=root.querySelector('#holiday-status'),form=root.querySelector('form'),fields=form.elements;
  groupPicker(fields.targets,choices);
  const draw=()=>{
   list.innerHTML=draft.length?draft.map((r,i)=>`<article class="notice"><strong>${esc(r.reason)}</strong> · ${r.month}/${r.day} · ${r.days} day(s) · ${esc(r.timezone)}
    <p>${r.server_ids?r.server_ids.map(id=>esc(names.get(id)||id)+hostUpgradeBadge(id)).join(', '):'Entire fleet'}</p>
    ${r.next_start?`<p>${r.active?'Active':'Next'} · ${esc(when(r.next_start))} – ${esc(when(r.next_end))} (your time) · ${esc(r.owner)}</p>`:'<p>Unsaved</p>'}
    <button data-remove-holiday="${i}">Remove holiday</button></article>`).join(''):'<p>No holidays listed.</p>';
   list.querySelectorAll('[data-remove-holiday]').forEach(b=>b.onclick=()=>{draft.splice(Number(b.dataset.removeHoliday),1);draw();status.textContent='Removed from list. Save to apply.';});
  };
  draw();
  form.onsubmit=e=>{
   e.preventDefault();
   const month=+fields.month.value,day=+fields.day.value,days=+fields.days.value,timezone=fields.zone.value.trim(),reason=fields.holidayReason.value.trim();
   const ids=[...fields.targets.selectedOptions].map(o=>o.value);
   if(!reason||!timezone||new Date(2001,month-1,day).getMonth()!==month-1){status.textContent='Choose a date that occurs every year, a timezone and a reason.';return;}
   draft.push({month,day,days,timezone,reason,...(ids.length?{server_ids:ids}:{})});
   draw();form.reset();status.textContent='Added to list. Save to apply.';
  };
  root.querySelector('#save-holidays').onclick=async e=>{
   const holidays=draft.map(({month,day,days,timezone,reason,server_ids})=>({month,day,days,timezone,reason,server_ids}));
   const saved=await run(e.currentTarget,status,()=>api(path,'PUT',{holidays,expected_revision:view.revision}));
   if(saved&&root.isConnected){
    toast('Holiday calendar saved');await holidayCalendar(root,choices);
    const reviews=document.querySelector('#freeze-reviews');
    if(reviews)await freezeReviews(reviews,choices);
   }
  };
 }
 async function freezeReviews(root,choices){
  const url='/operations/freezes/reviews';
  const title='<h3>Emergency exceptions</h3>';
  root.innerHTML=title+'<p>Checking exceptions…</p>';
  let view;
  try{view=await api(url);}catch(error){if(root.isConnected)root.innerHTML=title+PatchyUI.error('Cannot load reviews',esc(error.message));return;}
  if(!root.isConnected)return;
  if(!view.valid){root.innerHTML=title+'<p role="alert">Cannot verify freeze policy or reviews. No exceptions will apply.</p>';return;}
  const me=String(currentUser?.username||'').toLowerCase();
  const name=id=>choices.find(h=>h.id===id)?.name||id;
  const freezeName=f=>f.reason+' · ends '+when(f.end)+' · '+f.owner;
  const describe=r=>esc(r.operations.join(', ').replaceAll('_',' ')+' on '+r.server_ids.map(name).join(', ')+' until '+when(r.expires_at));
  const record=r=>{
   const pending=r.status==='pending',review=pending&&r.requested_by.toLowerCase()!==me;
   const freeze=view.active.find(f=>f.digest===r.freeze_digest);
   const button=(action,label)=>`<button data-decision="${action}" data-review="${esc(r.digest)}">${label}</button>`;
   return `<article class="notice"><strong>${esc(r.status)} · ${describe(r)}</strong><p>${freeze?esc(freezeName(freeze)):'Freeze ended'}</p>
    ${r.history.map(e=>`<p>${esc(e.actor)} · ${esc(e.action)} · ${esc(when(e.at))}<br>${esc(e.note)}</p>`).join('')}
    <div class="actions">${review&&freeze?button('approve','Approve')+button('reject','Reject'):''}${pending||r.status==='approved'?button('revoke','Revoke'):''}</div></article>`;
  };
  root.innerHTML=title+`<p class="help">Only a second administrator can approve an exception. It applies to all matching work, including queued and scheduled jobs. Each overlapping freeze needs separate approval. Other checks stay in force. Changing either freeze calendar clears all exceptions.</p>
   <button type="button" id="reload-reviews">Refresh reviews</button>
   <p role="status" id="review-status"></p>${view.records.map(record).join('')}
   ${view.active.length?`<form id="freeze-request"><fieldset><legend>Request an exception</legend>
    <label>Active freeze<select name="freeze" required>${view.active.map(f=>`<option value="${esc(f.digest)}">${esc(freezeName(f))}</option>`).join('')}</select></label>
    <div class="form-grid"><label>Server<select name="server" required></select></label>
    <label>Operation<select name="operation" required><option value="">Choose operation</option><option value="patch">Patch</option><option value="repair">Repair</option><option value="release_upgrade">Release upgrade</option></select></label>
    <label>Minutes from request, up to freeze end<input type="number" name="minutes" min="1" max="1440" value="30" required></label></div>
    <label>Reason<input name="reason" required maxlength="500"></label><button>Request review</button></fieldset></form>`:'<p>No active freezes to request an exception for.</p>'}`;
  const reload=()=>freezeReviews(root,choices);
  root.querySelector('#reload-reviews').onclick=reload;
  const form=root.querySelector('form');
  if(form){
   const fields=form.elements;
   fields.freeze.onchange=()=>{
    const ids=view.active.find(f=>f.digest===fields.freeze.value).server_ids;
    fields.server.innerHTML='<option value="">Choose server</option>'+choices.filter(h=>h.enabled!==false&&(!ids||ids.includes(h.id))).map(h=>`<option value="${esc(h.id)}">${esc(PatchyUI.upgradeOption(h))}</option>`).join('');
   };
   fields.freeze.onchange();
   form.onsubmit=async e=>{
    e.preventDefault();
    const body={action:'request',digest:fields.freeze.value,host_id:fields.server.value,operation:fields.operation.value,minutes:Number(fields.minutes.value),note:fields.reason.value};
    if(await run(form.querySelector('button'),root.querySelector('#review-status'),()=>api(url,'POST',body)))await reload();
   };
  }
  root.querySelectorAll('[data-decision]').forEach(button=>button.onclick=()=>{
   const {decision:action,review:digest}=button.dataset;
   const row=view.records.find(r=>r.digest===digest);
   modal(button.textContent+' exception',`<p>${describe(row)}</p><p>${esc(row.requested_by)} · ${esc(row.reason)}</p><form id="freeze-decision"><label>Review note<input name="note" required maxlength="500"></label><p role="status"></p><button class="primary">Confirm ${esc(action)}</button></form>`);
   const request=modalRequest(),decision=$('#freeze-decision');
   decision.onsubmit=async e=>{
    e.preventDefault();
    if(await run(decision.querySelector('button'),decision.querySelector('[role=status]'),()=>api(url,'POST',{digest,action,note:decision.elements.note.value}))){
     request.close('Review recorded');
     if(root.isConnected)await reload();
    }
   };
  });
 }
 async function changeFreezes(root){
  root.innerHTML='<h2>Change freezes</h2><p class="help">Loading change freezes…</p>';
  let view,hostList;
  try{[view,hostList]=await Promise.all([api('/operations/freezes'),api('/hosts')]);}catch(error){if(root.isConnected)root.innerHTML='<h2>Change freezes</h2>'+PatchyUI.error('Unable to load change freezes',esc(error.message));return;}
  if(!root.isConnected)return;
  const now=Date.now()/1000,names={...(view.servers||{})};
  const choices=(hostList||[]).filter(h=>!h.deleted_at).sort((a,b)=>String(a.name).localeCompare(String(b.name)));
  choices.forEach(h=>{names[h.id]=h.name;});
  const scopeText=ids=>ids&&ids.length?ids.map(id=>names[id]||id).join(', '):'All servers';
  const scoped=view.scoped_active?` ${view.scoped_active===1?'One server-scoped freeze is':view.scoped_active+' server-scoped freezes are'} active; only the servers it lists are blocked.`:'';
  const status=!view.policy_valid?`<div class="notice" role="alert">${esc(view.error)} Save a corrected list below to repair it.</div>`:view.blocked?`<div class="notice" role="status"><strong>A fleet-wide change freeze is active.</strong> Patch, repair and release-upgrade dispatch is blocked for every server unless covered by an approved emergency exception${view.clear_at?' until '+esc(when(view.clear_at)):''}.${esc(scoped)}</div>`:view.scoped_active?`<div class="notice" role="status"><strong>${esc(scoped.trim())}</strong></div>`:'<p>'+badge('clear')+' No freeze is active now.</p>';
  const ended=(view.ended_by_scope||[]).length?`<p class="help" role="status">${view.ended_by_scope.length===1?'One server-scoped freeze has':view.ended_by_scope.length+' server-scoped freezes have'} ended because every listed server was deleted (${view.ended_by_scope.map(r=>esc(r.reason)).join(', ')}). ${view.ended_by_scope.length===1?'It is':'They are'} not applied to other servers and will be removed the next time you save.</p>`:'';
  const rows=view.freezes||[];
  root.innerHTML=`<h2>Change freezes</h2><p class="help">${esc(view.precedence)}</p>${status}${ended}
   <form id="freeze-form"><div class="table-wrap"><table class="freeze-table"><thead><tr><th>Starts</th><th>Ends</th><th>Applies to</th><th>Reason</th><th>Owner</th><th><span class="sr-only">Remove</span></th></tr></thead><tbody id="freeze-rows"></tbody></table></div>
   <fieldset class="freeze-add"><legend>Add a freeze</legend><div class="form-grid"><label>Starts (local time)<input type="datetime-local" name="start"></label><label>Ends (local time)<input type="datetime-local" name="end"></label></div><label>Reason<input name="reason" maxlength="200" placeholder="Quarter-end trading window"></label><label>Servers<select name="servers" multiple size="${Math.min(6,Math.max(2,choices.length))}">${choices.map(h=>`<option value="${esc(h.id)}">${esc(PatchyUI.upgradeOption(h))}</option>`).join('')}</select></label><p class="help">Select no servers to freeze the whole fleet. Selected servers are the only ones the freeze blocks.</p><button type="button" id="freeze-add">Add to list</button></fieldset>
   <p class="help">Freezes are saved as one list. Times are shown in ${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)} and stored in UTC. A repeated local time uses the first occurrence. A freeze ends on its own at its end time. A deleted server drops out of a freeze's server list.</p><button class="primary" id="freeze-save">Save change freezes</button><p class="help" role="status" id="freeze-status"></p></form>`;
  const draft=rows.map(r=>({start:epochToIso(r.start),end:epochToIso(r.end),reason:r.reason,owner:r.owner,startEpoch:r.start,endEpoch:r.end,server_ids:r.server_ids||[],removed:r.removed_servers||0}));
  const body=root.querySelector('#freeze-rows'),form=root.querySelector('#freeze-form'),statusNode=root.querySelector('#freeze-status');
  groupPicker(form.elements.servers,choices);
  const calendar=document.querySelector('#annual-holidays');
  if(calendar&&!calendar.dataset.loaded){calendar.dataset.loaded='true';holidayCalendar(calendar,choices);}
  const reviews=document.createElement('div');
  reviews.id='freeze-reviews';root.append(reviews);freezeReviews(reviews,choices);
  const draw=()=>{body.innerHTML=draft.length?draft.map((r,i)=>`<tr><td>${esc(when(r.startEpoch))}</td><td>${esc(when(r.endEpoch))}${r.endEpoch<=now?' <small>ended</small>':r.startEpoch<=now?' <small>active</small>':''}</td><td>${esc(scopeText(r.server_ids))}${r.removed?` <small>${r.removed} deleted server${r.removed===1?'':'s'} removed</small>`:''}</td><td>${esc(r.reason)}</td><td>${esc(r.owner||'You, when saved')}</td><td><button type="button" data-freeze-remove="${i}">Remove</button></td></tr>`).join(''):'<tr><td colspan="6" class="help">No change freezes are saved.</td></tr>';
   body.querySelectorAll('[data-freeze-remove]').forEach(b=>b.onclick=()=>{draft.splice(+b.dataset.freezeRemove,1);draw();statusNode.textContent='Removed from the list. Save to apply.';});};
  draw();
  root.querySelector('#freeze-add').onclick=()=>{
   const start=form.elements.start.value,end=form.elements.end.value,reason=form.elements.reason.value.trim(),servers=[...form.elements.servers.selectedOptions].map(o=>o.value);
   try{
    if(!reason)throw Error('Enter a reason for the freeze');
    const s=toIsoInstant(start),e=toIsoInstant(end),se=new Date(start).getTime()/1000,ee=new Date(end).getTime()/1000;
    if(ee<=se)throw Error('A freeze must end after it starts');
    draft.push({start:s,end:e,reason,owner:'',startEpoch:se,endEpoch:ee,server_ids:servers,removed:0});draft.sort((a,b)=>a.startEpoch-b.startEpoch);
    form.elements.start.value=form.elements.end.value=form.elements.reason.value='';[...form.elements.servers.options].forEach(o=>{o.selected=false;});draw();statusNode.textContent='Added to the list. Save to apply.';
   }catch(error){statusNode.textContent=error.message;}
  };
  form.onsubmit=async event=>{
   event.preventDefault();
   const saved=await run(root.querySelector('#freeze-save'),statusNode,()=>api('/operations/freezes','PUT',{freezes:draft.map(({start,end,reason,server_ids})=>server_ids.length?{start,end,reason,server_ids}:{start,end,reason}),expected_revision:view.revision}));
   if(saved&&root.isConnected){toast('Change freezes saved');await changeFreezes(root);}
  };
 }

 /* ---------- Package deferrals (Patch schedules page) ---------- */
 // Enforcement is opt-in, revision checked and never grants approval.
 const deferralActions={created:'Created',extended:'Extended',reviewed:'Reviewed',revoked:'Revoked'};
 async function packageDeferrals(root){
  const title='<h2>Package deferrals</h2>';
  root.innerHTML=title+'<p class="help">Loading package deferrals…</p>';
  let view,hostList;
  try{[view,hostList]=await Promise.all([api('/operations/deferrals'),api('/hosts')]);}catch(error){if(root.isConnected)root.innerHTML=title+PatchyUI.error('Unable to load package deferrals',esc(error.message));return;}
  if(!root.isConnected)return;
  const names={...(view.servers||{})};
  const choices=(hostList||[]).filter(h=>!h.deleted_at).sort((a,b)=>String(a.name).localeCompare(String(b.name)));
  const note=`<div class="notice" role="note"><strong>${!view.policy_valid?'Cannot verify enforcement.':view.applied_by_scheduler?'Enforcement enabled.':'Does not change dispatch.'}</strong> ${esc(view.note||'Scheduling does not consult deferrals, so they do not change what is dispatched.')}</div>`;
  if(!view.policy_valid){root.innerHTML=title+note+`<div class="notice" role="alert">${esc(view.error||'Saved package deferrals are malformed.')}</div>`;return;}
  const rows=view.deferrals||[];
  const scopeText=row=>{const ids=row.deferral.server_ids||[];if(!ids.length)return 'All servers';const live=ids.filter(id=>names[id]).map(id=>esc(names[id])+hostUpgradeBadge(id));const gone=(row.missing_servers||[]).length;return (live.length?live.join(', '):'No live servers')+(gone?` <small>${gone} deleted server${gone===1?'':'s'}</small>`:'');};
  const open=row=>row.state==='active'||row.state==='pending';
  const historyText=row=>`<details><summary>${row.history.length} history entr${row.history.length===1?'y':'ies'}</summary><ul class="deferral-history">${row.history.map(h=>`<li>${esc(deferralActions[h.action]||h.action)} by ${esc(h.actor)} · ${esc(when(h.at))}</li>`).join('')}</ul></details>`;
  // The API refuses a review by the deferral's own owner, so only another administrator sees Mark reviewed.
  const me=String(currentUser?.username||'').toLowerCase();
  const ownDeferral=row=>String(row.deferral.owner||'').toLowerCase()===me;
  const reviewable=row=>open(row)&&!row.deferral.review&&!ownDeferral(row);
  const actions=row=>open(row)?`<button type="button" data-deferral-extend="${esc(row.id)}">Extend</button>${reviewable(row)?`<button type="button" data-deferral-review="${esc(row.id)}">Mark reviewed</button>`:''}<button type="button" data-deferral-revoke="${esc(row.id)}">Revoke</button>`:`<button type="button" data-deferral-delete="${esc(row.id)}">Delete</button>`;
  const table=rows.length?rows.map(row=>{const d=row.deferral;return `<tr data-deferral="${esc(row.id)}"><td>${badge(row.state)}${row.state==='pending'?'<small>Not started</small>':''}</td><td><strong>${esc(d.package)}</strong>${d.version?`<small>version ${esc(d.version)}</small>`:'<small>any version</small>'}</td><td>${scopeText(row)}</td><td>${esc(d.reason)}<small>Owner ${esc(d.owner)}</small></td><td>${esc(when(d.expires_at))}${d.review?`<small>Reviewed by ${esc(d.review.actor)} · ${esc(when(d.review.at))}</small>`:(open(row)?(ownDeferral(row)?'<small>Needs review by another administrator</small>':'<small>Not reviewed</small>'):'<small>Not reviewed</small>')}</td><td>${historyText(row)}</td><td><div class="actions">${actions(row)}</div></td></tr>`;}).join(''):'<tr><td colspan="7" class="help">No package deferrals are saved.</td></tr>';
  root.innerHTML=`${title}<p class="help">Record why an update to a package is being held back on purpose, who owns that decision and when it ends. A deferral lasts at most 90 days, keeps a review history and requires another administrator’s review to defer critical updates.</p>${note}
   <button id="deferral-mode">${view.applied_by_scheduler?'Disable':'Enable'} enforcement</button>
   <div class="table-wrap deferral-wrap"><table class="deferral-table"><thead><tr><th>State</th><th>Package</th><th>Applies to</th><th>Reason</th><th>Expires</th><th>History</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody id="deferral-rows">${table}</tbody></table></div>
   <p class="help" role="status" id="deferral-status"></p>
   <form id="deferral-form"><fieldset class="deferral-add"><legend>Add a deferral</legend><div class="form-grid"><label>Package<input name="package" required maxlength="240" placeholder="openssl"></label><label>Version (optional)<input name="version" maxlength="240" placeholder="Any version"></label><label>Expires (local time)<input type="datetime-local" name="expires" required></label></div><label>Reason<input name="reason" required maxlength="200" placeholder="Vendor certification pending"></label><label>Servers<select name="servers" multiple size="${Math.min(6,Math.max(2,choices.length))}">${choices.map(h=>`<option value="${esc(h.id)}">${esc(PatchyUI.upgradeOption(h))}</option>`).join('')}</select></label><p class="help">Select no servers to record the deferral for the whole fleet. Times are shown in ${esc(Intl.DateTimeFormat().resolvedOptions().timeZone)} and stored in UTC. You are recorded as the owner.</p><button class="primary" id="deferral-save">Save deferral</button></fieldset></form>`;
  const statusNode=root.querySelector('#deferral-status'),form=root.querySelector('#deferral-form');
  const byId=id=>rows.find(row=>row.id===id);
  const reload=async message=>{if(!root.isConnected)return;await packageDeferrals(root);const node=root.querySelector('#deferral-status');if(node)node.textContent=message;};
  const revise=async(button,id,body,message)=>{const saved=await run(button,statusNode,()=>reviseCall(id,body));if(saved)await reload(message);};
  form.onsubmit=async event=>{
   event.preventDefault();
   let expires;try{expires=toIsoInstant(form.elements.expires.value);}catch(error){statusNode.textContent=error.message;return;}
   const version=form.elements.version.value.trim();
   const body={package:form.elements.package.value.trim(),reason:form.elements.reason.value.trim(),expires_at:expires,server_ids:[...form.elements.servers.selectedOptions].map(o=>o.value),expected_revision:view.revision};
   if(version)body.version=version;
   const saved=await run(root.querySelector('#deferral-save'),statusNode,()=>api('/operations/deferrals','POST',body));
   if(saved)await reload(view.applied_by_scheduler?'Deferral saved. Enforcement is enabled.':'Deferral saved. It is recorded for review and does not change dispatch.');
  };
  root.querySelectorAll('[data-deferral-review]').forEach(b=>b.onclick=()=>revise(b,b.dataset.deferralReview,{action:'reviewed'},'Review recorded.'));
  // Revoke, delete and extend confirm in the shared dialog; a refusal is shown there and the page stays.
  const confirmAction=(heading,html,label,work,message)=>{
   modal(heading,html+`<p class="help" role="status" id="deferral-dialog-status"></p><button class="primary" id="deferral-confirm">${esc(label)}</button>`);
   const request=modalRequest();
   $('#deferral-confirm').onclick=async event=>{const button=event.currentTarget;if(button.disabled)return;button.disabled=true;
    try{await work();if(request.close(message)&&root.isConnected)await reload(message);}
    catch(error){const node=$('#deferral-dialog-status');if(request.active()&&node)node.textContent=error.message;else request.error(error);if(request.active())button.disabled=false;}};
  };
  root.querySelector('#deferral-mode').onclick=()=>{
   const enabled=!view.applied_by_scheduler,label=enabled?'Enable enforcement':'Disable enforcement';
   const message=enabled?'Apply all active deferrals to explicit manual and scheduled selections? Queued patches containing deferred packages will fail validation. Critical updates need independent review to defer. Dependencies may still change.':'Stop applying all package deferrals? Matching packages will return to normal eligibility checks. Saved records will remain.';
   confirmAction(label,'<p>'+message+'</p>',label,()=>api('/operations/deferrals/enforcement','PUT',{enabled,expected_revision:view.revision}),'Enforcement '+(enabled?'enabled.':'disabled.'));
  };
  const reviseCall=(id,body)=>api('/operations/deferrals/'+encodeURIComponent(id)+'/revise','POST',{...body,expected_revision:view.revision});
  root.querySelectorAll('[data-deferral-revoke]').forEach(b=>b.onclick=()=>{const row=byId(b.dataset.deferralRevoke);
   confirmAction('Revoke deferral',`<p>Revoke the deferral for <strong>${esc(row.deferral.package)}</strong>? It ends now and stays in its review history.</p>`,'Revoke deferral',()=>reviseCall(row.id,{action:'revoked'}),'Deferral revoked.');});
  root.querySelectorAll('[data-deferral-delete]').forEach(b=>b.onclick=()=>{const row=byId(b.dataset.deferralDelete);
   confirmAction('Delete deferral',`<p>Delete the ended deferral for <strong>${esc(row.deferral.package)}</strong>? Its audit records are kept.</p>`,'Delete deferral',()=>api('/operations/deferrals/'+encodeURIComponent(row.id)+'?expected_revision='+encodeURIComponent(view.revision),'DELETE'),'Deferral deleted.');});
  root.querySelectorAll('[data-deferral-extend]').forEach(b=>b.onclick=()=>{const row=byId(b.dataset.deferralExtend);
   confirmAction('Extend deferral',`<p>Choose a new expiry for <strong>${esc(row.deferral.package)}</strong>. The new expiry can be at most 90 days from now. Extending clears the current review.</p><label>New expiry (local time)<input type="datetime-local" id="deferral-extend-expires" value="${esc(toLocalInput(row.deferral.expires_at))}"></label>`,'Extend deferral',
    ()=>reviseCall(row.id,{action:'extended',expires_at:toIsoInstant($('#deferral-extend-expires').value)}),'Deferral extended.');});
 }

 /* ---------- Change freeze state (server Maintenance tab) ---------- */
 async function serverFreeze(root,hostId){
  root.innerHTML='<h3>Change freeze</h3><p class="help">Checking change freezes…</p>';
  let data;
  try{data=await api('/operations/'+encodeURIComponent(hostId)+'/freeze');}catch(error){if(root.isConnected)root.innerHTML='<h3>Change freeze</h3>'+PatchyUI.error('Unable to load change freeze state',esc(error.message));return;}
  if(!root.isConnected)return;
  const list=data.active.map(r=>`<li>${esc(r.reason)} · ${r.scope==='fleet'?'whole fleet':'this server'} · ends ${esc(when(r.end))} · ${esc(r.owner)}</li>`).join('');
  root.innerHTML='<h3>Change freeze</h3>'+(!data.policy_valid?`<div class="notice" role="alert">${esc(data.error)}</div>`:data.frozen?`<div class="notice" role="status"><strong>This server is frozen${data.clear_at?' until '+esc(when(data.clear_at)):''}.</strong> Patch, repair and release-upgrade dispatch waits until then unless an approved exception applies; queued jobs are re-checked at dispatch.</div><ul>${list}</ul>`:'<p>'+badge('clear')+' No change freeze applies to this server now.</p>')+'<p class="help">Edit freezes under Patch schedules → Change freezes.</p>';
 }

 /* ---------- Application probes (server Maintenance tab) ---------- */
 async function healthGate(root,hostId){
  if(!root||!isAdmin())return;
  const path='/hosts/'+encodeURIComponent(hostId)+'/patch-preflight';
  root.innerHTML='<h3>Patch health policy</h3><p>Checking agent evidence…</p>';
  function display({gate,threshold_percent},saved=false){
   if(!root.isConnected)return;
   const state=gate.enabled?(gate.reasons.length?'Patches blocked':'Health requirements met'):'Advisory only';
   root.innerHTML=`<h3>Patch health policy</h3><p><strong>${state}</strong></p>
    <p>Require fresh agent evidence of clock synchronization and more than ${esc(threshold_percent)}% available root space, root inodes and memory. This covers manual, scheduled and staged package patches, including their automatic reboots.</p>
    ${gate.reasons.length?`<p>${gate.enabled?'Blocking reasons':'Would block if enabled'}</p><ul>${gate.reasons.map(r=>`<li>${esc(r)}</li>`).join('')}</ul>`:''}
    <form><label><input type="checkbox" name="enabled" ${gate.enabled?'checked':''}> Require health checks before patching</label>
    <label>Reason for change<input name="reason" required maxlength="240"></label>
    <button type="submit">Save patch policy</button><p role="status">${saved?'Patch policy saved.':''}</p></form>`;
   const form=root.querySelector('form'),button=form.querySelector('button');
   form.onsubmit=async event=>{
    event.preventDefault();
    const data=new FormData(form);
    button.disabled=true;
    try{display(await api(path,'PUT',{enabled:data.has('enabled'),expected_revision:gate.revision,reason:data.get('reason')}),true);}
    catch(error){form.querySelector('[role=status]').textContent=error.message;button.disabled=false;}
   };
  }
  try{display(await api(path));}
  catch(error){if(root.isConnected)root.innerHTML='<h3>Patch health policy</h3>'+PatchyUI.error('Unable to load patch policy',error.message);}
 }
 async function resourceTrends(root,hostId){
  if(!root||!isAdmin())return;
  root.innerHTML='<h3>Resource history</h3><p>Reading recent observations…</p>';
  let data;
  try{data=await api('/hosts/'+encodeURIComponent(hostId)+'/resource-history');}
  catch(error){if(root.isConnected)root.innerHTML='<h3>Resource history</h3>'+PatchyUI.error('Unable to load resource history',error.message);return;}
  if(!root.isConnected)return;
  const labels={disk_available_percent:'Root space available',inodes_available_percent:'Root inodes available',memory_available_percent:'Memory available',
   cpu_pressure_avg60:'CPU stalled · 60 s',memory_pressure_avg60:'Memory stalled · 60 s',clock_synchronized:'Clock synchronized'};
  const value=v=>v==null?'Unknown':typeof v==='boolean'?(v?'Yes':'No'):Number(v).toFixed(1)+'%';
  root.innerHTML=`<h3>Resource history</h3>
   <p>${esc(data.samples)} samples · ${esc(data.buckets)} of ${esc(data.max_buckets)} hourly intervals · Last sample ${esc(when(data.last_collected))}</p>
   ${data.current?'':'<p class="notice">No current observation. Past alerts stay visible until fresh evidence clears them.</p>'}
   <div class="table-wrap"><table><thead><tr><th>Signal</th><th>Now</th><th>Low – high</th><th>Samples</th><th>Alert</th></tr></thead>
   <tbody>${data.signals.map(s=>`<tr><td>${esc(labels[s.name]||s.name)}</td><td>${esc(value(s.value))}${typeof s.value==='number'?`<br><meter min="0" max="100" value="${esc(s.value)}" aria-label="${esc(labels[s.name])}" class="signal-meter"></meter>`:''}</td>
   <td>${s.summary?esc(value(s.summary.min)+' – '+value(s.summary.max)):'—'}</td>
   <td>${s.name==='clock_synchronized'?'Latest only':esc((s.summary?.coverage.with_value||0)+' / '+data.samples)}</td>
   <td>${s.level==='attention'?'<strong>Attention</strong>':s.status==='unknown'?'Unknown':s.status==='attention'?'Watching':'None'}</td></tr>`).join('')}</tbody></table></div>
   <details><summary>How alerts work</summary><p class="help">Available capacity at or below ${esc(data.low_percent)}%, stalled time at or above ${esc(data.pressure_percent)}%, or an unsynchronized clock counts toward an alert. Three observations raise an alert and three clear readings resolve it. Unknown values never clear an alert. A gap over 15 minutes resets the counts. These signals never start a change.</p></details>`;
 }

 async function certificateWatch(root,hostId,notice=''){
  if(!root||!isAdmin())return;
  const path='/hosts/'+encodeURIComponent(hostId)+'/certificate-watch';
  root.innerHTML='<h3>Certificate expiry</h3><p>Loading saved checks…</p>';
  let data;
  try{data=await api(path);}catch(error){
   if(root.isConnected)root.innerHTML='<h3>Certificate expiry</h3>'+PatchyUI.error('Unable to load certificate watch',error.message);
   return;
  }
  if(!root.isConnected)return;
  const w=data.watch,limit=w.limits.max_threshold_days;
  root.innerHTML=`<h3>Certificate expiry</h3>
   <p class="help">Checks read certificate files on this server only when requested. Dates cannot establish trust or confirm what a service presents.</p>
   <div data-results></div>
   <div class="actions"><button type="button" data-check ${w.paths.length?'':'disabled'}>Check this server</button></div>
   <p role="status">${esc(notice)}</p>
   <details ${w.paths.length?'':'open'}><summary>Fleet watch list · ${w.paths.length} of ${w.limits.max_paths} paths</summary>
    <form><p class="help">Saving changes the list and thresholds for every server. It starts no checks. Changes hide previous results until you check each server again.</p>
    <label>Certificate paths under /etc/ · one per line<textarea name="paths" rows="4" spellcheck="false" placeholder="/etc/ssl/certs/site.pem"></textarea></label>
    <div class="form-grid"><label>Warning days<input name="warn_days" type="number" required min="1" max="${limit}" value="${w.warn_days}"></label>
    <label>Critical days<input name="critical_days" type="number" required min="0" max="${limit-1}" value="${w.critical_days}"></label></div>
    <div class="actions"><button class="primary">Save fleet watch list</button><button type="button" data-reset>Discard edits</button></div></form></details>`;
  const output=root.querySelector('[data-results]'),status=root.querySelector('[role=status]'),form=root.querySelector('form'),check=root.querySelector('[data-check]');
  const render=d=>{
   output.innerHTML=`<p>Last check · ${esc(when(d.checked_at))}</p>${d.items.map(i=>`<div class="notice"><code class="wrap-anywhere">${esc(i.path)}</code>
    <p><strong>${esc(i.state.replaceAll('_',' '))}</strong> · ${esc(i.reason.replaceAll('_',' '))}${i.change==='rotated'?' · Certificate rotated':''}</p>
    ${i.not_after?`<p>Expires ${esc(when(Date.parse(i.not_after)/1000))} · ${esc(i.days_remaining)} days remaining</p>`:''}
    <small>Observed ${esc(when(i.collected_at))}</small></div>`).join('')}
    ${d.history.length?`<details><summary>Recent checks (${d.history.length})</summary><ul>${d.history.map(h=>`<li>${esc(when(h.checked_at))} · ${Object.entries(h.counts).map(([k,v])=>esc(v+' '+k.replaceAll('_',' '))).join(', ')} · ${esc(h.rotations)} rotations</li>`).join('')}</ul></details>`:''}`;
  };
  render(data.observations);
  form.elements.paths.value=w.paths.join('\n');
  form.oninput=()=>{check.disabled=true;status.textContent='Save or discard edits before checking.';};
  form.querySelector('[data-reset]').onclick=()=>certificateWatch(root,hostId);
  const busy=state=>{for(const el of form.elements)el.disabled=state;check.disabled=state||!w.paths.length;};
  form.onsubmit=async event=>{
   event.preventDefault();
   const paths=form.elements.paths.value.split(/\r?\n/).filter(v=>v.length);
   const warn_days=Number(form.elements.warn_days.value),critical_days=Number(form.elements.critical_days.value);
   if(critical_days>=warn_days){status.textContent='Critical days must be less than warning days.';return;}
   busy(true);status.textContent='Saving…';
   try{
    await api('/settings/certificate-watch','PUT',{paths,warn_days,critical_days,expected_revision:w.revision});
    if(root.isConnected)await certificateWatch(root,hostId,'Fleet watch list saved.');
   }catch(error){busy(false);check.disabled=true;status.textContent=error.message;}
  };
  check.onclick=async()=>{
   busy(true);status.textContent='Checking certificate dates…';
   try{
    const result=await api(path+'/check','POST',{expected_revision:w.revision});
    if(root.isConnected){render(result);status.textContent='Check recorded. Review unknown results separately.';}
   }catch(error){status.textContent=error.message;}
   finally{busy(false);}
  };
 }

 async function applicationProbes(root,hostId){
  root.innerHTML='<h3>Application probes</h3><p class="help">Loading probes…</p>';
  let data;
  try{data=await api('/operations/'+encodeURIComponent(hostId)+'/probes');}catch(error){if(root.isConnected)root.innerHTML='<h3>Application probes</h3>'+PatchyUI.error('Unable to load probes',esc(error.message));return;}
  if(!root.isConnected)return;
  const probes=data.probes.map(p=>({...p}));
  root.innerHTML=`<h3>Application probes</h3><p class="help">Patch jobs check these loopback HTTP or TCP probes on this server before and after patching. If the baseline cannot be collected, the job stops before changing packages. A required probe that was healthy and then fails stops later rollout stages, or marks a single patch job as needing attention without rolling back or restarting anything. Probes are reviewed definitions, never commands, and they only connect to the server's own loopback address.${data.reviewed_by?' Last reviewed by '+esc(data.reviewed_by)+'.':''}</p>
   <form id="probe-form"><div id="probe-rows"></div><div class="actions"><button type="button" id="probe-add">+ Add probe</button><button class="primary" id="probe-save">Save probes</button></div><p class="help" role="status" id="probe-status"></p></form>`;
  const rowsNode=root.querySelector('#probe-rows'),form=root.querySelector('#probe-form'),statusNode=root.querySelector('#probe-status');
  const capture=()=>{rowsNode.querySelectorAll('[data-probe]').forEach(fs=>{const i=+fs.dataset.probe,v=name=>fs.querySelector(`[name=${name}]`);
   probes[i]={name:v('name').value.trim(),kind:v('kind').value,port:v('port').value,path:v('path').value,expect_status:v('expect_status').value,timeout:v('timeout').value,required:v('required').checked,reason:v('reason').value};});};
  const draw=()=>{
   rowsNode.innerHTML=probes.length?probes.map((p,i)=>`<fieldset class="probe-row" data-probe="${i}"><legend>Probe ${i+1}</legend><div class="form-grid"><label>Name<input name="name" required pattern="[a-z0-9][a-z0-9_.\\-]{0,39}" value="${esc(p.name||'')}" placeholder="web-health"></label><label>Type<select name="kind"><option value="http">HTTP</option><option value="tcp">TCP</option></select></label><label>Port<input name="port" type="number" min="1" max="65535" required value="${esc(p.port??'')}"></label><label>Timeout · seconds<input name="timeout" type="number" min="1" max="10" value="${esc(p.timeout??5)}"></label><label data-http>Path<input name="path" value="${esc(p.path??'/')}"></label><label data-http>Expected HTTP status<input name="expect_status" type="number" min="100" max="599" value="${esc(p.expect_status??200)}"></label></div><label>Why this probe is required<input name="reason" required maxlength="200" value="${esc(p.reason||'')}"></label><div class="actions"><label class="check"><input type="checkbox" name="required" ${p.required!==false?'checked':''}>Required: a new failure stops a rollout or flags the patch job</label><button type="button" data-probe-remove="${i}">Remove probe</button></div></fieldset>`).join(''):'<p class="help">No probes are configured. Rollouts rely on patch results and service health only.</p>';
   rowsNode.querySelectorAll('[data-probe]').forEach(fs=>{const kind=fs.querySelector('[name=kind]'),sync=()=>fs.querySelectorAll('[data-http]').forEach(n=>n.hidden=kind.value!=='http');kind.value=probes[+fs.dataset.probe].kind||'http';kind.onchange=sync;sync();});
   rowsNode.querySelectorAll('[data-probe-remove]').forEach(b=>b.onclick=()=>{capture();probes.splice(+b.dataset.probeRemove,1);draw();});
  };
  draw();
  root.querySelector('#probe-add').onclick=()=>{capture();if(probes.length>=16){statusNode.textContent='At most 16 probes are allowed.';return;}probes.push({kind:'http',path:'/',expect_status:200,timeout:5,required:true});draw();rowsNode.querySelector('[data-probe]:last-of-type [name=name]')?.focus();};
  form.onsubmit=async event=>{
   event.preventDefault();capture();
   const body=probes.map(p=>{const item={name:p.name,kind:p.kind,port:Number(p.port),timeout:Number(p.timeout)||5,required:p.required,reason:p.reason.trim()};if(p.kind==='http'){item.path=p.path||'/';item.expect_status=Number(p.expect_status)||200;}return item;});
   const saved=await run(root.querySelector('#probe-save'),statusNode,()=>api('/operations/'+encodeURIComponent(hostId)+'/probes','PUT',{probes:body}),'Probes saved.');
   if(saved&&root.isConnected){probes.splice(0,probes.length,...saved.probes);draw();statusNode.textContent='Probes saved.';}
  };
 }

 /* ---------- Agent spool settings (server Agent health tab, #519/#1937) ---------- */
 function spoolBatchLimit(root,hostId){
  const MB=1000000;
  root.innerHTML=`<h3>Event spool settings</h3><p class="help">The batch limit sets the largest event batch the agent sends in one delivery (16–1024 KiB). Capacity caps the queued events kept on the server while the controller cannot collect them (8–1000 MB, default 48). The free-space reserve keeps that much disk free on the spool's filesystem (0–64000 MB, 0 turns it off). When either limit is reached the agent removes the oldest queued batches first and counts them as capacity loss. Saving contacts the agent over SSH and checks the result by reading it back. Nothing is saved if the agent does not confirm the change.</p><form id="spool-limit-form" class="inline-form"><label>Batch limit · KiB<input name="kib" type="number" min="16" max="1024" step="1" required value="256"></label><label>Capacity · MB<input name="capacity" type="number" min="8" max="1000" step="1" required value="48"></label><label>Free-space reserve · MB<input name="reserve" type="number" min="0" max="64000" step="1" required value="0"></label><button class="primary">Apply to agent</button></form><p class="help" role="status" id="spool-limit-status"></p>`;
  const form=root.querySelector('#spool-limit-form');
  // Prefill from the last reported agent values so saving one field keeps the others.
  api('/hosts/'+encodeURIComponent(hostId)+'/spool-health').then(health=>{
   const q=health&&health.queue;if(!q||!form.isConnected||form.dataset.edited)return;
   if(Number.isInteger(q.batch_limit_bytes))form.elements.kib.value=Math.round(q.batch_limit_bytes/1024);
   if(Number.isInteger(q.capacity_bytes)&&q.capacity_bytes%MB===0)form.elements.capacity.value=q.capacity_bytes/MB;
   if(q.reserve&&Number.isInteger(q.reserve.reserve_bytes)&&q.reserve.reserve_bytes%MB===0)form.elements.reserve.value=q.reserve.reserve_bytes/MB;
  }).catch(()=>{});
  form.oninput=()=>{form.dataset.edited='1';};
  form.onsubmit=async event=>{
   event.preventDefault();const kib=Number(form.elements.kib.value),capacity=Number(form.elements.capacity.value),reserve=Number(form.elements.reserve.value);
   const status=root.querySelector('#spool-limit-status');
   if(!Number.isInteger(kib)||kib<16||kib>1024){status.textContent='Enter a batch limit from 16 to 1024 KiB.';return;}
   if(!Number.isInteger(capacity)||capacity<8||capacity>1000){status.textContent='Enter a capacity from 8 to 1000 MB.';return;}
   if(!Number.isInteger(reserve)||reserve<0||reserve>64000){status.textContent='Enter a free-space reserve from 0 to 64000 MB.';return;}
   const result=await run(form.querySelector('button'),status,()=>api('/operations/'+encodeURIComponent(hostId)+'/spool','PUT',{batch_limit_bytes:kib*1024,capacity_bytes:capacity*MB,reserve_bytes:reserve*MB}));
   if(result&&status.isConnected)status.textContent=`The agent confirmed a ${Math.round(result.batch_limit_bytes/1024)} KiB batch limit, ${Math.round(result.capacity_bytes/MB)} MB capacity and ${result.reserve_bytes?Math.round(result.reserve_bytes/MB)+' MB free-space reserve':'no free-space reserve'}.`;
  };
 }

 /* ---------- SSO identity bindings (Users page) ---------- */
 async function ssoBindings(root){
  root.innerHTML='<h2>Single sign-on identities</h2><p class="help">Loading bindings…</p>';
  let rows,users;
  try{[rows,users]=await Promise.all([api('/operations/sso-bindings'),api('/users')]);}catch(error){if(root.isConnected)root.innerHTML='<h2>Single sign-on identities</h2>'+PatchyUI.error('Unable to load SSO bindings',esc(error.message));return;}
  if(!root.isConnected)return;
  root.innerHTML=`<h2>Single sign-on identities</h2><p class="help">Each identity-provider subject signs in as one existing account and gets that account's role. Email matching never grants access. The OIDC deployment variables must be set before you can bind an identity.</p>
   ${rows.length?`<div class="table-wrap"><table><thead><tr><th>Subject fingerprint</th><th>Signs in as</th><th><span class="sr-only">Actions</span></th></tr></thead><tbody>${rows.map(r=>`<tr><td><code>${esc(r.subject_digest)}</code></td><td>${esc(r.username||'')}</td><td><button data-sso-unbind="${esc(r.subject_digest)}">Unbind</button></td></tr>`).join('')}</tbody></table></div>`:'<p class="help">No SSO identities are bound.</p>'}
   <details class="sso-bind"><summary>Bind an identity</summary><form id="sso-bind-form"><div class="form-grid"><label>Provider subject (sub claim)<input name="subject" required maxlength="500" autocomplete="off"></label><label>Account<select name="username" required>${users.map(u=>`<option value="${esc(u.username)}">${esc(u.username)} · ${esc(u.role)}</option>`).join('')}</select></label></div><button class="primary">Bind identity</button><p class="help" role="status" id="sso-bind-status"></p></form></details>`;
  const reload=()=>ssoBindings(root);
  root.querySelectorAll('[data-sso-unbind]').forEach(b=>b.onclick=()=>{
   const row=rows.find(r=>r.subject_digest===b.dataset.ssoUnbind);
   modal('Unbind SSO identity',`<p>Stop subject <code>${esc(row.subject_digest)}</code> from signing in as <strong>${esc(row.username)}</strong>? The local account and its sessions are not changed.</p><button class="primary" id="sso-unbind-confirm">Unbind identity</button>`);
   const confirm=$('#sso-unbind-confirm'),revision=modalRevision;
   confirm.onclick=async()=>{confirm.disabled=true;try{await api('/operations/sso-bindings/'+encodeURIComponent(row.subject_digest),'DELETE');if(revision===modalRevision)$('#modal').close();toast('SSO identity unbound');if(root.isConnected)await reload();}catch(error){toast(error.message);confirm.disabled=false;}};
  });
  const form=root.querySelector('#sso-bind-form'),status=root.querySelector('#sso-bind-status');
  // Each submit is one attempt. A replacement confirmation is pinned to the exact subject and
  // account that attempt sent. Any edit or a newer attempt makes the attempt stale, including
  // while its request is still pending, and a stale response never writes the status or offers
  // a confirmation (#1685 review).
  let attempt=0;
  const withdraw=()=>{attempt++;status.textContent='';};
  form.addEventListener('input',withdraw);form.addEventListener('change',withdraw);
  const bind=async body=>{
   const turn=++attempt,button=form.querySelector('button');
   const fresh=()=>turn===attempt&&root.isConnected&&status.isConnected;
   button.disabled=true;status.textContent='Saving…';
   let failure;
   try{await api('/operations/sso-binding','PUT',body);}catch(error){failure=error;}
   finally{if(button.isConnected)button.disabled=false;}
   if(!failure){
    // The binding was saved even if the form changed meanwhile; say so without touching the form.
    toast('SSO identity bound');if(fresh())await reload();return;
   }
   if(!fresh())return;
   const match=/already bound to (.+?)\. Resend/.exec(failure.message);
   if(!match||body.replace_username){status.textContent=failure.message;return;}
   const pinned={subject:body.subject,username:body.username,replace_username:match[1]};
   status.innerHTML=`This subject already signs in as <strong>${esc(pinned.replace_username)}</strong>. <button type="button" id="sso-replace">Replace with ${esc(pinned.username)}</button>`;
   status.querySelector('#sso-replace').onclick=()=>{if(turn===attempt)bind(pinned);};
  };
  form.onsubmit=event=>{event.preventDefault();const d=new FormData(form);bind({subject:d.get('subject'),username:d.get('username')});};
 }

 /* ---------- Recovery readiness (Settings → Backup & recovery) ---------- */
 const stageLabels={backup:'Backup',archive_verification:'Archive verification',isolated_restore:'Isolated restore',boot_recovery:'Boot recovery',application_recovery:'Application recovery'};
 async function recoveryReadiness(container,revision){
  const started=performance.now();
  container.innerHTML='<div class="card"><p class="help">Loading recovery readiness…</p></div>';
  let data;
  try{data=await api('/recovery/readiness');}catch(error){if(container.isConnected)container.innerHTML='<div class="card">'+PatchyUI.error('Unable to load recovery readiness',esc(error.message))+'</div>';return;}
  if(!currentView(revision,'settings')||!container.isConnected)return;
  const evidence=stage=>{
   const r=stage.receipt;
   if(!r||stage.state==='unknown')return '—';
   const age=stage.age_seconds;
   const elapsed=Number.isFinite(age)?(age<60?'under a minute':age<3600?Math.floor(age/60)+' min':Math.floor(age/3600)+' h')+' ago':'';
   const gaps=r.gaps?.length?`<ul>${r.gaps.map(gap=>`<li>${esc(gap)}</li>`).join('')}</ul>`:'';
   const verified=r.verified?.length?`<br><small>Verified ${esc(r.verified.join(', '))}</small>`:'';
   const deadline=stage.expires_at?`<br><small>Expires ${esc(when(stage.expires_at))}</small>`:'';
   return `${esc(r.result||'')} ${elapsed}<br><small>${esc(r.environment)} · ${esc(r.adapter)}</small>${verified}${deadline}${gaps}`;
  };
  const stageRows=Object.entries(data.stages).map(([key,s])=>`<tr><td>${esc(stageLabels[key]||key)}${s.required?'':' <small>optional</small>'}</td><td>${badge(s.state)}</td><td>${evidence(s)}</td><td>${s.receipt?esc(when(s.receipt.completed)):'—'}</td><td>${s.receipt?`<code class="receipt-id">${esc(s.receipt.id)}</code>`:'—'}</td></tr>`).join('');
  container.innerHTML=`<section class="card"><h2>Recovery readiness <span id="recovery-state" role="status">${badge(data.ready?'ready':'not ready')}</span></h2>
   <p class="help">Evaluated ${esc(when(data.generated))}${data.expires_at?' · Readiness expires '+esc(when(data.expires_at)):''}${data.key_expires_at?' · Key verification expires '+esc(when(data.key_expires_at)):''}</p><p class="help">${esc(data.note)}</p>
   ${data.blockers.length?`<div class="notice" role="status"><strong>What is missing</strong><ul>${data.blockers.map(b=>`<li>${esc(b.replace(/_/g,' '))}</li>`).join('')}</ul></div>`:''}
   <div class="table-wrap"><table><thead><tr><th>Stage</th><th>State</th><th>Result and gaps</th><th>Completed</th><th>Receipt ID</th></tr></thead><tbody>${stageRows}</tbody></table></div>
   <p class="help">Key custody: <strong>${esc(data.key_custody)}</strong>${data.declared_scope.length?' · Declared scope: '+esc(data.declared_scope.join(', ')):''}${data.unverified_scope.length?' · Not yet verified by a restore: '+esc(data.unverified_scope.join(', ')):''}</p></section>
   <details class="card recovery-receipt"><summary><h2>Record a drill receipt</h2></summary><form id="recovery-receipt-form"><p class="help">Record evidence of a backup or drill that already happened. Gaps in required stages block readiness. A failure or gap takes precedence over a success at the same time. Record a later complete drill to clear it. Recording never starts a backup, restore or stop. Never enter key material: only identities and SHA-256 fingerprints are accepted. Each stage after a backup names its parent receipt ID from the table above.</p><fieldset>
   <div class="form-grid"><label>Stage<select name="stage">${Object.entries(stageLabels).map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}</select></label><label>Result<select name="result"><option value="success">Success</option><option value="failure">Failure</option></select></label><label>Completed<input type="datetime-local" name="completed" required></label><label>Parent receipt ID<input name="parent_id" pattern="[a-f0-9]{32}" placeholder="Not needed for a backup"></label></div>
   <div class="form-grid"><label>Environment<input name="environment" required maxlength="80" placeholder="isolated-dr"></label><label>Adapter<input name="adapter" required maxlength="80" placeholder="restic"></label><label>Backup ID<input name="backup_id" required maxlength="80"></label><label>Database ID<input name="database_id" required maxlength="80"></label><label>Trust ID<input name="trust_id" required maxlength="80"></label><label>Key custody<select name="key_custody"><option value="external">Held outside this deployment</option><option value="local">Held in this deployment</option><option value="unknown">Unknown</option></select></label></div>
   <div class="form-grid"><label>Archive SHA-256<input name="archive_sha256" required pattern="[a-f0-9]{64}" autocomplete="off"></label><label>Encryption key fingerprint (SHA-256)<input name="key_fingerprint" required pattern="[a-f0-9]{64}" autocomplete="off"></label><label>Key verified at<input type="datetime-local" name="key_verified_at" required></label></div>
   <div class="form-grid"><label>Declared scope (backups; comma separated)<input name="declared_scope" placeholder="database, uploads"></label><label>Verified items (comma separated)<input name="verified"></label><label>Known gaps (comma separated)<input name="gaps"></label></div>
   <button class="primary">Record receipt</button></fieldset><p class="help" role="status" id="recovery-receipt-status"></p></form></details>`;
  if(data.ready&&data.expires_at&&data.generated){
   // Use server time and elapsed request time. Never replace a draft on expiry.
   const state=container.querySelector('#recovery-state');
   const delay=(data.expires_at-data.generated)*1000-(performance.now()-started);
   setTimeout(()=>{
    if(state.isConnected)state.textContent='Evidence expired. Reload to recheck.';
   },Math.max(0,delay));
  }
  const form=container.querySelector('#recovery-receipt-form'),status=container.querySelector('#recovery-receipt-status');
  form.onsubmit=async event=>{
   event.preventDefault();const d=new FormData(form);
   const epoch=name=>{const t=new Date(d.get(name)).getTime()/1000;return Number.isFinite(t)?t:0;};
   const body={version:2,stage:d.get('stage'),result:d.get('result'),completed:epoch('completed'),environment:d.get('environment'),adapter:d.get('adapter'),backup_id:d.get('backup_id'),database_id:d.get('database_id'),trust_id:d.get('trust_id'),archive_sha256:d.get('archive_sha256'),key_fingerprint:d.get('key_fingerprint'),key_verified_at:epoch('key_verified_at'),key_custody:d.get('key_custody'),declared_scope:list(d.get('declared_scope')),verified:list(d.get('verified')),gaps:list(d.get('gaps'))};
   if(body.stage!=='backup')body.parent_id=d.get('parent_id').trim();
   const result=await run(form.querySelector('button'),status,()=>api('/recovery/receipts','POST',body));
   if(result&&container.isConnected){toast('Receipt recorded: '+result.receipt.id);await recoveryReadiness(container,revision);}
  };
 }

 /* ---------- AI provider connection inventory (Settings → AI) ---------- */
 const featureLabels={triage_first:'First-pass behavior triage',triage_followup:'Follow-up triage',update_scoring:'Update scoring',incident_plan:'Incident response plans',startup_plan:'Startup-file plans',release_configuration:'Distribution upgrade planning',connection_test:'Connection test',model_discovery:'Model discovery'};
 const modelSource=f=>!f.billable?'Not billable':f.model_source==='feature'?'Feature override':f.live_routing?'Inherits default':f.scope==='host'?'Default (live routing not yet available)':'Default';
 const liveTable=data=>`<h3 id="ai-live-models-title">Live AI models</h3>
   <p class="help">Use case switches save immediately and keep your model selections. Enabled shows whether settings allow use, including the global pause, host AI and update scoring controls. Follow-up requires first-pass triage.</p>
   ${data.ai_integration_paused?'<p class="notice">AI is paused across the workspace.</p>':data.server_ai_enabled===false?'<p class="notice">Server AI is off. Selected use cases remain saved. <a href="#settings/ai/limits">Review Enable AI in Usage limits →</a></p>':''}
   <p role="status" data-switch-status></p>
   <div class="table-wrap" tabindex="0" role="region" aria-labelledby="ai-live-models-title"><table><thead><tr><th scope="col">Feature</th><th scope="col">Live model</th><th scope="col">Model source</th><th scope="col">Scope</th><th scope="col">Use case</th><th scope="col">Enabled</th><th scope="col">Ready</th><th scope="col">Billable</th></tr></thead><tbody>${data.features.map(f=>`<tr><td>${esc(featureLabels[f.id]||f.id)}</td><td><code>${esc(f.model||'None')}</code></td><td>${esc(modelSource(f))}</td><td>${f.scope==='host'?'Per server':'Connection'}</td><td>${f.scope==='host'?`<label class="check"><input type="checkbox" data-switch="${esc(f.id)}" aria-label="Allow ${esc(featureLabels[f.id]||f.id)}" ${(data.active_feature_routes?.disabled||[]).includes(f.id)?'':'checked'}><span>${(data.active_feature_routes?.disabled||[]).includes(f.id)?'Off':'On'}</span></label>`:'Connection tool'}</td><td data-effective="${esc(f.id)}">${f.enabled_by_settings?'Yes':'No'}</td><td>${badge(f.configuration_complete?'complete':'incomplete')}</td><td>${f.billable?'Yes':'No'}</td></tr>`).join('')}</tbody></table></div>`;
 // Live routes and the live table refresh in place; the staged editor above them
 // is never redrawn here, so unsaved staged edits and its revision survive.
 function liveRoutes(live,data,notice=''){
  const c=data.connections[0]||{},active=data.active_feature_routes;
  let staged=data.staged_feature_routes;
  const routable=active&&staged?data.features.filter(f=>(data.live_routing_features||[]).includes(f.id)):[];
  live.innerHTML=`${routable.length?`<form id="ai-live-routes-form" aria-labelledby="ai-live-routes-title" aria-describedby="ai-live-routes-help"><h3 id="ai-live-routes-title">Live model routes</h3><p class="help" id="ai-live-routes-help">Checked features send their saved staged model on new work. Unchecked features inherit the default model (${esc(c.default_model||'not set')}). First-pass and follow-up triage are independent. Select both to override both stages. Activation is audited. Queued work fails if its model changes. Unsaved staged edits are not activated.</p>
   <fieldset><legend>Use the saved staged model for</legend><div class="form-grid" data-live-routes></div></fieldset>
   <div class="actions"><button class="primary" type="submit">Apply live routes</button><button type="button" id="ai-live-routes-reload" hidden>Reload routes</button></div><p class="help" role="status">${esc(notice)}</p></form>`:''}${liveTable(data)}`;
  const routes=live.querySelector('#ai-live-routes-form');
  const switches=[...live.querySelectorAll('[data-switch]')];
  const feedback=live.querySelector('[data-switch-status]');
  for(const control of switches)control.onchange=async()=>{
   const feature=control.dataset.switch,enabled=control.checked;
   const apply=routes?.querySelector('[type=submit]');
   const wasDisabled=apply?.disabled;
   if(apply)apply.disabled=true;
   switches.forEach(input=>input.disabled=true);
   feedback.textContent='Saving use case…';
   try{
    const result=await api('/settings/ai-connections/feature','PUT',{expected_revision:active.revision,feature,enabled});
    Object.assign(active,result.active_feature_routes);
    control.nextElementSibling.textContent=enabled?'On':'Off';
    for(const cell of live.querySelectorAll('[data-effective]'))cell.textContent=result.effective[cell.dataset.effective]?'Yes':'No';
    feedback.textContent=featureLabels[feature]+(enabled?' allowed.':' disabled.');
   }catch(error){
    control.checked=!enabled;
    feedback.textContent=error.message;
   }finally{
    switches.forEach(input=>input.disabled=false);
    if(apply)apply.disabled=wasDisabled;
   }
  };
  const render=()=>{
   if(!routes)return;
   const grid=routes.querySelector('[data-live-routes]');
   const checked=new Set([...grid.querySelectorAll('input:checked')].map(input=>input.value));
   const initial=!grid.childElementCount;
   grid.innerHTML=routable.map(f=>{
    const model=staged.overrides[f.id]||'',current=active.overrides[f.id];
    const on=model&&(initial?Boolean(current):checked.has(f.id));
    const unknown=[...new Set([model,current].filter(id=>id&&!(data.model_choices||[]).includes(id)))];
     const warning=unknown.length?' · Cannot calculate spend for '+unknown.join(', ')+'. Charges are excluded from the daily cap.':'';
     const detail=(model?'staged '+model:'no staged model')+' · live now '+(current?current+' (override)':'default')+warning;
    return `<label class="check"><input type="checkbox" name="feature" value="${esc(f.id)}"${on?' checked':''}${model?'':' disabled'} aria-describedby="ai-live-route-${esc(f.id)}"><span>${esc(featureLabels[f.id]||f.id)}<br><span class="help" id="ai-live-route-${esc(f.id)}">${esc(detail)}</span></span></label>`;
   }).join('');
  };
  render();
  const refresh=async(message,focus)=>{
   const fresh=await api('/settings/ai-connections');
   if(!live.isConnected)return;
   liveRoutes(live,fresh,message);
   if(focus)live.querySelector('#ai-live-routes-form [type=submit]')?.focus();
  };
  if(routes){
   const status=routes.querySelector('[role=status]'),apply=routes.querySelector('[type=submit]'),reload=routes.querySelector('#ai-live-routes-reload');
   reload.onclick=async()=>{
    reload.disabled=true;status.textContent='Reloading routes…';
    try{await refresh('Routes reloaded.',true);}catch(error){if(routes.isConnected){status.textContent=error.message;reload.disabled=false;}}
   };
   routes.onsubmit=async event=>{
    event.preventDefault();
    if(apply.disabled)return;
    const features=[...routes.querySelectorAll('input[name=feature]:checked')].map(input=>input.value);
    apply.disabled=true;status.textContent='Applying live routes…';
    try{
     await api('/settings/ai-connections/active','PUT',{expected_revision:active.revision,staged_revision:staged.revision,features});
    }catch(error){
     if(!routes.isConnected)return;
     status.textContent=error.message;
     reload.hidden=error.status!==409;
     switches.forEach(input=>input.disabled=false);
     apply.disabled=!reload.hidden;
     return;
    }
    try{await refresh('Live routes applied.',true);}catch(error){if(routes.isConnected){status.textContent='Live routes applied. Reload to see the current table: '+error.message;reload.hidden=false;}}
   };
  }
  live.stagedSaved=next=>{staged=next;render();};
 }
 function stagedModelDiscovery(form,choices,priced,canLoad){
  const refresh=form.querySelector('[data-model-refresh]'),notice=form.querySelector('[data-model-notice]');
  const fields=[...form.querySelectorAll('select')];
  const filter=form.querySelector('[data-model-filter]');
  let listed=null;
  function render(){
   const query=filter.value.trim().toLowerCase();
   const all=new Set([...choices,...(listed||[])]);
   const matching=[...all].filter(id=>id.toLowerCase().includes(query)).sort();
   const groups=[
    ['Listed for this key · in price catalog',matching.filter(id=>listed?.has(id)&&priced.has(id))],
    ['Listed for this key · no verified price',matching.filter(id=>listed?.has(id)&&!priced.has(id))],
    [listed?'Catalog or saved · not listed for this key':'Catalog or saved',matching.filter(id=>!listed?.has(id))]
   ];
   const options=document.createDocumentFragment();
   options.append(new Option('Inherit default',''));
   for(const [label,models] of groups){
    if(!models.length)continue;
    const group=document.createElement('optgroup');
    group.label=label;
    for(const id of models)group.append(new Option(id,id));
    options.append(group);
   }
   for(const select of fields){
    const current=select.value;
    select.replaceChildren(options.cloneNode(true));
    if(current&&!matching.includes(current))select.add(new Option(current+' · current selection',current));
    select.value=current;
   }
   form.querySelector('[data-model-count]').textContent=query?matching.length+' matching models':'';
   showPricing();
  }
  function showPricing(){
   const missing=[...new Set(fields.map(field=>field.value).filter(id=>id&&!priced.has(id)))];
   form.querySelector('[data-model-pricing]').textContent=missing.length?'Warning: Mr Patchy cannot calculate spend for '+missing.join(', ')+'. You can save and activate these models. Their charges are excluded from spend totals and the daily cap.':'';
  }
  filter.oninput=render;
  filter.onkeydown=event=>{if(event.key==='Enter')event.preventDefault();};
  fields.forEach(field=>field.addEventListener('change',showPricing));
  showPricing();
  if(!canLoad)return;
  async function load(){
   refresh.disabled=true;
   notice.textContent='Loading models for the saved API key…';
   try{
    const response=await api('/settings/ai-models');
    if(!form.isConnected)return;
    listed=new Set(response.models);
    render();
    const count=[...listed].filter(id=>priced.has(id)).length;
    notice.textContent=listed.size+' models listed for this key · '+count+' in the price catalog. Listing does not confirm structured output support.';
   }catch(error){
    if(form.isConnected)notice.textContent='Could not refresh models. Existing choices and edits are preserved. Check the saved key and connection.';
   }finally{if(form.isConnected)refresh.disabled=false;}
  }
  refresh.onclick=load;
  load();
 }
 async function aiConnections(root,focusEditor=false){
  root.innerHTML='<h2>Where AI is used</h2><p class="help">Loading connection inventory…</p>';
  let data;
  try{data=await api('/settings/ai-connections');}catch(error){if(root.isConnected)root.innerHTML='<h2>Where AI is used</h2>'+PatchyUI.error('Unable to load the connection inventory',esc(error.message));return;}
  if(!root.isConnected)return;
  const c=data.connections[0]||{},paused=Boolean(data.ai_integration_paused);
  const staged=data.staged_feature_routes;
  const hostFeatures=data.features.filter(feature=>feature.scope==='host');
  const choices=new Set([...(data.model_choices||[]),c.default_model,...hostFeatures.map(f=>f.model),...Object.values(staged?.overrides||{})].filter(Boolean));
  const modelSelect=id=>`<select name="${esc(id)}"><option value="">Inherit default</option>${[...choices].sort().map(model=>
   `<option value="${esc(model)}" ${staged.overrides[id]===model?'selected':''}>${esc(model)}</option>`).join('')}</select>`;
  root.innerHTML=`<h2>AI model configuration</h2><p>Connection: <strong>${esc(c.provider||'none')}</strong> · key ${c.credential_saved?'saved':'not saved'} · default model ${esc(c.default_model||'not set')}</p>
   ${staged?`<form id="ai-staged-models-form" aria-labelledby="ai-staged-models-title" aria-describedby="ai-staged-models-help"><h3 id="ai-staged-models-title">Staged model overrides</h3><p class="help" id="ai-staged-models-help">Live requests continue to use the models shown below. Saving staged models changes nothing live; activate them under Live model routes. Choose Inherit default to clear an override.</p>
   <div class="actions"><label>Filter models<input type="search" data-model-filter placeholder="Model ID" autocomplete="off"></label>
   <button type="button" data-model-refresh ${paused||!c.credential_saved?'disabled':''}>Refresh models</button>
   <span class="help" data-model-count></span></div>
   <p class="help" aria-live="polite" data-model-notice>${paused?'AI is paused. Showing catalog and saved models only.':!c.credential_saved?'Save an API key under Connection &amp; model to load available models.':''}</p>
   <p class="help" aria-live="polite" data-model-pricing></p>
   <div class="form-grid">${hostFeatures.map(f=>`<label>${esc(featureLabels[f.id]||f.id)}${modelSelect(f.id)}</label>`).join('')}</div>
   <div class="actions"><button class="primary" type="submit">Save staged models</button><button type="button" id="ai-staged-models-reload" hidden>Discard edits and reload</button></div><p class="help" role="status"></p></form>`:''}
   <div data-ai-live></div>`;
  const live=root.querySelector('[data-ai-live]');
  liveRoutes(live,data);
  if(!staged)return;
  const form=root.querySelector('#ai-staged-models-form'),status=form.querySelector('[role=status]');
  const save=form.querySelector('[type=submit]'),reload=form.querySelector('#ai-staged-models-reload');
  let revision=staged.revision;
  stagedModelDiscovery(form,choices,new Set(data.model_choices||[]),c.credential_saved&&!paused);
  reload.onclick=()=>aiConnections(root,true);
  form.onsubmit=async event=>{
   event.preventDefault();
   if(save.disabled)return;
   const fields=new FormData(form),overrides=Object.fromEntries(hostFeatures.map(f=>[f.id,fields.get(f.id).trim()]));
   save.disabled=true;status.textContent='Saving staged models…';
   try{
    const result=await api('/settings/ai-connections','PUT',{expected_revision:revision,overrides});
    if(!form.isConnected)return;
    revision=result.staged_feature_routes.revision;
    live.stagedSaved(result.staged_feature_routes);
    const edited=hostFeatures.some(f=>form.elements.namedItem(f.id).value.trim()!==overrides[f.id]);
    status.textContent=edited?'Staged models saved. You have unsaved edits.':'Staged models saved.';
   }catch(error){
    if(!form.isConnected)return;
    status.textContent=error.message;
    reload.hidden=error.status!==409;
   }finally{
    if(form.isConnected)save.disabled=!reload.hidden;
   }
  };
  if(focusEditor)form.querySelector('select')?.focus();
 }

 /* ---------- Incident case metadata and notes (server Security tab) ---------- */
 function incidentRecords(root,base,hostId,admins){
  const url=base+'/suppressions',status=root.querySelector('[role=status]'),area=root.querySelector('[data-records]');
  const refresh=root.querySelector('button');
  let busy=false,loaded=false,loadedAt;
  const now=asOf=>asOf+Math.floor((performance.now()-loadedAt)/1000);
  const showEvidence=f=>`<details><summary>Detection details</summary><pre>${esc(JSON.stringify(f,null,2))}</pre></details>`;
  async function load(){
   if(busy)return;
   busy=refresh.disabled=true;
   status.textContent='Loading records…';
   try{
    const data=await api(url+'?include_evidence=true');
    if(!root.isConnected)return;
    loadedAt=performance.now();
    loaded=true;
    render(data);
    status.textContent='';
   }catch(error){status.textContent=error.message;}
   finally{busy=refresh.disabled=false;}
  }
  function render(data){
   const rows=data.items;
   const active=rows.some(r=>r.verified&&r.state==='active'&&r.expires_at>now(data.as_of));
   const record=(r,index)=>{
    if(!r.verified)return '<li>Record failed verification. It cannot apply.</li>';
    return `<li><strong>${esc(r.evaluation.outcome)}</strong> · ${esc(r.owner)} · expires ${esc(when(r.expires_at))}
     <p>${esc(r.reason)}</p><p class="help">${esc(r.evaluation.reason)}</p>
     <p>Created by ${esc(r.created_by)} on ${esc(when(r.created_at))} for ${esc(r.server_ids.join(', '))}</p>
     ${showEvidence(r.fingerprint)}
     ${r.state==='revoked'?`<p>Revoked by ${esc(r.revoked_by)} on ${esc(when(r.revoked_at))} — ${esc(r.revoke_note)}</p>`:
       `<form data-revoke="${index}"><label>Revocation reason<input name="note" required minlength="10" maxlength="500"></label><button>Revoke record</button></form>`}
     </li>`;
   };
   area.innerHTML=(rows.length?`<ul>${rows.map(record).join('')}</ul>`:'<p>No suppression records.</p>')+
    (active?'<p>Revoke the active record before creating another.</p>':!data.finding||!data.fingerprint_digest?'<p>The current detection lacks verifiable evidence.</p>':
    `<form data-create><h4>New record for this server only</h4>
     <p><code>${esc(data.finding.path)}</code></p><p>SHA-256 <code class="wrap-anywhere">${esc(data.finding.sha256)}</code></p>
     ${showEvidence(data.finding)}
     <label>Record owner<select name="owner" required><option value="">Choose an administrator</option>${admins.map(u=>`<option>${esc(u.username)}</option>`).join('')}</select></label>
     <label>Expires in days<input name="days" type="number" min="1" max="30" required></label>
     <label>Justification<input name="reason" minlength="10" maxlength="500" required></label>
     <button>Create suppression record</button></form>`);
   area.querySelectorAll('form').forEach(form=>form.onsubmit=async event=>{
    event.preventDefault();
    if(busy)return;
    const fields=new FormData(form),row=rows[form.dataset.revoke],path=row?url+'/'+encodeURIComponent(row.id)+'/revoke':url;
    const body=row?{expected_digest:row.digest,note:fields.get('note')}:
     {expected_fingerprint:data.fingerprint_digest,server_ids:[hostId],owner:fields.get('owner'),reason:fields.get('reason'),expires_at:now(data.as_of)+Number(fields.get('days'))*86400};
    busy=refresh.disabled=true;
    area.inert=true;
    try{
     const saved=await run(form.querySelector('button'),status,()=>api(path,'POST',body),row?'Record revoked.':'Record created.');
     if(saved&&root.isConnected)render({...data,items:[saved,...rows.filter(item=>item.id!==saved.id)]});
    }finally{busy=refresh.disabled=area.inert=false;}
   });
  }
  refresh.onclick=load;
  root.ontoggle=()=>{if(root.open&&!loaded)load();};
 }

 async function incidentCase(hostId,incident,reload){
  const base='/hosts/'+encodeURIComponent(hostId)+'/security/incidents/'+encodeURIComponent(incident.id);
  // Discard the responses if the administrator navigated or opened another dialog meanwhile,
  // so a late dialog can never show one server's incident on another server's page.
  const view=page,opened=renderRevision,dialog=modalRevision;
  const stale=()=>!currentView(opened,view)||modalRevision!==dialog;
  let state,users;
  try{[state,users]=await Promise.all([api(base+'/case'),api('/users')]);}catch(error){if(!stale())toast(error.message);return;}
  if(stale())return;
  const admins=users.filter(u=>u.role==='admin'&&u.enabled);
  const deadlineStatus=()=>state.overdue?'Response deadline overdue':state.deadline!=null?'Response deadline set':'No response deadline';
  modal('Incident case',`<p>Server: <strong>${esc(hostName(hostId))}</strong></p><p>${esc(incident.evidence?.path||incident.id)}</p><p>Owner: <strong>${esc(state.owner||'Unassigned')}</strong></p><p class="help">Case edits and notes are recorded on the incident timeline and in the audit log. Incident status, evidence and response plans are maintained separately.</p>
   <form id="incident-owner-form"><h3>Assign owner</h3><label>Responsible administrator<select name="owner"><option value="">Unassigned</option>${admins.map(u=>`<option value="${esc(u.username)}" ${u.username===state.owner?'selected':''}>${esc(u.username)}</option>`).join('')}</select></label><label>Reason<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label><button>Save owner</button><p class="help" role="status"></p></form>
   <form id="incident-priority-form"><h3>Case priority</h3>
    <div class="form-grid"><label>Severity<select name="severity" required><option value="" disabled ${!state.severity?'selected':''}>Unset</option>${['low','medium','high','critical'].map(level=>`<option value="${level}" ${level===state.severity?'selected':''}>${level[0].toUpperCase()+level.slice(1)}</option>`).join('')}</select></label>
    <label>Response deadline (local time)<input name="deadline" type="datetime-local" value="${esc(toLocalInput(state.deadline))}"></label></div>
    <p id="incident-deadline-status" class="help">${deadlineStatus()}</p>
    <label>Reason<textarea name="reason" rows="3" required minlength="10" maxlength="4000"></textarea></label><button>Save case priority</button><p class="help" role="status"></p>
   </form>
   <details id="case-work"><summary>Recovery progress and related detections</summary>
    <form id="case-progress"><p>Current progress <strong data-current></strong></p>
     <p class="help">Record a manual review for scan ${esc(incident.scan_id)}. A new detection starts a new investigation. This does not run a patch or close the incident.</p>
     <label>Milestone<select name="progress"></select></label>
     <label>What did you change or verify?<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label>
     <button>Record progress</button><p class="help" role="status"></p>
    </form>
    <form id="case-search"><h3>Find related detections</h3>
     <label>File SHA-256<input name="hash" required pattern="[a-f0-9]{64}" maxlength="64" value="${esc(incident.evidence?.sha256||'')}"></label>
     <button>Search recorded scans</button><button type="button" hidden data-next>Next 50</button>
     <p class="help" role="status"></p>
    </form>
    <form id="case-related" hidden>
     <label>Recorded detection<select name="match" required></select></label>
     <label>Why are these related?<textarea name="reason" required minlength="10" maxlength="4000"></textarea></label>
     <button>Link detection</button><p class="help" role="status"></p>
    </form>
   </details>
   <form id="incident-links-form"><h3>Linked detections, tickets and recovery procedures</h3><p class="help">References for administrators. Mr Patchy never opens or acts on these links.</p><ul id="incident-links"></ul>
    <div class="form-grid"><label>Type<select name="kind" required><option value="ticket">Ticket</option><option value="recovery">Recovery procedure</option></select></label>
    <label>Label<input name="label" required maxlength="200"></label></div>
    <label>URL<input name="url" type="url" required maxlength="2000" placeholder="https://"></label>
    <label>Reason (required to add or remove a link)<textarea name="reason" rows="2" required minlength="10" maxlength="4000"></textarea></label><button id="incident-link-add">Add link</button><p class="help" role="status"></p>
   </form>
   <details id="incident-records"><summary>Suppression records</summary>
    <p class="help">A matching exception pauses the scanner notice and removes the detection from attention counts. The incident stays open. A changed detection, expiry or revocation restores attention. Case deadlines still apply. Records never authorize a response.</p>
    <button type="button">Reload records</button><p role="status" class="help"></p><div data-records></div>
   </details>
   <form id="incident-note-form"><h3>Add investigator note</h3><label>Category<select name="category"><option value="observation">Observation</option><option value="hypothesis">Hypothesis</option><option value="action">Action</option><option value="verification">Verification</option></select></label><label>Note<textarea name="note" required maxlength="4000"></textarea></label><button>Add note</button><p class="help" role="status"></p></form>`);
  incidentRecords($('#incident-records'),base,hostId,admins);
  const revision=modalRevision,owner=$('#incident-owner-form'),note=$('#incident-note-form');
  const priority=$('#incident-priority-form'),deadline=$('#incident-deadline-status');
  const links=$('#incident-links-form'),linkList=$('#incident-links'),linkStatus=links.querySelector('[role=status]');
  const linkKind={ticket:'Ticket',recovery:'Recovery procedure'};
  const renderLinks=()=>{
   const current=state.links||[];
   linkList.innerHTML=current.length?current.map(link=>link.kind==='detection'?
    `<li>Detection on ${esc(hostName(link.host_id))} · scan ${esc(link.scan_id)} · from scan ${esc(link.source_scan_id)}
      <details><summary>Evidence identifiers</summary><p class="wrap">Incident ${esc(link.incident_id)}<br>Evidence ${esc(link.evidence_digest)}<br>Source evidence ${esc(link.source_digest)}</p></details>
      <button type="button" data-remove-link="${esc(link.id)}">Remove detection</button></li>`:
    `<li>${esc(linkKind[link.kind]||link.kind)}: <a href="${esc(link.url)}" target="_blank" rel="noopener noreferrer">${esc(link.label)}</a> <button type="button" data-remove-link="${esc(link.id)}" aria-label="Remove ${esc(link.label)}">Remove</button></li>`).join(''):'<li class="help">No linked detections, tickets or recovery procedures.</li>';
   linkList.querySelectorAll('[data-remove-link]').forEach(button=>button.onclick=async()=>{
    const reason=links.elements.namedItem('reason');
    if(reason.value.trim().length<10){linkStatus.textContent='Enter a reason of at least 10 characters to remove a link.';reason.focus();return;}
    const sent=reason.value;
    const saved=await run(button,linkStatus,()=>api(base+'/case/links/'+encodeURIComponent(button.dataset.removeLink),'DELETE',{reason:sent,expected_revision:state.revision}),'Link removed.');
    if(saved&&revision===modalRevision){state=saved;renderLinks();if(reason.value===sent)reason.value='';}
   });
  };
  renderLinks();
  const progress=$('#case-progress'),search=$('#case-search'),related=$('#case-related');
  const milestones={investigating:'Investigating',patched:'Patched',verified_recovered:'Verified recovered'};
  const displayProgress=()=>{
   const current=state.progress||'investigating';
   progress.querySelector('[data-current]').textContent=milestones[current];
   progress.elements.progress.innerHTML=Object.entries(milestones)
    .filter(([key])=>key!==current&&(key!=='verified_recovered'||current==='patched'))
    .map(([key,label])=>`<option value="${key}">${label}</option>`).join('');
   if(incident.state!=='open'&&incident.state!=='acknowledged'){
    progress.querySelectorAll('select,textarea,button').forEach(input=>input.disabled=true);
    progress.querySelector('[role=status]').textContent='Reopen the incident before recording progress.';
   }
  };
  displayProgress();
  progress.onsubmit=async event=>{
   event.preventDefault();
   const fields=new FormData(progress);
   const saved=await run(progress.querySelector('button'),progress.querySelector('[role=status]'),()=>api(base+'/case/progress','PUT',{
    scan_id:incident.scan_id,expected_updated:incident.updated,expected_revision:state.revision,
    progress:fields.get('progress'),reason:fields.get('reason')
   }),'Progress recorded.');
   if(saved&&revision===modalRevision){state=saved;displayProgress();progress.elements.reason.value='';}
  };
  const next=search.querySelector('[data-next]'),status=search.querySelector('[role=status]');
  let matches=[],generation=0;
  const clearMatches=()=>{generation++;matches=[];related.hidden=next.hidden=true;status.textContent='';};
  search.elements.hash.oninput=clearMatches;
  const lookup=async offset=>{
   clearMatches();
   const request=generation;
   status.textContent='Searching…';
   try{
    const data=await api('/security/indicators/'+encodeURIComponent(search.elements.hash.value)+'?offset='+offset);
    if(request!==generation||revision!==modalRevision)return;
    matches=data.items.filter(item=>item.id!==incident.id);
    related.elements.match.innerHTML=matches.map((item,i)=>`<option value="${i}">${esc(hostName(item.host_id))} · ${esc(item.path)} · scan ${esc(item.scan_id)}</option>`).join('');
    related.hidden=!matches.length;
    status.textContent=matches.length?'Select a recorded detection.':'No other detections on this page.';
    next.hidden=!data.more;
    next.onclick=()=>lookup(offset+50);
   }catch(error){if(request===generation&&revision===modalRevision)status.textContent=error.message;}
  };
  search.onsubmit=event=>{event.preventDefault();lookup(0);};
  related.onsubmit=async event=>{
   event.preventDefault();
   const item=matches[related.elements.match.value];
   if(!item)return;
   const saved=await run(related.querySelector('button'),related.querySelector('[role=status]'),()=>api(base+'/case/detections','POST',{
    scan_id:incident.scan_id,expected_revision:state.revision,related_id:item.id,related_host:item.host_id,
    related_scan:item.scan_id,reason:related.elements.reason.value
   }),'Detection linked.');
   if(saved&&revision===modalRevision){state=saved;renderLinks();related.elements.reason.value='';}
  };
  links.onsubmit=async event=>{
   event.preventDefault();
   const fields=new FormData(links);
   const saved=await run($('#incident-link-add'),linkStatus,()=>api(base+'/case/links','POST',{kind:fields.get('kind'),label:fields.get('label'),url:fields.get('url'),reason:fields.get('reason'),expected_revision:state.revision}),'Link added.');
   if(saved&&revision===modalRevision){state=saved;renderLinks();links.reset();}
  };
  owner.onsubmit=async event=>{event.preventDefault();const d=new FormData(owner);
   const saved=await run(owner.querySelector('button'),owner.querySelector('[role=status]'),()=>api(base+'/owner','PUT',{owner:d.get('owner'),reason:d.get('reason'),expected_revision:state.revision}));
   if(saved&&revision===modalRevision){$('#modal').close();toast('Case owner saved');if(reload)await reload();}};
  priority.onsubmit=async event=>{
   event.preventDefault();
   const fields=new FormData(priority),input=fields.get('deadline'),reason=priority.elements.namedItem('reason');
   const saved=await run(priority.querySelector('button'),priority.querySelector('[role=status]'),()=>{
    const value=input===toLocalInput(state.deadline)?state.deadline:input?Date.parse(toIsoInstant(input))/1000:null;
    return api(base+'/case','PUT',{severity:fields.get('severity'),deadline:value,reason:fields.get('reason'),expected_revision:state.revision});
   },'Case priority saved.');
   if(saved&&revision===modalRevision){
    state=saved;
    deadline.textContent=deadlineStatus();
    if(reason.value===fields.get('reason'))reason.value='';
   }
  };
  note.onsubmit=async event=>{event.preventDefault();const d=new FormData(note);
   const saved=await run(note.querySelector('button'),note.querySelector('[role=status]'),()=>api(base+'/notes','POST',{note:d.get('note'),category:d.get('category')}),'Note added to the incident timeline.');
   if(saved&&revision===modalRevision)note.reset();};
 }

 /* ---------- Settings → Alerts & sign-in (links to existing dialogs) ---------- */
 /* ---------- API service tokens (Settings → API service tokens, #2707) ---------- */
 // Uses the existing administrator endpoints from #1944. The one-time secret lives only in
 // this section's DOM until dismissed or the section is left; it is never persisted.
 const TOKEN_PAGE=50,tokenDays=[1,7,30,90];
 const tokenState=(t,now)=>t.revoked?'revoked':t.expires<=now?'expired':'active';
 async function serviceTokens(container,revision){
  const alive=()=>currentView(revision,'settings')&&container.isConnected;
  container.innerHTML=`<section class="card" aria-labelledby="service-token-issue-title"><h2 id="service-token-issue-title">Issue a service token</h2>
   <p class="help" id="service-token-scope">Tokens default to viewer-level, read-only access: GET requests to an explicit allowlist (servers, installed packages and agent spool health). Selected servers can also have a refresh grant. Tokens cannot patch, approve or change settings. Clients send it as <code>Authorization: Bearer &lt;token&gt;</code>.</p>
   <form id="service-token-form"><fieldset><div class="form-grid"><label>Name<input name="name" required maxlength="80" autocomplete="off" placeholder="SIEM inventory reader"></label>
   <label>Expires after<select name="days">${tokenDays.map(d=>`<option value="${d}" ${d===30?'selected':''}>${d} day${d===1?'':'s'}</option>`).join('')}</select></label></div>
   <label>Server access<select name="access"><option value="fleet">All current and future servers</option><option value="selected">Selected enabled servers only</option></select></label>
   <div id="token-selection" hidden><label>Find a server<input type="search" name="filter" autocomplete="off"></label>
    <label>Require asset group membership (optional)<select name="group_id"><option value="">No group restriction</option></select></label>
    <p class="help">Choose only members of this group. A server leaving the group loses access. New members get no access unless explicitly selected at issuance.</p>
    <div id="token-options"></div>
    <p class="help" id="token-count" aria-live="polite"></p>
    <label class="check"><input type="checkbox" name="allow_refresh">Allow repository refresh on selected servers</label>
    <p class="help">Adds POST /api/hosts/{host_id}/actions/refresh. This queues inventory and repository checks. A unique Idempotency-Key is required per request. Revoking a token cancels its queued refresh at dispatch.</p></div>
   <button class="primary" type="submit">Issue token</button></fieldset><p class="help" role="status" id="service-token-issue-status"></p></form>
   <div id="service-token-secret" hidden></div></section>
   <section class="card" aria-labelledby="service-token-list-title"><h2 id="service-token-list-title">Service tokens</h2><p class="help" role="status" id="service-token-list-status">Loading service tokens…</p>
   <div class="table-wrap" tabindex="0" role="region" aria-labelledby="service-token-list-title" hidden><table><thead><tr><th scope="col">Name</th><th scope="col">State</th><th scope="col">Created</th><th scope="col">Expires</th><th scope="col">Last used</th><th scope="col">Action</th></tr></thead><tbody id="service-token-rows"></tbody></table></div>
   <button type="button" id="service-token-more" hidden>Show more</button></section>`;
  const form=container.querySelector('#service-token-form'),issueStatus=container.querySelector('#service-token-issue-status');
  const secretBox=container.querySelector('#service-token-secret'),listStatus=container.querySelector('#service-token-list-status');
  const tableWrap=container.querySelector('.table-wrap'),rows=container.querySelector('#service-token-rows'),more=container.querySelector('#service-token-more');
  const access=form.elements.access,selection=form.querySelector('#token-selection'),options=form.querySelector('#token-options');
  let choices=null;
  const count=()=>{
   const n=options.querySelectorAll('input:checked').length;
   form.querySelector('#token-count').textContent=n+' selected · choose 1–100 servers. Disabled and deleted servers are excluded. Rotation keeps this selection.';
  };
  const filter=()=>{
   const q=form.elements.filter.value.toLowerCase().trim();
   for(const label of options.querySelectorAll('label'))label.hidden=!label.textContent.toLowerCase().includes(q);
  };
  options.onchange=count;form.elements.filter.oninput=filter;
  access.onchange=async()=>{
   selection.hidden=access.value!=='selected';
   if(selection.hidden||choices)return;
   options.textContent='Loading enabled servers…';
   try{
    const [list,groups]=await Promise.all([api('/hosts'),api('/asset-groups')]);
    if(!alive())return;
    for(const g of groups.membership)form.elements.group_id.add(new Option(g.id+' · '+g.count+' members',g.id));
    choices=list.filter(h=>h.enabled!==false&&!h.deleted_at);
    options.innerHTML=choices.map(h=>`<label class="check"><input type="checkbox" name="host_id" value="${esc(h.id)}">${esc(h.name)}${PatchyUI.upgradeBadge(h)} · ${esc(h.id)}</label>`).join('')||'No enabled servers available.';
    count();filter();
   }catch(error){options.textContent=error.message;}
  };
  let tokens=[],generation=0;
  const clearSecret=()=>{secretBox.replaceChildren();secretBox.hidden=true;};
  const draw=()=>{
   const now=Date.now()/1000;
   tableWrap.hidden=!tokens.length;
   listStatus.textContent=tokens.length?`${tokens.length} token${tokens.length===1?'':'s'} shown, newest first. Revoked and expired tokens are kept for the audit trail.`:'No service tokens have been issued.';
   rows.innerHTML=tokens.map(t=>{const state=tokenState(t,now);return `<tr data-token="${esc(t.id)}"><td>${esc(t.name)}</td><td>${badge(state)}<small>${t.scope?.host_ids?(t.scope.host_ids.length?esc(t.scope.host_ids.join(', ')):'Scope unavailable'):'All servers'}</small>${t.scope?.group_id?`<small>Group · ${esc(t.scope.group_id)}</small>`:''}${t.scope?.post_routes?.length?'<small>Repository refresh allowed</small>':''}${t.revoked?`<br><small>${esc(when(t.revoked))}</small>`:''}</td><td>${esc(when(t.created))}</td><td>${esc(when(t.expires))}</td><td>${t.last_used?esc(when(t.last_used)):'Never used'}</td><td>${state==='active'?`<button type="button" data-revoke-token="${esc(t.id)}">Revoke</button>`:''}</td></tr>`;}).join('');
  };
  const load=async(append=false)=>{
   const ticket=++generation;more.disabled=true;
   try{
    const page=await api('/settings/service-tokens?limit='+TOKEN_PAGE+'&offset='+(append?tokens.length:0));
    if(!alive()||ticket!==generation)return;
    tokens=append?tokens.concat(page):page;more.hidden=page.length<TOKEN_PAGE;draw();
   }catch(error){if(alive()&&ticket===generation)listStatus.textContent='Unable to load service tokens: '+error.message;}
   finally{if(alive()&&ticket===generation)more.disabled=false;}
  };
  more.onclick=()=>load(true);
  form.onsubmit=async event=>{
   event.preventDefault();clearSecret();
   const d=new FormData(form),body={name:String(d.get('name')).trim(),expires_in_seconds:Number(d.get('days'))*86400};
   if(d.get('access')==='selected'){
    body.host_ids=d.getAll('host_id');
    if(d.has('allow_refresh'))body.allow_refresh=true;
    if(d.get('group_id'))body.group_id=d.get('group_id');
    if(!body.host_ids.length||body.host_ids.length>100){issueStatus.textContent='Select between 1 and 100 enabled servers.';return;}
   }
   const result=await run(form.querySelector('button'),issueStatus,()=>api('/settings/service-tokens','POST',body));
   if(!result||!alive())return;
   issueStatus.textContent=`Token “${result.name}” issued. It expires ${when(result.expires)}.`;
   form.reset();selection.hidden=true;count();filter();
   secretBox.hidden=false;
   secretBox.innerHTML=`<div class="notice service-token-secret" role="alert"><strong>Copy this token now. It cannot be shown again.</strong><p class="help">Mr Patchy stores only a hash. If you lose it, revoke the token and issue a new one.</p><label>Token for ${esc(result.name)}<input id="service-token-value" readonly autocomplete="off" spellcheck="false"></label><div class="actions"><button type="button" id="service-token-copy">Copy Text</button><button type="button" id="service-token-done">I have stored it</button></div><p class="help" role="status" id="service-token-copy-status"></p></div>`;
   const field=secretBox.querySelector('#service-token-value');field.value=result.token;field.focus();field.select();
   secretBox.querySelector('#service-token-copy').onclick=async()=>{
    const copied=secretBox.querySelector('#service-token-copy-status');
    try{if(!navigator.clipboard||!window.isSecureContext)throw Error('Clipboard unavailable');await navigator.clipboard.writeText(field.value);copied.textContent='Copied to the clipboard.';}
    catch{field.focus();field.select();copied.textContent='Copy is unavailable here. The token is selected; press Ctrl+C or ⌘C.';}
   };
   secretBox.querySelector('#service-token-done').onclick=()=>{clearSecret();issueStatus.textContent='Token secret cleared from this page.';form.querySelector('[name=name]').focus();};
   await load();
  };
  rows.onclick=event=>{
   const button=event.target.closest('[data-revoke-token],[data-confirm-revoke],[data-cancel-revoke]');if(!button)return;
   const row=button.closest('tr'),cell=button.closest('td'),id=row.dataset.token,token=tokens.find(t=>t.id===id);
   if(button.dataset.revokeToken!==undefined){
    cell.innerHTML=`<span class="service-token-confirm">Revoke “${esc(token?token.name:id)}”? Clients using it stop working immediately. <button type="button" class="danger" data-confirm-revoke>Revoke token</button> <button type="button" data-cancel-revoke>Cancel</button></span><span class="help" role="status"></span>`;
    cell.querySelector('[data-cancel-revoke]').focus();return;
   }
   if(button.dataset.cancelRevoke!==undefined){draw();return;}
   const status=cell.querySelector('[role=status]');
   run(button,status,()=>api('/settings/service-tokens/'+encodeURIComponent(id),'DELETE')).then(result=>{
    if(!result||!alive())return;
    tokens=tokens.map(t=>t.id===result.id?result:t);draw();listStatus.textContent=`Token “${result.name}” is revoked.`;
   });
  };
  await load();
 }

 function integrations(container){
  container.innerHTML=`<section class="card"><h2>Alert delivery</h2><p class="help">Webhook delivery, alert acknowledgement and fleet maintenance windows.</p><button type="button" id="open-operations">Open alert delivery</button></section>
   <section class="card"><h2>SMTP, sign-in and key rotation</h2><p class="help">SMTP alert mail, SSO identity binding, SSH key rotation, collector observability and per-server recovery policy.</p><div class="actions"><button type="button" id="open-advanced">Open enterprise controls</button><a class="button" href="#users">SSO identities on Users →</a></div></section>
   <section class="card"><h2>Staged rollout and advisory matching</h2><p class="help">Queue a reviewed canary rollout across servers, or check packages against advisories.</p><button type="button" id="open-expert">Open fleet workflows</button></section>
   <section class="card" id="rollout-rings" aria-labelledby="rollout-rings-title"></section>`;
  container.querySelector('#open-operations').onclick=operationsPanel;
  container.querySelector('#open-advanced').onclick=advancedControls;
  container.querySelector('#open-expert').onclick=expertWorkflows;
  RolloutRings.render(container.querySelector('#rollout-rings'));
 }

 return {savedFleetQueries,patchCompliance,changeFreezes,packageDeferrals,serverFreeze,healthGate,resourceTrends,certificateWatch,applicationProbes,spoolBatchLimit,ssoBindings,recoveryReadiness,aiConnections,incidentCase,integrations,serviceTokens,toLocalInput,toIsoInstant};
})();
