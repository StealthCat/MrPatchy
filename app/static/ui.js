'use strict';
// Shared presentation components. No network calls, permissions or fleet state.
window.PatchyUI=(()=>{
 const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 const icons={
  overview:'<rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/>',
  servers:'<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M15 6.5h3M15 17.5h3"/>',
  packages:'<path d="m12 3 9 5v9l-9 5-9-5V8l9-5Zm0 10v9M3 8l9 5 9-5M7.5 5.5l9 5"/>',
  repositories:'<path d="M4 7h15m-4-4 4 4-4 4M20 17H5m4-4-4 4 4 4"/>',
  investigations:'<circle cx="10.5" cy="10.5" r="7.5"/><path d="m16 16 5 5M8 10.5h5m-2.5-2.5v5"/>',
  schedules:'<rect x="3" y="5" width="18" height="16" rx="3"/><path d="M7 3v4m10-4v4M3 11h18m-13 5h2m4 0h2"/>',
  activity:'<path d="M3 12h4l3-8 4 16 3-8h4"/>',
  settings:'<path d="M4 7h16M4 17h16"/><circle cx="9" cy="7" r="3"/><circle cx="16" cy="17" r="3"/>',
  shield:'<path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6l8-3Z"/><path d="m8 12 3 3 5-6"/>',
  arrow:'<path d="M5 12h14m-6-6 6 6-6 6"/>',
  refresh:'<path d="M20 7v5h-5M4 17v-5h5"/><path d="M6 7a7 7 0 0 1 12-1l2 3M4 15l2 3a7 7 0 0 0 12-1"/>',
  updates:'<circle cx="12" cy="12" r="9"/><path d="m8 12 4-4 4 4M12 8v8"/>',
  history:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  'ai-logs':'<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M10 10h4v4h-4zM9 3v3m6-3v3M9 18v3m6-3v3M3 9h3m-3 6h3m12-6h3m-3 6h3"/>',
  files:'<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8l-5-5Z"/><path d="M14 3v5h5M9 14l2 2 4-4"/>',
  users:'<circle cx="9" cy="8" r="3.5"/><path d="M3 20a6 6 0 0 1 12 0M16 4.5a3.5 3.5 0 0 1 0 7M18 14a6 6 0 0 1 3 6"/>',
  notifications:'<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9Z"/><path d="M10 21h4"/>'
 };
 const pages = {
  overview: 'Overview', servers: 'Server fleet', updates: 'Available patches',
  packages: 'Package inventory', history: 'Package history', repositories: 'Repository sources',
  security: 'Security coverage', 'triage-queue': 'Triage queue', investigations: 'AI investigations', 'ai-logs': 'AI run logs',
  schedules: 'Patch schedules', files: 'File status', activity: 'Activity & audit',
  settings: 'Workspace settings', users: 'Users', notifications: 'Notifications'
 };
 const icon=name=>`<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.65" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${icons[name]||icons.shield}</svg>`;
 const artwork = {
  welcome: ['png', 1218, 1292], working: ['png', 1536, 1024],
  inspect: ['webp', 384, 364], plan: ['webp', 384, 368], error: ['webp', 1218, 1292]
 };
 function mascot(pose='welcome', className='', alt='') {
  const name = Object.hasOwn(artwork, pose) ? pose : 'welcome';
  const [format, width, height] = artwork[name];
  return `<img class="mascot ${esc(className)}" src="/static/mascot/mr-patchy-${name}.${format}" alt="${esc(alt)}" width="${width}" height="${height}" decoding="async">`;
 }
 const portrait=()=>`<span class="mascot-portrait" aria-hidden="true">${mascot()}</span>`;
 function heading(page,title,sub,button=''){
  const pose = {overview:'working', 'triage-queue':'inspect', investigations:'inspect', schedules:'plan'}[page];
  const illustration = pose ? `<div class="heading-mascot" aria-hidden="true">${mascot(pose)}</div>` : '';
  return `<section class="heading${page==='overview'?' heading-overview':''}" aria-labelledby="page-title"><div class="heading-copy"><h1 id="page-title" tabindex="-1">${title}</h1><p>${sub}</p></div>${button?`<div class="heading-actions">${button}</div>`:''}${illustration}</section>`;
 }
 const empty=(title,text,action='')=>`<div class="empty">${mascot('welcome','empty-mascot')}<div><h3>${title}</h3><p>${text}</p>${action}</div></div>`;
 const error=(title,text,action='')=>`<div class="empty error-state" role="alert">${mascot('error','empty-mascot')}<div><span class="eyebrow">MR PATCHY HIT A SNAG</span><h3>${title}</h3><p>${text}</p>${action}</div></div>`;
 const loading=()=>`<div class="loading-state" role="status">${icon('refresh')}<strong>Loading workspace…</strong><span class="loading-dots" aria-hidden="true">•••</span></div>`;
 const enrollment=step=>`<ol class="enrollment-steps" aria-label="Enrollment progress">${['Server details','Prepare target','Connect & verify'].map((label,index)=>`<li class="${index+1===step?'current':index+1<step?'done':''}" ${index+1===step?'aria-current="step"':''}><span>${index+1<step?'✓':index+1}</span>${label}</li>`).join('')}</ol>`;
 // Shared route-link navigation, using native disclosure rather than a simulated ARIA menu.
 function sectionNavigation(entries,current,link,primary,groups){
  const anchor=entry=>`<a href="${esc(link(entry[0]))}" ${entry[0]===current?'class="active" aria-current="page"':''}>${esc(entry[1])}</a>`;
  const secondary=entries.filter(entry=>!primary.includes(entry[0]));
  const selected=secondary.find(entry=>entry[0]===current);
  return primary.map(key=>entries.find(entry=>entry[0]===key)).filter(Boolean).map(anchor).join('')+(secondary.length?`
   <details class="section-menu ${selected?'has-current':''}"><summary><span>${selected?esc(selected[1])+' · ':''}More sections</span>${icon('overview')}</summary>
    <div class="section-menu-panel"><div class="section-menu-intro"><strong>Server sections</strong></div>
    <div class="section-menu-groups">${groups.map(group=>{const items=secondary.filter(entry=>group.ids.includes(entry[0]));return items.length?`<section><h3>${esc(group.title)}</h3>${items.map(anchor).join('')}</section>`:'';}).join('')}</div></div>
   </details>`:'');
 }
 document.addEventListener('click',event=>{document.querySelectorAll('.section-menu[open]').forEach(menu=>{if(!menu.contains(event.target)||event.target.closest('a'))menu.open=false;});});
 document.addEventListener('keydown',event=>{if(event.key!=='Escape')return;const menu=event.target.closest('.section-menu[open]');if(menu){menu.open=false;menu.querySelector('summary').focus();event.preventDefault();}});
 document.querySelectorAll('[data-icon]').forEach(node=>node.innerHTML=icon(node.dataset.icon));
 document.querySelectorAll('[data-mascot-portrait]').forEach(node=>node.innerHTML=portrait());
 const endpoint=(address,port)=>{const a=String(address??'');return (a.includes(':')&&!a.startsWith('[')?'['+a+']':a)+(port===undefined||port===null||port===''?'':':'+port);};
 function upgradeLabel(h){const u=h&&h.os_upgrade;return u&&u.status==='available'?`Distribution upgrade available: ${u.distribution} ${u.from_version} to ${u.offered_version||u.to_version}`:'';}
 function upgradeOption(h){
  const label=upgradeLabel(h);
  return label?String(h.name)+' \u2b06 '+label:h.name;
 }
 // ``labelled`` adds the words beside the glyph where a server is the subject of the page or card (#3196).
 function upgradeBadge(h,labelled){const label=upgradeLabel(h);return label?` <span class="upgrade-badge${labelled?' upgrade-badge-labelled':''}" role="img" aria-label="${esc(label)}" title="${esc(label)}">⬆${labelled?' Upgrade available':''}</span>`:'';}
 // Report-only upgrade state of one server (#3196). Only the server's own status asserts 'available'.
 // 'unverified' and 'not_offered' describe an Ubuntu path whose offer is unchecked, unverifiable or
 // withheld; nothing is inferred here, and other distributions keep their own report.
 const UPGRADE_NAMES={ubuntu:'Ubuntu',debian:'Debian',fedora:'Fedora',rhel:'RHEL',almalinux:'AlmaLinux'};
 function upgradeState(h){
  const u=h&&h.os_upgrade;
  if(!u||typeof u!=='object')return '';
  if(u.status==='available')return 'available';
  if(u.distribution!=='ubuntu'||typeof u.from_version!=='string'||typeof u.to_version!=='string')return '';
  return u.status==='not_offered'?'not_offered':['supported','unknown'].includes(u.status)?'unverified':'';
 }
 // Plain text such as "Ubuntu 22.04 → 24.04.3"; callers escape it.
 function upgradeRoute(h){
  const u=h.os_upgrade,kind=String(u.distribution??'');
  return `${Object.hasOwn(UPGRADE_NAMES,kind)?UPGRADE_NAMES[kind]:kind} ${u.from_version} → ${u.offered_version||u.to_version}`;
 }
 // Recorded command output: plain text in a scrollable monospace block that keeps
 // whitespace and column alignment. The leading newline protects output that starts
 // with a line break from the HTML parser's first-newline removal inside <pre>.
 const copyTools='<div class="command-output-tools"><button type="button" class="command-output-copy" data-copy-output>Copy Text</button><span class="command-output-status" role="status" aria-live="polite"></span></div>';
 function commandOutput(text,label,fallback){
  const value=String(text??''),shown=value||String(fallback??'');
  return '<div class="command-output">'+(value?copyTools:'')+'<pre tabindex="0" aria-label="'+esc(label||'Command output')+'"'+(value?'':' class="command-output-empty"')+'>\n'+esc(shown)+'</pre></div>';
 }

 // Views and dialogs replace their contents asynchronously, including when
 // an enrollment endpoint changes. Keep controls beside the live source.
 const copySources='pre:not(.command-output-empty),textarea[data-path]';
 function addCopyTools(source){
  if(source.previousElementSibling?.classList.contains('command-output-tools'))return;
  if(source.matches('pre')&&!source.textContent.trim())return;
  source.insertAdjacentHTML('beforebegin',copyTools);
 }
 function enhanceCopySources(root){
  if(root.matches(copySources))addCopyTools(root);
  if(root.childElementCount)root.querySelectorAll(copySources).forEach(addCopyTools);
 }
 enhanceCopySources(document.body);
 new MutationObserver(records=>{
  for(const {target,addedNodes} of records){
   if(target.matches(copySources))addCopyTools(target);
   for(const node of addedNodes)if(node.nodeType===1&&node.isConnected)enhanceCopySources(node);
  }
 }).observe(document.body,{childList:true,subtree:true});

 async function copyText(text,host){
  if(navigator.clipboard&&window.isSecureContext){
   await navigator.clipboard.writeText(text);
   return;
  }
  // The temporary selection must be inside an open dialog to avoid inert content.
  const area=document.createElement('textarea');
  area.value=text;
  area.readOnly=true;
  area.style.position='fixed';
  area.style.opacity='0';
  const previous=document.activeElement;
  host.append(area);
  try{
   area.select();
   if(!document.execCommand('copy'))throw Error('Copy unavailable');
  }finally{
   area.remove();
   previous?.focus({preventScroll:true});
  }
 }
 document.addEventListener('click',async event=>{
  const button=event.target.closest?.('[data-copy-output]');
  if(!button)return;
  const tools=button.closest('.command-output-tools'),source=tools.nextElementSibling;
  const status=tools.querySelector('.command-output-status');
  if(!source?.matches(copySources))return;
  const text=source.matches('textarea')?source.value:source.textContent;
  clearTimeout(status.clearCopy);
  status.textContent='';
  try{
   await copyText(text,tools);
   status.textContent='Copied to clipboard.';
   status.clearCopy=setTimeout(()=>{status.textContent='';},3000);
  }catch{
   status.textContent='Copy failed. Select the text and copy it manually.';
  }
 });
 function downloadReport(report,filename){
  const href=URL.createObjectURL(new Blob([JSON.stringify(report,null,2)],{type:'application/json'}));
  const link=document.createElement('a');
  link.href=href;link.download=filename;
  try{document.body.append(link);link.click();}
  finally{link.remove();setTimeout(()=>URL.revokeObjectURL(href),1000);}
 }
 return {downloadReport,esc,icon,mascot,portrait,heading,empty,error,loading,enrollment,pages,sectionNavigation,endpoint,upgradeBadge,upgradeLabel,upgradeOption,upgradeState,upgradeRoute,commandOutput};
})();
