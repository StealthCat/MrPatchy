import concurrent.futures
from contextlib import ExitStack
import copy
import hashlib
import importlib
import json
import logging
import random
import threading
import time
import uuid
import re
from sqlalchemy import select, delete, update
from . import host_lifecycle,response_status,worker_health, app_probes, notifications
from .db import Session, Host, Package, Behavior, Job, Setting, InventoryRevision, Observation, config, audit
from . import ai_transport, ai_policy, incidents, apt, ssh, operations, releases, scheduling, ai, ai_budget, ai_runs, ai_retry, package_history, update_scores, packages as package_backend  # noqa: F401 (tests reach worker.incidents and worker.apt)
from target.bridge import AGENT_FILES, AGENT_DROPIN
from .agent_spool_health import counter_epoch
from . import plan_deferral
from .security import unseal
from .coordination import Lock
from .posture import MAX_COLLECTED_AT
log=logging.getLogger(__name__)
stop=threading.Event()
host_locks={}; locks_guard=threading.Lock()
def host_lock(host_id):
    with locks_guard: return host_locks.setdefault(host_id,Lock("host:"+host_id))

ADVISORY_PLAN_ACTIONS=('security-plan','startup-plan')

def reconcile_interrupted_advisory_jobs():
    """Surface orphaned paid advisory work without replaying a provider call."""
    with Session() as s:
        candidates=list(s.execute(select(Job.id,Job.host_id).where(
            Job.state=='running',Job.action.in_(ADVISORY_PLAN_ACTIONS))))
    reconciled=0
    for job_id,host_id in candidates:
        lock=host_lock(host_id)
        if not lock.acquire(False):continue
        try:
            with Session() as s:
                job=s.get(Job,job_id)
                if not job or job.state!='running' or job.action not in ADVISORY_PLAN_ACTIONS:continue
                subject=str(job.payload.get('incident_id',''))
                run=s.scalar(select(ai_runs.AIRun).where(
                    ai_runs.AIRun.purpose=='security_plan',ai_runs.AIRun.host_id==host_id,
                    ai_runs.AIRun.subject==subject,ai_runs.AIRun.state=='running'
                ).order_by(ai_runs.AIRun.started.desc()).limit(1)) if subject else None
                now=time.time()
                message=('The advisory worker stopped before completion. No AI call was replayed. '
                    'Review the retained AI run, call usage, and spend reservation before releasing this server queue; '
                    'a transmitted call without a receipt may still have incurred a charge.')
                if run:
                    run.state='interrupted';run.finished=now;run.stage='interrupted';run.message=message
                    s.add(ai_runs.AIEvent(run_id=run.id,stage='interrupted',message=message,created=now))
                job.state='recovery_required';job.next_at=0
                job.payload={key:value for key,value in job.payload.items() if key!='_ai_deferred'}
                job.output=message
                audit(s,'recover interrupted '+job.action,host_id+' '+job.id)
                s.commit();reconciled+=1
        finally:lock.release()
    return reconciled

def enqueue(s,host_id,action,payload=None,before_commit=None):
    """Queue one job. before_commit(s,result) joins the same transaction (#2478)."""
    with host_lifecycle.activity([host_id],'queue') as revisions:
        body=dict(payload or {})
        if host_id in revisions:body['_host_revision']=revisions[host_id]
        if before_commit is None:return _enqueue_active(s,host_id,action,body)
        job_id=stage_job(s,host_id,action,body)
        before_commit(s,{'job_id':job_id});s.commit();return job_id

def ensure_queue_capacity(s,host_id):
    if len(list(s.scalars(select(Job.id).where(Job.host_id==host_id,Job.state.in_(['queued','running']))).all()))>=50: raise host_lifecycle.QueueFull('Server queue is full (50 operations)')

def stage_job(s,host_id,action,payload=None):
    """Add a queued job with its per-job audit entry; the caller commits."""
    host=s.get(Host,host_id)
    if host and not host_lifecycle.active(host):raise host_lifecycle.Inactive('Server management is disabled or deleted')
    ensure_queue_capacity(s,host_id)
    if action=='security-plan' and payload and not payload.get('automatic') and payload.get('incident_id'):
        from . import incidents
        incident=s.get(incidents.Incident,payload['incident_id'],with_for_update=True,populate_existing=True)
        if incident and incident.host_id==host_id:
            revision=incidents.plan_revision(incident)
            if incident.state not in incidents.PLAN_REVIEWABLE or payload.get('review_digest',revision)!=revision:
                raise incidents.PlanSuperseded(incidents.PLAN_SUPERSEDED)
            payload={**payload,'review_digest':revision}
    job=Job(id=str(uuid.uuid4()),host_id=host_id,action=action,payload=payload or {})
    s.add(job); audit(s,'queue '+action,host_id); return job.id

def _enqueue_active(s,host_id,action,payload=None):
    job_id=stage_job(s,host_id,action,payload); s.commit(); return job_id

def valid_microcode(value):
    if not isinstance(value,dict) or set(value)!={'vendor','logical_cpus','revision'}:
        return False
    count,revision=value['logical_cpus'],value['revision']
    return (type(count) is int and 1<=count<=4096 and value['vendor'] in ('Intel','AMD')
            and isinstance(revision,str) and (bool(re.fullmatch(r'0x[1-9a-f][0-9a-f]{0,7}',revision))
                                            or (revision=='mixed' and count>1)))


def save_inventory(s,h,inv):
    from . import posture,posture_evidence,boot_observations
    # Reject before any write: an int this large cannot be converted to a float, bound to
    # SQL or stored in a MySQL JSON column. Other malformed values keep the tolerant path.
    collected=inv.get('collected')
    if type(collected) is int and not -posture.MAX_COLLECTED_AT<collected<posture.MAX_COLLECTED_AT:
        raise ValueError('Invalid inventory collection time')
    posture_evidence.store(s,h.id,inv.get('ssh_posture'))
    posture_evidence.store_mac(s,h.id,inv.get('mac_posture'))
    posture_evidence.store_checks(s,h.id,inv.get('posture_checks'))
    boot_observations.observe(s,h,inv,inv.get('boot_digest'),time.time())
    inv={key:value for key,value in inv.items() if key not in ('ssh_posture','mac_posture','posture_checks','boot_digest')}
    if not valid_microcode(inv.get('cpu_microcode')):
        inv.pop('cpu_microcode',None)
    kernel_digest=inv.get('kernel_release_digest')
    if not isinstance(kernel_digest,str) or not re.fullmatch('[0-9a-f]{64}',kernel_digest) or kernel_digest=='0'*64:
        inv.pop('kernel_release_digest',None)
    items=package_backend.installed(inv)
    if h.inventory and any(h.inventory.get(key)!=inv.get(key) for key in ('status','files','keys','architecture','foreign_architectures','machine_id','package_manager','rpm_vars','module_platform_id')):
        h.last_repo=0
    # Reboot, CPU microcode and running kernel observations alone do not create a full inventory revision.
    previous={k:v for k,v in h.inventory.items() if k not in ('collected','reboot','kernel_release_digest','cpu_microcode')}
    current={k:v for k,v in inv.items() if k not in ('collected','reboot','kernel_release_digest','cpu_microcode')}
    old={p.name:p for p in s.scalars(select(Package).where(Package.host_id==h.id))}
    package_history.record(s,h,inv,old,items)
    if previous!=current or not s.scalar(select(InventoryRevision.id).where(InventoryRevision.host_id==h.id).limit(1)):
        s.add(InventoryRevision(id=uuid.uuid4().hex,host_id=h.id,inventory=inv))
    h.inventory=inv
    from . import os_upgrade
    os_upgrade.store(s,h,inv)

    changed=[(item,old[item['name']]) for item in items if item['name'] in old and old[item['name']].candidate]
    newer=package_backend.newer_flags(inv,[(p.candidate,item['installed']) for item,p in changed])
    still_newer={item['name']:flag for (item,_),flag in zip(changed,newer)}
    names=set()
    for item in items:
        names.add(item['name']); p=old.get(item['name'])
        if not p:
            p=Package(id=h.id+':'+item['name'],host_id=h.id,repository_priority=item.get('priority','') if item.get('candidate') else '',**item); s.add(p)
            if old: audit(s,'package installed',h.name+' '+item['name']+' '+item['installed'])
        else:
            if p.installed!=item['installed']: audit(s,'package version changed',h.name+' '+p.name+' '+p.installed+' → '+item['installed'])
            p.installed=item['installed']; p.held=item['held']; p.dpkg_state=item['dpkg_state']
            if p.candidate and not still_newer.get(item['name'],False):
                # The cached repository classification belongs to the cleared candidate.
                p.candidate=''; p.available_since=0; p.repository_priority=''
    for name,p in old.items():
        if name not in names:
            audit(s,'package removed',h.name+' '+p.name+' '+p.installed); s.delete(p)

def probe_upgrade_offer(s,h,inv):
    """Run the read-only Ubuntu offer check (#1940) after inventory is committed.

    Only servers with a supported Ubuntu path are probed. The probe runs outside
    any open write transaction, so a slow check never holds a database lock.
    """
    from . import os_upgrade
    if not os_upgrade.probe_applicable(inv):return
    try:raw=ssh.call(h,{'action':'upgrade-offer'},timeout=90)
    except host_lifecycle.Inactive:return
    except Exception:raw={'result':'probe_failed'}
    os_upgrade.record_offer(s,h,raw,time.time())
    s.commit()

def probe_container_workloads(s,h):
    """Collect the read-only Docker/Podman inventory (#2066) after inventory is committed.

    Like the upgrade-offer probe it runs outside any open write transaction. Every
    outcome is recorded; a failure never replaces the last verified report.
    """
    from . import workload_evidence
    try:raw=ssh.call(h,{'action':'container-workloads'},timeout=60)
    except host_lifecycle.Inactive:return
    except Exception as error:raw=workload_evidence.probe_failure(error)
    try:workload_evidence.store(s,h.id,raw,time.time());s.commit()
    except Exception:
        s.rollback();audit(s,'container workload inventory not stored',h.id);s.commit()

def probe_python_dependencies(s,h):
    """Collect the read-only host Python dependency listing (#2594) after inventory is committed.

    Like the container probe it runs outside any open write transaction. Every
    outcome is recorded; a failure never replaces the last verified report.
    """
    from . import python_dependency_evidence
    try:raw=ssh.call(h,{'action':'python-dependencies'},timeout=60)
    except host_lifecycle.Inactive:return
    except Exception as error:raw=python_dependency_evidence.probe_failure(error)
    try:python_dependency_evidence.store(s,h.id,raw,time.time());s.commit()
    except Exception:
        s.rollback();audit(s,'Python dependency inventory not stored',h.id);s.commit()

def probe_jar_dependencies(s,h):
    """Collect the read-only host JAR (Maven) dependency listing (#2689) after inventory is committed.

    Like the Python probe it runs outside any open write transaction. Every
    outcome is recorded; a failure never replaces the last verified report.
    """
    from . import jar_dependency_evidence
    try:raw=ssh.call(h,{'action':'jar-dependencies'},timeout=60)
    except host_lifecycle.Inactive:return
    except Exception as error:raw=jar_dependency_evidence.probe_failure(error)
    try:jar_dependency_evidence.store(s,h.id,raw,time.time());s.commit()
    except Exception:
        s.rollback();audit(s,'JAR dependency inventory not stored',h.id);s.commit()

def probe_npm_dependencies(s,h):
    """Collect the read-only host npm lockfile listing (#2693) after inventory is committed.

    Like the Python probe it runs outside any open write transaction. Every
    outcome is recorded; a failure never replaces the last verified report.
    """
    from . import npm_dependency_evidence
    try:raw=ssh.call(h,{'action':'npm-dependencies'},timeout=60)
    except host_lifecycle.Inactive:return
    except Exception as error:raw=npm_dependency_evidence.probe_failure(error)
    try:npm_dependency_evidence.store(s,h.id,raw,time.time());s.commit()
    except Exception:
        s.rollback();audit(s,'npm dependency inventory not stored',h.id);s.commit()

def update_repos(s,h):
    # Repository resolution does not depend on a live SSH connection.
    inv=h.inventory
    if not inv: raise ValueError('Finish enrollment to obtain a package/source inventory')
    if h.state!='offline':
        try:
            inv=ssh.call(h,{'action':'inventory'})
        except Exception as e:
            s.rollback();h=s.get(Host,h.id);inv=h.inventory
            audit(s,'repository check uses cached inventory',h.id+' '+type(e).__name__)
        else:
            save_inventory(s,h,inv);s.commit()
            probe_upgrade_offer(s,h,inv)
            probe_container_workloads(s,h)
            probe_python_dependencies(s,h)
            probe_jar_dependencies(s,h)
            probe_npm_dependencies(s,h)
    packages,output=package_backend.refresh(h.id,inv,repository_access(s,h.id))
    known={p.name:p for p in s.scalars(select(Package).where(Package.host_id==h.id))}
    for item in packages:
        p=known.get(item['name'])
        if not p: continue
        # Superseding a still-outstanding update must not postpone its deadline.
        if not item['candidate']: p.available_since=0
        elif not p.candidate or not p.available_since: p.available_since=time.time()
        for key in ['candidate','origin']: setattr(p,key,item[key])
        # Remember the repository classification even under a manual override so
        # resetting to auto can restore it (RPM severity is not derivable from origin).
        p.repository_priority=item['priority']
        if not p.priority_manual: p.priority=item['priority']
    h.last_repo=time.time(); h.repo_error=''; s.commit(); return output

def repository_access(s,host_id):
    item=s.get(Setting,'repository-access:'+host_id)
    return json.loads(unseal(item.value['encrypted'])) if item else {}

def record_behavior(s,h,p,observed):
    e=behavior_evidence(p)
    # Process identity binds follow-up collection but is observation-specific and
    # must not create a new behavior for every restart or PID assignment.
    keyed={key:value for key,value in e.items() if key!='process_identity'}
    key=hashlib.sha256((h.id+json.dumps(keyed,sort_keys=True)).encode()).hexdigest()
    row=s.get(Behavior,key)
    if row:
        row.last_seen=max(row.last_seen,observed);row.first_seen=min(row.first_seen,observed)
        if row.verdict in ('pending','error') and e.get('process_identity') is not None and e['process_identity']!=row.evidence.get('process_identity'):
            row.evidence={**row.evidence,'process_identity':copy.deepcopy(e['process_identity'])}
    else:
        s.add(Behavior(id=key,host_id=h.id,evidence=e,first_seen=observed,last_seen=observed))
        s.flush()

def collector_time(value):
    """True for an int/float epoch time strictly inside (-MAX_COLLECTED_AT, MAX_COLLECTED_AT).

    A range comparison rather than math.isfinite: an int too large for a float would raise
    OverflowError there, and an absurd but finite time would otherwise be stored. NaN and
    +/-inf fail the comparison. Existing int/float type checks (including bool) are kept."""
    return isinstance(value,(int,float)) and -MAX_COLLECTED_AT<value<MAX_COLLECTED_AT

def same_observation(s,existing,event):
    # MySQL's JSON printer may round a fractional epoch even though the
    # separate DOUBLE column preserves it. Require exact column equality
    # before comparing the server's own JSON rendering of that one field.
    if existing.observed != event['observed']:
        return False
    if existing.evidence == event:
        return True
    if s.get_bind().dialect.name != 'mysql' or not isinstance(existing.evidence,dict):
        return False
    from sqlalchemy import JSON, cast, literal
    rendered=s.scalar(select(cast(literal(json.dumps({'observed':event['observed']})),JSON)))
    return existing.evidence == {**event,'observed':rendered['observed']}


def ingest_events(s,h,snapshot):
    from . import execution_scans
    execution_policy=execution_scans.policy(s,h.id)
    ids=[]
    retries=0
    events=snapshot.get('events',[])
    if not isinstance(events,list) or len(events)>8: raise ValueError('Invalid event batch')
    for event in events:
        eid=str(uuid.UUID(event['id']));observed=event['observed']
        if not collector_time(observed) or observed>time.time()+120: raise ValueError('Invalid event time')
        key=hashlib.sha256((h.id+eid).encode()).hexdigest()
        existing=s.get(Observation,key)
        if existing is None:
            for process in event.get('processes',[]): record_behavior(s,h,process,observed)
            s.add(Observation(id=key,host_id=h.id,observed=observed,evidence=event))
            execution_scans.observe(s,h,key,event.get('processes',[]),observed,execution_policy)
            s.flush()
        elif existing.host_id!=h.id or not same_observation(s,existing,event):
            # A reused UUID with different evidence is not a successful retry.
            raise ValueError('Observation identity conflict. Retain the pending batch for reconciliation.')
        elif eid not in ids:
            retries+=1
        ids.append(eid)
    if retries:
        from .agent_spool_health import delivery_count
        delivery_count(h,'retry_batches',retries)
    return ids

def behavior_evidence(p):
    # Exclude PID and ephemeral client ports so expected reconnects do not flood the queue.
    connections=[]
    for c in p.get('connections',[]):
        connections.append({'protocol':c['protocol'],'remote':c['remote'],'remote_port':c['remote_port'], 'listen_port':c['local_port'] if c['state']=='0A' or c['remote_port']==0 else None, 'bind_address':c['local'] if c['state']=='0A' or c['remote_port']==0 else None})
    connections=sorted({json.dumps(c,sort_keys=True) for c in connections})
    evidence={'executable':p['executable'],'sha256':p['sha256'],'uid':p['uid'],'network_namespace':p.get('network_namespace'),'provenance':p.get('provenance',[]),'capture':p.get('capture','sample'),'connections':[json.loads(c) for c in connections]}
    if p.get('capture')=='ebpf' or 'identity_verified' in p:
        evidence['identity_verified']=p.get('identity_verified') is True
    # The collector reduces the connection list of a record too large to spool; never present it as complete.
    if type(p.get('connections_omitted')) is int and p['connections_omitted']>0:evidence['connections_truncated']=True
    identity=p.get('process_identity')
    positive=('pid','pid_namespace','proc_device','proc_inode')
    if isinstance(identity,dict) and set(identity)=={*positive,'start_ticks','boot_id'} and all(type(identity[key]) is int and identity[key]>0 for key in positive) and type(identity['start_ticks']) is int and identity['start_ticks']>=0 and isinstance(identity['boot_id'],str) and re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}',identity['boot_id']):
        evidence['process_identity']={key:identity[key] for key in ('pid','start_ticks','pid_namespace','boot_id','proc_device','proc_inode')}
    return evidence

def spool_loss_issue(current,previous):
    """Describe only newly observed loss while retaining cumulative target counters."""
    if not isinstance(current,dict):return None
    previous=previous if isinstance(previous,dict) else {}
    current_epoch = counter_epoch(current.get('counter_epoch'))
    previous_epoch = counter_epoch(previous.get('counter_epoch'))
    if current_epoch and previous_epoch and current_epoch != previous_epoch:
        # Counters from a replacement spool have no common baseline.
        previous = {}
    def counter(value):return value if type(value) is int and value>=0 else 0
    def delta(value,old):
        value=counter(value);old=counter(old)
        return value-old if value>=old else value
    lost=delta(current.get('dropped'),previous.get('dropped'))
    if not lost:return None
    observations=delta(current.get('dropped_observations'),previous.get('dropped_observations'))
    reasons=current.get('drop_reasons') if isinstance(current.get('drop_reasons'),dict) else {}
    old_reasons=previous.get('drop_reasons') if isinstance(previous.get('drop_reasons'),dict) else {}
    details=[]
    for name,label in (('oversize','oversize records'),('capacity','spool capacity')):
        row=reasons.get(name) if isinstance(reasons.get(name),dict) else {}
        old=old_reasons.get(name) if isinstance(old_reasons.get(name),dict) else {}
        amount=delta(row.get('batches'),old.get('batches'))
        if amount:details.append(str(amount)+' '+label)
    unclassified=delta(reasons.get('unclassified_batches'),old_reasons.get('unclassified_batches'))
    if unclassified:details.append(str(unclassified)+' legacy/unclassified')
    message=str(lost)+' new observation '+('batch' if lost==1 else 'batches')+' lost'
    if observations:message+=' ('+str(observations)+' observation'+('' if observations==1 else 's')+')'
    if details:message+=': '+', '.join(details)
    return message+'; '+str(counter(current.get('dropped')))+' cumulative batches retained in telemetry'

def ebpf_diagnostic_current(status,diagnostic):
    """Whether a delivered eBPF diagnostic still describes the collector's current state.

    Retired diagnostics, an intentionally disabled collector, a later collector
    run and a warning that predates the current run's recovery are history. A
    malformed or unattributable diagnostic stays visible (fail closed)."""
    if not diagnostic:return False
    if not isinstance(diagnostic,dict):return True
    if diagnostic.get('state')=='historical':return False
    status=status if isinstance(status,dict) else {}
    if status.get('state')=='disabled':return False
    current=status.get('instance')
    if not current:return True
    # A tagged status comes from a collector that tags every warning it records.
    if diagnostic.get('instance')!=current:return False
    at,since=diagnostic.get('at'),status.get('since')
    numeric=lambda value:not isinstance(value,bool) and collector_time(value)
    return not (status.get('state')=='active' and numeric(at) and numeric(since) and at<since)

def collector_finding(error):
    if isinstance(error,dict) and error.get('kind')=='executable_identity_unverified':
        name, pid, reason = (error.get(key) for key in ('executable_name','pid','error'))
        if all(isinstance(value,str) for value in (name,pid,reason)):
            name=name[:255] or 'an unnamed executable'
            issue=f'Executable identity unverified for {name} (PID {pid[:20]}). {reason[:300]}.'
            return {'path':'collector','issue':issue}
    return {'path':'collector','issue':str(error)[:1000]}

def ingest(s,h,snapshot,include_inventory=True):
    if include_inventory and 'inventory' in snapshot and snapshot['inventory'].get('collected',0)>h.inventory.get('collected',0): save_inventory(s,h,snapshot['inventory'])
    t=snapshot.get('telemetry',{})
    if not t: raise RuntimeError('Collector has not produced telemetry yet')
    for name in ('collected','hashed_at'):
        value=t.get(name,0)
        if not collector_time(value):
            raise ValueError('Invalid telemetry timestamp: '+name)
    if t.get('collected',0)>time.time()+120: raise RuntimeError('Target clock is ahead; cannot verify telemetry freshness')
    if t.get('collected',0)<h.telemetry.get('collected',0):
        raise RuntimeError('Collector snapshot timestamp moved backwards')
    issues=[]
    if time.time()-t.get('collected',0)>120: issues.append({'path':'collector','issue':'Telemetry older than 120 seconds'})
    if time.time()-t.get('hashed_at',0)>360: issues.append({'path':'integrity','issue':'Hash sweep is overdue'})
    if t.get('hashed_at',0)>time.time()+120: issues.append({'path':'integrity','issue':'Hash sweep timestamp is in the future'})
    issues.extend(collector_finding(error) for error in t.get('errors',[]))
    for name,expected in h.baseline.items():
        if t.get('managed',{}).get(name)!=expected: issues.append({'path':name,'issue':'SHA-256 differs from enrolled version or file is missing'})
        if name in AGENT_FILES or name==AGENT_DROPIN:
            expected_mode=0o440 if name=='/etc/sudoers.d/mrpatchy' else 0o644
            if t.get('managed_metadata',{}).get(name)!={'uid':0,'gid':0,'mode':expected_mode}:
                issues.append({'path':name,'issue':'Managed file ownership/permissions changed or metadata is missing; upgrade the collector if needed'})
    if not h.baseline: issues.append({'path':'baseline','issue':'Managed baseline missing; finish installation'})
    ids=ingest_events(s,h,snapshot)
    for p in t.get('processes',[]): record_behavior(s,h,p,t['collected'])
    previous=h.telemetry if isinstance(h.telemetry,dict) else {}
    baseline=previous.get('spool',{})
    incoming=snapshot.get('spool')
    epoch=counter_epoch(incoming.get('counter_epoch')) if isinstance(incoming,dict) else None
    monitor=previous.get('spool_monitor')
    if epoch and isinstance(monitor,dict) and isinstance(monitor.get('epochs'),list):
        for entry in monitor['epochs']:
            if isinstance(entry,dict) and entry.get('epoch')==epoch:
                same=isinstance(baseline,dict) and baseline.get('counter_epoch')==epoch
                baseline={**(baseline if same else {}),**entry,'counter_epoch':epoch}
                if type(incoming.get('dropped')) is int and incoming['dropped']<entry['dropped']:
                    baseline=incoming
                break
    spool_issue=spool_loss_issue(incoming,baseline)
    if spool_issue:issues.append({'path':'event spool','issue':spool_issue})
    from .agent_spool_health import monitor_receipt
    t=dict(t);t['spool']=snapshot.get('spool',{})
    t['spool_monitor']=monitor_receipt(h.telemetry, t['spool'] if isinstance(t['spool'],dict) else {}, time.time())
    diagnostic=snapshot.get('ebpf-diagnostic')
    if ebpf_diagnostic_current(snapshot.get('ebpf-status'),diagnostic):issues.append({'path':'eBPF diagnostics','issue':str(diagnostic)})
    if isinstance(diagnostic,dict) and diagnostic:t['ebpf_diagnostic']=diagnostic
    if snapshot.get('ebpf-status',{}).get('state') in ('error','warning','unavailable'):issues.append({'path':'eBPF','issue':str(snapshot['ebpf-status'])})
    if snapshot.get('collector-error'): issues.append({'path':'collector','issue':str(snapshot['collector-error'])})
    from . import health_trends
    seen_at=time.time()
    health_trends.observe(s,h,t,seen_at)
    h.integrity=issues; h.telemetry=t; h.last_seen=seen_at; h.state='attention' if issues else 'online'; h.error=''
    from .agent_spool_health import publish_notification as publish_spool_notification
    publish_spool_notification(s,h,bool(spool_issue))
    from .file_trust import record_snapshot
    record_snapshot(s,h)
    s.commit()
    return ids

def event_poll_interval():
    """Idle event pull interval. Thirty seconds uses only the normal snapshot."""
    import os
    value = os.getenv('MRPATCHY_EVENT_POLL_SECONDS', '30')
    if not re.fullmatch(r'[1-9]|[12][0-9]|30', value):
        raise ValueError('MRPATCHY_EVENT_POLL_SECONDS must be between 1 and 30')
    return int(value)


class EventPollSchedule:
    """Round-robin follow-ups. Full polls have priority and never overlap a follow-up."""

    def __init__(self, interval):
        self.interval = interval
        self.due = {}
        self.waiting = set()
        self.following = set()
        self.failures = {}
        self.cursor = None

    def completed(self, host_id, outcome, now):
        self.following.discard(host_id)
        self.due.pop(host_id, None)
        if outcome == 'transport_failure':
            # A full poll can supersede this retry. Keep the exponent until
            # successful delivery, a guard refusal or removal from the fleet.
            attempt = min(5, self.failures.get(host_id, 0) + 1)
            self.failures[host_id] = attempt
            ceiling = min(30, 2 ** attempt)
            self.due[host_id] = now + random.uniform(ceiling / 2, ceiling)
            return
        self.failures.pop(host_id, None)
        if outcome == 'backlog':
            self.due[host_id] = now + 1
        elif outcome == 'caught_up' and self.interval < 30:
            self.due[host_id] = now + self.interval

    def full(self, hosts, active, pool):
        self.due.clear()
        self.waiting.clear()
        hosts = tuple(hosts)
        self.failures = {key:self.failures[key] for key in hosts if key in self.failures}
        for host_id in hosts:
            if host_id in active:
                if host_id in self.following:
                    self.waiting.add(host_id)
            else:
                active[host_id] = pool.submit(poll_host, host_id)

    def tick(self, now, active, pool, capacity, busy):
        for host_id in sorted(self.waiting.difference(active)):
            self.waiting.remove(host_id)
            self.due.pop(host_id, None)
            active[host_id] = pool.submit(poll_host, host_id)
        # Reserve half the pool for poll and notification traffic where possible.
        slots = max(1, capacity // 2) - len(active)
        if slots <= 0:
            return
        # Keep the cursor across full cycles, including when completions arrive
        # in exactly the same order on every snapshot.
        eligible = [key for key, due in self.due.items() if due <= now and key not in active and key not in busy]
        for host_id in sorted(eligible, key=lambda key: (self.cursor is not None and key <= self.cursor, key)):
            del self.due[host_id]
            active[host_id] = pool.submit(poll_host, host_id, True)
            self.following.add(host_id)
            self.cursor = host_id
            slots -= 1
            if not slots:
                break


def event_transport(host,request,timeout):
    # A lost acknowledgment is recovered by fetching current events, never
    # by resending an ID list or repeating a control operation.
    try:
        return ssh.call(host,request,timeout=timeout)
    except (ConnectionError,TimeoutError,EOFError) as error:
        raise ssh.TransportUnavailable(str(error)) from error


def drain_events(s,h,snapshot,max_batches=32,budget=10,ingested_ids=None):
    """Commit before acknowledgement; bounded catch-up without full inventories.

    ingested_ids are the ids of the first batch that ingest() already committed;
    that batch is acknowledged without being ingested a second time."""
    deadline=time.monotonic()+budget
    for index in range(max_batches):
        events=snapshot.get('events',[])
        if not events:return 'caught_up'
        if index==0 and ingested_ids is not None:
            ids=ingested_ids
            if ids!=[str(uuid.UUID(event['id'])) for event in events]:
                raise ValueError('Committed observation IDs differ from the pending batch')
        else:ids=ingest_events(s,h,snapshot);s.commit()
        event_transport(h,{'action':'ack','ids':ids},timeout=max(1,deadline-time.monotonic()))
        if snapshot.get('spool',{}).get('pending',len(events))<=len(events):return 'caught_up'
        if index+1==max_batches or time.monotonic()>=deadline:return 'backlog'
        snapshot=event_transport(h,{'action':'events'},timeout=max(1,deadline-time.monotonic()))


def poll_host(host_id,events_only=False):
    try:
        with host_lifecycle.activity([host_id],'polling'):
            if events_only:return _poll_active_host(host_id,True)
            return _poll_active_host(host_id)
    except host_lifecycle.Inactive:return

def _poll_active_host(host_id,events_only=False):
    lock=host_lock(host_id)
    locked=lock.acquire(False)
    try:
        with Session() as s:
            h=s.get(Host,host_id)
            if not host_lifecycle.active(h) or h.state=='enrolling': return
            if events_only and (not locked or operations.host_quarantined(s,host_id)):return
            # Snapshot/events may import the collector. Check independently first,
            # and never consume it after a known failed health/trust assessment.
            if h.baseline:
                from . import agent_maintenance
                saved=s.get(Setting,'agent-status:'+host_id)
                status=saved.value if saved else None
                if locked and not operations.host_quarantined(s,host_id) and (not status or time.time()-status.get('checked',0)>=300):
                    status=agent_maintenance.inspect(s,h)
                if status and status['state'] not in ('current','outdated'):
                    h.state='attention';h.error='Agent verification '+status['state']+'; telemetry ingestion paused. Review Agent health.';s.commit()
                    return
            draining=False
            outcome=None
            try:
                if events_only:
                    draining=True
                    snapshot=event_transport(h,{'action':'events'},timeout=4)
                    return drain_events(s,h,snapshot,max_batches=8,budget=4)
                snapshot=ssh.call(h,{'action':'snapshot'})
                ids=ingest(s,h,snapshot,include_inventory=locked)
                draining=True
                outcome=drain_events(s,h,snapshot,ingested_ids=ids)
            except Exception as e:
                s.rollback()
                h=s.get(Host,host_id)
                if host_lifecycle.active(h):
                    if draining:
                        from .agent_spool_health import delivery_count
                        delivery_count(h,'failed_drains')
                        if isinstance(e,ssh.TransportUnavailable):outcome='transport_failure'
                        if events_only:
                            # Do not replace the full snapshot's health on an auxiliary failure.
                            s.commit()
                            return outcome
                    from . import agent_spool_health
                    if agent_spool_health.health(h)['status']=='stale':
                        agent_spool_health.publish_notification(s,h,False)
                    h.state='offline'; h.error=str(e)[:4000]; s.commit()
            if locked and h and not h.baseline and not operations.host_quarantined(s,host_id):
                from . import agent_maintenance
                status=s.get(Setting,'agent-status:'+host_id)
                if not status or time.time()-status.value.get('checked',0)>=300:
                    agent_maintenance.inspect(s,h)
        if locked and outcome=='caught_up':
            from . import firmware_evidence
            try:firmware_evidence.daily_check(host_id)
            except Exception:log.exception('Daily firmware collection failed')
    finally:
        if locked: lock.release()
    return outcome

class RecoveryTimeout(RuntimeError):pass


def wait_for_reboot(host,result,job_id,timeout=600,original=None):
    if result.get('outcome')=='rollback_pending' and (not isinstance(original,dict) or original.get('version')!=1):
        raise ValueError('Original recovery evidence is missing; reconcile target state')
    deadline=time.monotonic()+timeout;last_error='Waiting for a changed boot ID'
    while time.monotonic()<deadline:
        time.sleep(5)
        try:
            status=ssh.call(host,{'action':'recovery-status'},timeout=15)
            if status['boot_id']==result['boot_before']:continue
            health=ssh.call(host,{'action':'health'},timeout=15)
            if health.get('failed_units') or not health.get('collector_active'):
                last_error='Services are not healthy yet';continue
            if result.get('outcome')=='rollback_pending':
                # A root filesystem rollback can also revert the target journal.
                # The centrally persisted rollback receipt survives that rollback.
                verified=verify_patch_recovery(host,original)
                return {**result,**verified,'reboot_verified':True,'health':health}
            return ssh.call(host,{'action':'complete-recovery','job_id':job_id},timeout=15)
        except (OSError,ssh.paramiko.SSHException,RuntimeError,ValueError) as error:
            last_error=str(error)[:1000]
    raise RecoveryTimeout('Reboot/health not verified within the recovery window: '+last_error)


def verify_patch_recovery(host,original):
    if not isinstance(original,dict) or original.get('version')!=1:
        raise ValueError('Original recovery evidence is missing; reconcile target state')
    verified=ssh.call(host,{'action':'patch-restored','original':original},timeout=120)
    if verified.get('outcome')!='rolled_back' or verified.get('original_state_verified') is not True:
        raise ValueError('Original target state has not been verified')
    return verified


def finish_recovery(s,host,job,result,policy):
    original=job.payload.get('_patch_original')
    if not result.get('reboot_scheduled'):
        if result.get('outcome')=='rolled_back':result={**result,**verify_patch_recovery(host,original)}
        return result
    job.output=json.dumps(result);s.commit() # Persist receipt before the target can reboot.
    try:return wait_for_reboot(host,result,job.id,original=original)
    except RecoveryTimeout:
        if not policy.get('rollback') or result.get('outcome')=='rollback_pending':raise
        # The target refuses this if it has not rebooted, has no snapshot, or
        # rollback was already attempted. Never repeat a snapshot rollback.
        recovery=ssh.call(host,{'action':'rollback-patch','job_id':job.id},timeout=1900)
        job.output=json.dumps(recovery);s.commit()
        if recovery.get('reboot_scheduled'):return wait_for_reboot(host,recovery,job.id,original=original)
        return {**recovery,**verify_patch_recovery(host,original)}


def submit_job(pool,job,active,busy):
    if job.id in active or job.host_id in busy:return False
    lock=host_lock(job.host_id)
    if not lock.acquire(False):return False
    try:future=pool.submit(execute,job.id,lock)
    except BaseException:
        lock.release();raise
    active[job.id]=(future,job.host_id);busy.add(job.host_id)
    return True


def execute(job_id,reserved_lock=None):
    lock=reserved_lock
    if lock is None:
        with Session() as s:
            job=s.get(Job,job_id)
            if not job:return
            lock=host_lock(job.host_id)
        if not lock.acquire(False):return
    try:
        with Session() as s:
            job=s.get(Job,job_id);action=job.action if job else ''
        from . import ai_admission
        admission_token=ai_admission.begin_scope() if action in ('release-plan','security-plan','startup-plan') else None
        try:return execute_locked(job_id)
        finally:ai_admission.end_scope(admission_token)
    finally:
        lock.release()



def response_hold_scope(job):
    """Exemptions from the host response hold for one job (pure; shared by admission and execution)."""
    from . import quarantine,process_response
    action,payload=job.action,job.payload
    service_watch=action=='response-service-health' and payload.get('_service_watch') is True
    response_id=payload.get('quarantine_id') if action in quarantine.RECOVERY_ACTIONS and not service_watch else None
    publication_id=payload.get('publication_id') if action in ('trusted-repair-publish','trusted-repair-publish-status') else None
    return dict(
        response_id=response_id,
        process_id=payload.get('process_id') if action in process_response.RECOVERY_ACTIONS else None,
        read_only_response_id=payload.get('quarantine_id') if action in ('trusted-repair-prepare','response-service-health') and not service_watch else None,
        staging_response_id=payload.get('quarantine_id') if action in ('trusted-repair-stage','trusted-repair-stage-status') else None,
        publication_id=publication_id,
        publication_response_id=response_id if publication_id else None,
        local_observation=action=='evidence-archive-status',
        service_response_id=response_id if action=='response-service-health' else None)


def execute_locked(job_id):
    with Session() as s:
        job=s.get(Job,job_id)
        if not job or (job.state!='queued' and not (job.action=='release-upgrade' and job.state=='running')):return
        if job.state=='queued' and job.next_at>time.time():return
        # End a pre-lock MySQL REPEATABLE READ snapshot before quarantine checks.
        s.rollback()
        s.refresh(job)
        lifecycle_host=s.get(Host,job.host_id)
        if lifecycle_host and not host_lifecycle.active(lifecycle_host):
            if job.state=='queued':job.state='cancelled';job.output='Server management is disabled or deleted';s.commit()
            return
        if lifecycle_host and job.state=='queued' and job.payload.get('_host_revision','')!=lifecycle_host.lifecycle_revision:
            job.state='cancelled';job.output='Server lifecycle changed; review and queue new work';s.commit();return
        resuming=job.action=='release-upgrade' and job.state=='running'
        if job.state!='queued' and not resuming:return
        from . import quarantine,process_response
        if operations.host_quarantined(s,job.host_id,exclude=job.id,**response_hold_scope(job)):return
        if not resuming and not operations.eligible(s,job): return
        applied_reviews=[]
        if not resuming and job.action in ('patch','repair','release-upgrade'):
            from . import freeze_reviews
            blocked,applied_reviews=freeze_reviews.dispatch(s,job.host_id,job.action,time.time())
            if blocked:return
        claimed=1 if resuming else s.execute(update(Job).where(Job.id==job_id,Job.state=='queued',Job.next_at<=time.time()).values(state='running',next_at=0)).rowcount
        if claimed==1 and applied_reviews:
            audit(s,'freeze exceptions used',json.dumps({'job':job.id,'server':job.host_id,
                  'operation':job.action,'exceptions':applied_reviews}))
        s.commit()
        if claimed!=1:return
        started_patch=time.perf_counter()
        s.refresh(job)
        h=s.get(Host,job.host_id);protected=job.action=='release-upgrade';result={}
        # Non-journaled mutation progress: None before the request is sent,
        # then 'sent', 'received' (target receipt) and 'observed' (inventory).
        mutation_stage=None;mutation_receipt=None;probe_failure=None
        try:
            if not h: raise ValueError('Host no longer exists')
            health=s.get(Setting,'agent-status:'+h.id)
            # File responses perform a mandatory fresh independent check before
            # importing a helper. Let that check recover a stale cached outage.
            # A journaled rotation interrupted after writing [old,new] leaves only authorized_keys
            # drifting from the baseline; let the retry finish it instead of requiring a reinstall.
            rotation_retry=bool(health and job.action=='rotate-key' and health.value.get('state') in ('blocked','drifted') and ssh.rotation_resumable(h)
                and health.value.get('issues') and all(i.get('path')=='/opt/drpatch/.ssh/authorized_keys' for i in health.value['issues']))
            if not resuming and not rotation_retry and health and health.value.get('state') in ('blocked','drifted','unavailable') and job.action not in ('agent-check','agent-update','deploy','security-plan','startup-plan','evidence-archive-status',*quarantine.ACTIONS):
                raise ValueError('Agent verification failed; review Agent health before executing remote operations')
            if job.action=='release-plan':result=releases.build(s,h,job.payload['plan_id'],job.payload.get('ai_route'));job.output=json.dumps(result)
            elif job.action=='release-upgrade':
                result=releases.execute(s,h,job)
                job.output=json.dumps(result)
                token=package_history.operation.set({'job_id':job.id,'actor':job.payload.get('_actor','system')})
                try:save_inventory(s,h,ssh.call(h,{'action':'inventory'}));h.last_repo=0;s.commit()
                finally:package_history.operation.reset(token)
            elif job.action=='deploy':
                result=ssh.deploy(h)
                expected_files=ssh.expected_files(h)
                from . import agent_maintenance
                verification=ssh.call(h,{'action':'agent-status'})
                old_baseline=h.baseline;h.baseline=expected_files
                try:
                    status=agent_maintenance.assess(h,verification)
                    if status['state']!='current':raise ValueError('Installation verification failed; review independent agent status')
                except Exception:
                    h.baseline=old_baseline
                    raise
                status.update(checked=time.time(),release=agent_maintenance.release_id(h),report=verification)
                s.merge(Setting(key='agent-status:'+h.id,value=status))
                h.state='waiting'; job.output=json.dumps({'deployment':result,'verification':verification})
                save_inventory(s,h,ssh.call(h,{'action':'inventory'}))
            elif job.action in ('agent-check','agent-update'):
                from . import agent_maintenance
                result=agent_maintenance.inspect(s,h,queue=False) if job.action=='agent-check' else agent_maintenance.update(s,h,job)
                job.output=json.dumps(result)
            elif job.action=='rotate-key':
                result=ssh.rotate(h)
                h.baseline={**h.baseline,'/opt/drpatch/.ssh/authorized_keys':result['authorized_keys_sha256']}
                job.output=json.dumps(result)
            elif job.action=='startup-plan':
                from . import startup_ai,incidents
                incident=s.get(incidents.PersistenceIncident,job.payload['incident_id'])
                if not incident or incident.host_id!=h.id:raise ValueError('Startup incident not found')
                plan=startup_ai.generate(s,incident,float(job.payload['expected_updated']),job.payload.get('ai_route'))
                job.output=json.dumps({'plan_id':plan.id,'execution':'manual_only'})
            elif job.action=='security-plan':
                from . import incidents,job_notifications
                incident=s.get(incidents.Incident,job.payload['incident_id'])
                if not incident or incident.host_id!=h.id:raise ValueError('Incident not found')
                if job.payload.get('automatic'):
                    policy=s.get(Setting,'security-policy:'+h.id)
                    if not policy or not policy.value.get('auto_ai_plan'):raise ValueError(job_notifications.AUTOMATIC_PLAN_DISABLED)
                    if incident.state!='open' or incident.scan_id!=job.payload.get('scan_id'):raise ValueError(job_notifications.AUTOMATIC_PLAN_STALE)
                elif incident.state not in incidents.PLAN_REVIEWABLE or job.payload.get('review_digest')!=incidents.plan_revision(incident):
                    incidents.supersede_request(s,incident,job)
                    s.commit()
                    return
                plan=incidents.generate(s,incident,include_related=job.payload.get('include_related') is True and not job.payload.get('automatic'),frozen=job.payload.get('ai_route'))
                job.output=json.dumps({'plan_id':plan.id,'execution':'manual_only'})
            elif job.action=='vendor-inspect':
                from . import vendor,incidents
                manifest,provenance=vendor.authenticate(job.payload['bundle_id'])
                result=ssh.call(h,{'action':'vendor-inspect','manifest':manifest},timeout=150)
                vendor.validate_receipt(manifest,result)
                report={'version':1,'trust_basis':vendor.trust_basis(manifest),'state':'collected' if result['state']!='incomplete' else 'incomplete',
                        'packages':[],'persistence':None,'vendor_manifest':manifest,
                        'vendor_verification':result,'vendor_authentication':provenance}
                incidents.record_inspection(s,h.id,job.id,report,vendor_authenticated=True)
                job.output=json.dumps({'state':result['state'],'bundle_id':job.payload['bundle_id'],'examined':result.get('examined')})
            elif job.action=='security-inspect':
                from . import incidents
                from .persistence import monitor_policy
                if '_persistence_policy' in job.payload:
                    policy=monitor_policy(s,h.id)
                    if not policy['enabled'] or policy['revision']!=job.payload['_persistence_policy']:
                        raise ValueError('Persistence monitoring policy changed; scheduled inspection cancelled before remote access')
                # Opt in to parsed crontab jobs: controllers that strip them from change evidence ask for them.
                request={'action':'security-inspect','packages':job.payload['packages'],'persistence':job.payload['persistence'],'cron_jobs':True}
                if job.payload['persistence']:
                    from .persistence import PERSISTENCE_ENTRY_LIMIT
                    request['persistence_entry_limit']=PERSISTENCE_ENTRY_LIMIT
                paths=job.payload.get('custom_paths',[])
                if paths:
                    from target.agent import validate_custom_paths
                    expected_scope=validate_custom_paths(paths)
                    request.update(action='security-inspect-custom',custom_paths=paths)
                result=ssh.call(h,request,timeout=210)
                if paths and set((result.get('persistence') or {}).get('scope',[]))!=set(expected_scope):
                    raise ValueError('Custom inventory scope was not returned; update target helpers')
                incidents.record_inspection(s,h.id,job.id,result,
                    persistence_entry_limit=request.get('persistence_entry_limit',256))
                job.output=json.dumps({'state':result.get('state'),'packages':len(result.get('packages',[])),
                                       'persistence_entries':len((result.get('persistence') or {}).get('entries',[]))})
            elif job.action in process_response.ACTIONS:
                result=process_response.execute(s,h,job);job.output=json.dumps(result)
            elif job.action=='response-service-health':
                from . import response_health
                result=response_health.execute(s,h,job);job.output=json.dumps(result)
            elif job.action=='quarantine-processes':
                from . import response_processes
                result=response_processes.execute(s,h,job);job.output=json.dumps(result)
            elif job.action=='quarantine-audit':
                from . import response_monitor
                result=response_monitor.execute(s,h,job);job.output=json.dumps(result)
            elif job.action=='trusted-repair-prepare':
                from . import repair_preparation
                result=repair_preparation.execute(s,h,job);job.output=json.dumps(result)
            elif job.action in ('trusted-repair-publish','trusted-repair-publish-status'):
                from . import repair_publication
                result=repair_publication.execute(s,h,job);job.output=json.dumps(result)
            elif job.action in ('trusted-repair-stage','trusted-repair-stage-status'):
                from . import repair_staging
                result=repair_staging.execute(s,h,job);job.output=json.dumps(result)
            elif job.action in quarantine.ACTIONS:
                result=quarantine.execute(s,h,job);job.output=json.dumps(result)
            elif job.action in ('evidence-acquire','evidence-archive-status'):
                from . import evidence_archive
                job.output=json.dumps(evidence_archive.execute(s,h,job))
            elif job.action in ('evidence-prepare','evidence-preserve','evidence-status'):
                from . import evidence_vault
                job.output=json.dumps(evidence_vault.execute(s,h,job))
            elif job.action=='yara-scan':
                from . import yara_rules,incidents
                rules,proof=yara_rules.authenticate(job.payload['bundle_id'])
                result=ssh.call(h,{'action':'yara-scan','paths':job.payload['paths'],'rules':rules},timeout=300)
                if result.get('engine')!='YARA' or result.get('signatures',{}).get('database_version')!=rules['sha256']:
                    raise ValueError('YARA receipt does not bind authenticated rules; update target helpers')
                incidents.record(s,h.id,job.id,result,rules_provenance=proof)
                job.output=json.dumps({'state':result.get('state'),'findings':len(result.get('findings',[])),'bundle_id':job.payload['bundle_id']})
            elif job.action=='execution-scan':
                from . import execution_scans
                job.output=json.dumps(execution_scans.execute(s,h,job))
            elif job.action=='security-scan':
                result=ssh.call(h,{'action':'security-scan','paths':job.payload['paths']},timeout=300)
                from . import incidents
                incidents.record(s,h.id,job.id,result)
                job.output=json.dumps({'state':result.get('state'),'findings':len(result.get('findings',[]))})
            elif job.action=='service-refresh':
                from . import asset_group_store
                grant=job.payload.get('_service_token')
                # Fresh transaction after claim. Serialize the decision with asset/group edits.
                with Lock('asset-group-config'), Session() as approval:
                    refusal=asset_group_store.refresh_refusal(approval,job)
                if refusal:
                    job.state='cancelled'
                    job.output=refusal
                    audit(s,'service refresh cancelled',job.id+' '+h.id+' '+refusal)
                    s.commit()
                    return
                audit(s,'service refresh dispatched',grant+' '+job.id+' '+h.id)
                job.output=update_repos(s,h)
            elif job.action=='refresh': job.output=update_repos(s,h)
            elif job.action in ('patch','repository','key','repair'):
                if job.action=='patch':
                    save_inventory(s,h,ssh.call(h,{'action':'inventory'}))
                    s.commit()
                    validate_patch(s,h,job.payload['packages'])
                    if job.payload.get('_schedule'): scheduling.validate_selection(s,h,job)
                policy=operations.recovery_policy(s,h.id)
                if job.action=='patch':
                    approved=job.payload.get('_recovery_policy',{'reboot':False,'rollback':False})
                    if approved!=policy:raise ValueError('Recovery policy changed; review and submit this patch again')
                checked_patch=job.action=='patch' and ('_depends_on' in job.payload or any(policy.values()))
                health_before=None
                if checked_patch:
                    health_before=ssh.call(h,{'action':'health'})
                    existing=operations.failed_unit_names(health_before)
                    if not health_before['collector_active']:
                        raise ValueError('Pre-patch health failed: collector is inactive; no package changes attempted')
                    if any(policy.values()) and existing:
                        raise ValueError('Pre-patch health failed: automatic reboot/rollback requires clean service health; no package changes attempted: '+json.dumps(sorted(existing)))
                    job.payload={**job.payload,'_health_before':health_before};s.commit()
                # Reviewed application probes apply to every patch job on a server that has them (#1945).
                probes=app_probes.load(s,h.id) if job.action=='patch' else []
                if probes:
                    # A baseline that cannot be collected stops the job before any package change.
                    probe_started=time.monotonic()
                    probes_before=app_probes.collect(job,h,probes,ssh.call,baseline=True)
                    if not app_probes.baseline_trusted(probes,probes_before):
                        raise ValueError('Pre-patch application probe baseline is incomplete or malformed; no package changes attempted')
                    job.payload={**job.payload,'_probes_before':probes_before};s.commit()
                use_protection=job.action=='patch' and any(policy.values())
                request={'action':job.action,**{k:v for k,v in job.payload.items() if not k.startswith('_')}}
                if use_protection:
                    if policy.get('rollback'):
                        original=ssh.call(h,{'action':'patch-inspect'},timeout=120)
                        if original.get('version')!=1 or not original.get('configs'):
                            raise ValueError('Upgrade target helpers before using verified rollback')
                        # This receipt must survive both a target snapshot restore and
                        # a central crash; never store it only in truncated job output.
                        job.payload={**job.payload,'_patch_original':original};s.commit()
                        request['original']=original
                    request.update(action='protected-patch',job_id=job.id,policy=policy)
                if job.action in ('patch','repair'):
                    freeze_reviews.before_change(s,job)
                    if job.action=='patch':
                        validate_patch(s,h,job.payload['packages'])
                        app_probes.require_rollout_evidence(s,job)
                        if probes and not 0<=time.monotonic()-probe_started<=app_probes.BASELINE_SECONDS:
                            raise ValueError('Application probe baseline expired before installation. Submit a new patch review.')
                # Preflight refusal is still a known, unsubmitted operation.
                if use_protection:protected=True
                tracked_mutation=not protected
                if tracked_mutation:mutation_stage='sent'
                result=ssh.call(h,request,timeout=7500 if protected else 3700)
                if protected:result=finish_recovery(s,h,job,result,policy)
                job.output=json.dumps(result)
                if tracked_mutation:mutation_stage='received';mutation_receipt=job.output
                token=package_history.operation.set({'job_id':job.id,'actor':job.payload.get('_actor','system')})
                try:save_inventory(s,h,ssh.call(h,{'action':'inventory'}));h.last_repo=0;s.commit()
                finally:package_history.operation.reset(token)
                if tracked_mutation:mutation_stage='observed'
                if job.action=='patch' and '_depends_on' in job.payload:
                    health=ssh.call(h,{'action':'health'})
                    comparison=operations.patch_health_comparison(health_before,health)
                    if not comparison['passed']:raise RuntimeError('Post-patch service health regressed; rollout stopped: '+json.dumps(comparison))
                    job.output+='\nPost-patch health comparison: '+json.dumps(comparison)
                if job.action=='patch' and probes:
                    probes_after=app_probes.collect(job,h,probes,ssh.call)
                    probe_comparison=app_probes.comparison(probes,job.payload['_probes_before'],probes_after)
                    attention=list(dict.fromkeys(probe_comparison['new_probe_failures']+probe_comparison['unavailable_required']))
                    job.payload={**job.payload,'_probes_after':probes_after,'_probe_comparison':probe_comparison,'_probe_attention':attention}
                    job.output+='\nPost-patch application probe comparison: '+json.dumps(probe_comparison)
                    if '_depends_on' in job.payload and not probe_comparison['passed']:
                        probe_failure={'_probes_after':probes_after,'_probe_comparison':probe_comparison,'_probe_attention':attention}
                        raise RuntimeError('Post-patch application probes regressed or unavailable; rollout stopped: '+json.dumps(probe_comparison))
                    if attention:
                        job.output+='\nNeeds attention: required application probes failed or unavailable after patching: '+', '.join(attention)
                        audit(s,'patch probes need attention',h.id+' '+job.id+' '+','.join(attention))
            else: raise ValueError('Unsupported job')
            job.output=job.output.encode()[:48000].decode(errors='ignore')
            job.state='failed' if result.get('outcome') in ('rolled_back','response_incomplete') else 'complete'
            if job.action in ('release-plan','security-plan','startup-plan'):
                job.next_at=0;job.payload={key:value for key,value in job.payload.items() if key!='_ai_deferred'}
            audit(s,('rolled back ' if result.get('outcome')=='rolled_back' else 'incomplete ' if result.get('outcome')=='response_incomplete' else 'complete ')+job.action,h.id)
        except Exception as e:
            s.rollback()
            job=s.get(Job,job_id)
            if probe_failure:job.payload={**job.payload,**probe_failure}
            h=s.get(Host,job.host_id)
            planning=job.action in ('release-plan','security-plan','startup-plan')
            if job.action=='security-plan' and not job.payload.get('automatic'):
                from . import incidents
                current=s.get(incidents.Incident,job.payload.get('incident_id'),populate_existing=True,with_for_update=True)
                if current and current.host_id==job.host_id and (isinstance(e,incidents.PlanSuperseded)
                        or job.payload.get('review_digest')!=incidents.plan_revision(current)):
                    incidents.supersede_request(s,current,job)
                    s.commit()
                    return
            over_cap=ai_budget.plan_cap_exceeded(e) if planning else None
            # A plan larger than the whole cap can never fit any window (#2734): fail it once.
            if over_cap:e=ai.AIError(over_cap)
            eligible=ai.defer_until(e) if planning else None
            attempts=job.payload.get('_ai_transient_attempts')
            attempts=attempts if type(attempts) is int and attempts>0 else 0
            # Release builds checkpoint before raising. On exhaustion the terminal
            # path below fails both the job and its ReleasePlan in one transaction.
            if eligible is not None and e.transient and not e.policy_wait:
                # A timeout follows transmission, so an unbounded retry keeps sending possibly billed requests (#3431).
                attempts+=1
                if attempts>=ai_retry.MAX_ATTEMPTS:
                    e=ai.AIError('AI planning stopped after '+str(attempts)+' transient provider failures in a row. Requests may have been '
                        'sent and billed. Check the provider status and the selected model, then request the plan again. Last failure: '+e.diagnostic)
                    eligible=None
            if eligible is not None:
                job.state='queued';job.next_at=eligible
                job.payload={**job.payload,'_ai_deferred':True,**({'_ai_transient_attempts':attempts} if attempts else {})}
                job.output=plan_deferral.output(e,eligible)
                audit(s,'deferred '+job.action,job.host_id+' controlled AI wait')
                s.commit();return
            uncertain=mutation_outcome_uncertain(mutation_stage,e)
            job.state='failed' if isinstance(e,releases.Refused) else 'recovery_required' if protected or uncertain else 'failed'
            if job.action in ('release-plan','security-plan','startup-plan'):
                job.next_at=0;job.payload={key:value for key,value in job.payload.items() if key!='_ai_deferred'}
            if job.action in ('quarantine-apply','quarantine-restore'):quarantine.reject_unstarted(s,job)
            if job.action in ('process-suspend','process-resume'):process_response.reject_unstarted(s,job)
            if job.action=='trusted-repair-publish':
                from . import repair_publication
                repair_publication.reject_unstarted(s,job)
            if job.action=='process-status':
                response=s.get(process_response.ProcessResponse,job.payload.get('process_id'))
                if response and response.host_id==job.host_id and (response.state!='uncertain' or response.receipt):
                    response_status.mark_status_failed(s,response,job.payload.get('_actor','system'),job.id,event=process_response.event,clock=time.time)
            if job.action=='quarantine-status':
                response=s.get(quarantine.Quarantine,job.payload.get('quarantine_id'))
                if response and response.host_id==job.host_id and (response.state!='uncertain' or response.receipt):
                    response_status.mark_status_failed(s,response,job.payload.get('_actor','system'),job.id,event=quarantine.event,clock=time.time)
            if job.action=='execution-scan':
                from . import execution_scans
                execution_scans.finish(s,job,'failed','Execution scan failed; review the operation and scanner coverage')
            if job.action=='evidence-preserve':
                from .evidence_vault import EvidenceCopy
                copy=s.get(EvidenceCopy,job.payload.get('copy_id'))
                if copy and copy.host_id==job.host_id and copy.state=='queued':copy.state='rejected';copy.expires=0
            if job.action=='evidence-acquire':
                from . import evidence_archive
                from .evidence_vault import EvidenceArchive
                acquisition=s.get(EvidenceArchive,job.payload.get('archive_id'))
                if acquisition and acquisition.host_id==job.host_id and acquisition.state=='queued':
                    acquisition.state='rejected';evidence_archive.observe(s,acquisition,'rejected',job.id)
            if job.action in ('release-plan','release-upgrade'):
                plan=s.get(releases.ReleasePlan,job.payload['plan_id'])
                if plan:plan.state=job.state;plan.error=str(e)[:1000]
            receipt=job.output if protected or job.action=='agent-update' else ''
            if mutation_receipt is not None:receipt=job.action.capitalize()+' receipt: '+mutation_receipt
            if uncertain:
                # Keep ordinary-patch wording while explaining the relevant
                # package/configuration/trust changes for the other actions.
                changes={'patch':'Package','repair':'Package database or package','repository':'Repository configuration','key':'Repository signing-key'}[job.action]
                verification={'patch':'installed package state','repair':'package database and package state',
                              'repository':'repository configuration','key':'signing-key files and package-manager trust'}[job.action]
                receipt=(changes+' changes may have been applied: '+('the target returned a '+job.action+' receipt, but the post-'+job.action+' inventory could not be read.' if mutation_stage=='received' else 'the '+job.action+' request was sent without a trustworthy completion receipt.')
                    +' Server changes are paused and the '+job.action+' will not be replayed automatically. Verify '+verification+' on the target, then review this operation in Activity.\n'+receipt)
            job.output=(str(e)+'\n'+receipt).encode()[:48000].decode(errors='ignore')
            if h:
                h.error=str(e)[:4000]
                if job.action in ('refresh','service-refresh'): h.repo_error=str(e)[:16000]
            audit(s,('uncertain ' if uncertain else 'failed ')+job.action,(job.id+' ' if uncertain else '')+str(e)[:4000])
        from . import job_notifications
        job_notifications.publish_outcome_safely(s,job)
        s.commit()
        if job.action=='patch' and (job.state=='complete' or (isinstance(result,dict) and result.get('outcome')=='rolled_back')):
            try:
                from .patch_insights import record_patch
                record_patch(job.host_id,time.perf_counter()-started_patch,result,
                             bool(job.payload.get('_recovery_policy',{}).get('rollback')))
            except Exception:log.exception('Could not record patch timing')

def mutation_outcome_uncertain(stage,error):
    """Whether a non-journaled target mutation has an unverified outcome.

    Pre-send failures and errors raised before the remote command started are
    known-unstarted. A structured target failure receipt is a verified remote
    failure (not proof that no changes occurred). Lost/invalid receipts and a
    missing post-mutation inventory are not verified outcomes."""
    if stage=='received':return True
    if stage!='sent':return False
    return not (ssh.request_unstarted(error) or isinstance(error,ssh.RemoteFailure))

def validate_patch(s,h,specs,cfg=None):
    cfg=cfg or config(s)
    if h.repo_error or not h.last_repo or time.time()-h.last_repo>cfg['repo_minutes']*120:
        raise ValueError('Refresh repositories before patching; metadata is stale, changed, or the latest check failed')
    from . import health_gate
    health_gate.enforce(s,h)
    validate_packages(s,h,specs)


def validate_packages(s,h,specs):
    selected=[]
    for spec in specs:
        name,version=spec.rsplit('=',1)
        p=s.get(Package,h.id+':'+name)
        selected.append(p)
        if p and (p.dpkg_state or '').split()[-1:]!=['installed']:
            raise ValueError('Check '+name+' for a broken or incomplete installation. Repair the package and refresh inventory before patching.')
        if not p or p.held or not p.candidate or p.candidate!=version:
            raise ValueError('Queued patch is no longer valid; review package '+name)
    if selected:
        from . import patch_deferral_store as store
        deferred=store.blocked(store.policy(s),selected,h.id,time.time())
        if deferred:
            raise ValueError('Active package deferral for '+min(deferred)+'; review Patch schedules before resubmitting')


def prune_history(s,cutoff):
    """Delete diagnostic history older than ``cutoff`` in the caller's transaction.

    Removes observations, inventory revisions and finished AI runs with their
    events, call receipts and host links. Running AI runs, retained AI
    assessments, the fleet known-good cache and the spend ledger are kept.
    """
    from .db import FirmwareObservation
    s.execute(delete(FirmwareObservation).where(FirmwareObservation.attempted<cutoff))
    s.execute(delete(Observation).where(Observation.received<cutoff))
    s.execute(delete(InventoryRevision).where(InventoryRevision.created<cutoff))
    ai_runs.prune_history(s,cutoff)


def investigate_one(owner=None):
    from . import ai_claims
    admission_started=time.perf_counter()
    lease=ai_claims.acquire(owner)
    if not lease:return
    with lease:
        row=lease.work
        try:
            with ai_runs.track('triage',lease.cfg['ai_model'],row.host_id,row.id,run_id=lease.run_id):
                ai_runs.timing('claim_lock',lease.claim_lock_wait)
                ai_runs.timing('claim_lock_hold',lease.claim_lock_hold)
                lease.check()
                ai_runs.timing('admission',time.perf_counter()-admission_started)
                ai_runs.timing('queue_age',time.time()-row.first_seen)
                _assess_behavior(None,row,lease.cfg,lease.secret)
        except ai_claims.Lost:
            lease.lost.set()
        except Exception as e:
            try:
                with lease.mutation() as (s,saved):
                    saved.verdict='error'
                    retry=ai_retry.failed(s,saved,e,time.time())
                    saved.analysis='Investigation failed. '+retry.reason+' '+ai_runs.safe_error(e)
            except ai_claims.Lost:lease.lost.set()
            else:
                # Controlled waits are queued work, not failed runs.
                eligible=ai.defer_until(e)
                # A call over the whole cap is blocked, not queued, so its run stays failed (#2738).
                if getattr(e,'policy_wait',False) and eligible is not None and retry.state!='blocked':
                    ai_runs.defer(lease.run_id,eligible)

def _assess_behavior(s,row,cfg,secret):
    from . import ai_policy,ai_claims
    ai_policy.require([row.host_id])
    lease=ai_claims.current.get()
    if lease and lease.host_id==row.host_id:
        return _assess_active_behavior(s,row,cfg,secret)
    with host_lifecycle.activity([row.host_id],'ai'):
        return _assess_active_behavior(s,row,cfg,secret)

def _explain_known_good_miss(missed,model,policy_hashes):
    """Record why the known-good cache missed; advisory diagnostics only."""
    if not missed:return
    from . import known_good
    try:
        with Session() as read:
            explained=known_good.explain_miss(read,missed['evidence'],model,policy_hashes,
                refresh=missed['refresh'],changed=missed['changed'])
    except Exception:
        log.warning('Known-good miss diagnostic unavailable',exc_info=True)
        _count_known_good_lookup(None)
        return
    _count_known_good_lookup(explained['code'])
    ai_runs.event('known_good_lookup',explained['message'])

def _count_known_good_lookup(code):
    """Durably count one cache miss outcome; never affects the investigation."""
    from . import known_good_lookups
    outcome=code if code in known_good_lookups.MISSES else known_good_lookups.UNCLASSIFIED
    try:
        with Session() as write:
            known_good_lookups.record(write,outcome);write.commit()
    except Exception:
        log.warning('Known-good lookup counter unavailable',exc_info=True)

def _trusted_verification(s,row,lease,verification):
    """Return False when the behavior was resolved without AI."""
    try:
        with ai_runs.measure('trusted_verification'):
            with Session() as read:
                current=read.get(Behavior,row.id);host=read.get(Host,row.host_id)
                if current is None or host is None or not verification.eligible(read,current) or not verification.needs_check(read,current):
                    return True
                report=verification.verify(read,host,current.evidence or {});read.commit()
            if lease:
                with lease.mutation() as (write,saved):
                    resolved=verification.apply(write,saved,report)
                row.evidence=copy.deepcopy(saved.evidence)
            else:
                resolved=verification.apply(s,row,report);s.commit()
    except ai_claims_lost():raise
    except Exception:
        log.warning('Trusted verification unavailable; continuing to AI triage',exc_info=True)
        return True
    if resolved:ai_runs.event('trusted_verification','Every file was verified by a trusted source; no AI call was made.')
    return not resolved

def ai_claims_lost():
    from .ai_claims import Lost
    return Lost

def _assess_active_behavior(s,row,cfg,secret):
    from . import ai_assessments,ai_claims,known_good,triage_notifications
    lease=ai_claims.current.get()
    followup_model=cfg.get('ai_followup_model') or cfg['ai_model']
    policy,policy_hashes=ai_assessments.triage_policy(cfg['ai_model'],followup_model)

    # Resolve authenticated file provenance before cache lookup or provider input.
    # This never approves a behavior: authentic programs can be abused.
    from . import file_status
    with ai_runs.measure('file_provenance'):
        if lease:
            with lease.mutation() as (write,saved):
                saved.evidence=file_status.before_ai(write,saved)
            row.evidence=copy.deepcopy(saved.evidence)
        else:
            row.evidence=file_status.before_ai(s,row)
            s.commit()

    # Deterministic trusted verification first: AI only sees what it could not verify.
    from . import repository_verification
    if not _trusted_verification(s,row,lease,repository_verification):return
    missed={}
    def reuse(write,saved):
        refresh=bool(write.get(ai_assessments.Refresh,saved.id))
        changed=saved.evidence.get('file_assessment',{}).get('status')=='changed'
        hit=known_good.lookup(write,saved.evidence,cfg['ai_model'],policy_hashes,
            bypass=refresh or changed)
        if not hit:
            missed.update(evidence=copy.deepcopy(saved.evidence),refresh=refresh,changed=changed)
            return False
        result=hit['result']
        saved.verdict='low'
        saved.analysis=result['explanation']+'\n\nRecommended checks: '+result['recommended_checks']
        assessment=ai_assessments.record_reuse(write,saved,hit)
        known_good.link_reuse(write,assessment,hit)
        from . import known_good_lookups
        try:
            # Counted inside the reuse transaction: a rolled-back reuse is not a hit.
            with write.begin_nested():known_good_lookups.record(write,known_good_lookups.HIT)
        except Exception:
            log.warning('Known-good lookup counter unavailable',exc_info=True)
        from .file_trust import record_reuse
        record_reuse(write,saved,assessment,hit)
        ai_retry.clear(write,saved)
        triage_notifications.publish_verdict(write,saved)
        return True

    with ai_runs.measure('known_good_lookup'):
        if lease:
            with lease.mutation() as (write,saved):
                if reuse(write,saved):return
        elif reuse(s,row):
            s.commit();return
    _explain_known_good_miss(missed,cfg['ai_model'],policy_hashes)
    from . import ai_connection_inventory as routes

    def disabled(feature):
        with Session() as lookup:
            blocked=routes.active_routes(lookup).get('disabled', ())
            return 'triage_first' in blocked or feature in blocked

    inputs=[]
    def assess(evidence,follow_up=False):
        try:prepared=ai.investigation_input(evidence)
        except ai.AIError as error:
            # The first-stage call already went out, so say so (#1007 review).
            if follow_up and error.cause==ai.EVIDENCE_SIZE:error.cause=ai.FOLLOW_UP_EVIDENCE_SIZE
            raise
        model=followup_model if follow_up else cfg['ai_model']
        if disabled('triage_followup' if follow_up else 'triage_first'):
            raise ai.AIError('This AI use case was disabled before transmission.')
        inputs.append({'evidence':prepared,'policy':policy,'model':model})
        try:return ai.investigate(prepared,model,unseal(secret.value['encrypted']))
        except ai.AIError as error:
            # Only the follow-up was withheld by the cap; the first-stage call was sent (#1286).
            if follow_up and error.policy_wait and getattr(error,'budget_wait_until',None) is not None:
                error.cause=ai.FOLLOW_UP_BUDGET;error.diagnostic=ai.FOLLOW_UP_BUDGET_DIAGNOSTIC
            raise
    result=assess(row.evidence)
    checks=result.get('requested_checks',[])
    if checks and (cfg.get('ai_followup_disabled') or disabled('triage_followup')):
        ai_runs.event('followup_disabled','Follow-up triage is off. Retaining the first-pass assessment.')
        checks=[]
    if checks:
        ai_runs.event('ssh_evidence','Collecting the requested allowlisted evidence from the target.')
        with Session() as lookup:host=lookup.get(Host,row.host_id)
        checksum=row.evidence.get('sha256','')
        if not host or not isinstance(checksum,str) or not re.fullmatch(r'[a-f0-9]{64}',checksum) or row.evidence.get('identity_verified') is False:
            evidence={'identity_verified':False,'checks':list(set(checks)),'reason':'The observed executable has no verified identity or its host is unavailable; no remote evidence request was sent'}
        else:
            try:
                with ai_runs.measure('ssh_evidence'):
                    ai_claims.check_current()
                    evidence=ssh.call(host,{'action':'evidence','executable':row.evidence['executable'],'sha256':checksum,'uid':row.evidence.get('uid'),'process_identity':row.evidence.get('process_identity'),'checks':list(set(checks))},timeout=90)
            except ai_claims.Lost:raise
            except Exception as error:raise ai.AIError('SSH evidence collection failed ('+type(error).__name__+'). Verify target connectivity, host pinning and helper installation.') from None
        with ai_runs.measure('evidence_persistence'):
            collected=time.time();updated={**row.evidence,'investigation':{'collected':collected,'details':evidence}}
            from . import known_good
            with Session() as provenance_read:updated=known_good.bind_vendor_provenance(provenance_read,row.host_id,updated,collected)
            if lease:
                # Only this claimed subject's evidence changes, so the lease's
                # own claim fence replaces the fleet admission lock (#2210).
                with lease.own_mutation() as (write,saved):
                    # The lease ignores the observation-only process identity, so a
                    # respawn may have refreshed it since this local copy was taken.
                    # Keep the latest observation; the remote details stay bound to
                    # the identity they were collected for.
                    updated=copy.deepcopy(updated)
                    if 'process_identity' in (saved.evidence or {}):updated['process_identity']=copy.deepcopy(saved.evidence['process_identity'])
                    else:updated.pop('process_identity',None)
                    saved.evidence=updated
                row.evidence=copy.deepcopy(saved.evidence)
            else:row.evidence=updated;s.commit()
        result=assess(row.evidence,follow_up=True)
    with ai_runs.measure('result_persistence'):
        def save(write,saved):
            saved.verdict=result['risk'];saved.analysis=result['explanation']+'\n\nRecommended checks: '+result['recommended_checks']
            assessment=ai_assessments.record(write,saved,cfg['ai_model'],result,inputs)
            known_good.invalidate_contradiction(write,assessment)
            known_good.publish(write,assessment)
            ai_retry.clear(write,saved)
            triage_notifications.publish_verdict(write,saved)
        if lease:
            with lease.mutation() as (write,saved):save(write,saved)
        else:save(s,row);s.commit()

# next_at normally holds zero or a positive eligibility timestamp. This due
# marker changes sort order only. Every dispatch and claim gate still applies.
RUN_NEXT=-1


def ai_plan_waiting(s,job,waiting_hosts=None):
    """True for queued AI planning jobs that must wait for AI to be enabled/resumed (no retry time)."""
    if job.action not in ('release-plan','security-plan','startup-plan'):
        return False
    if job.action=='release-plan':
        host=s.get(Host,job.host_id)
        if host and package_backend.is_rpm(host.inventory or {}):
            # Vendor plans never request AI. build() rejects a changed package backend.
            return False
    if waiting_hosts is not None and job.host_id in waiting_hosts:
        return True
    waiting = not config(s)['ai_enabled'] or ai_policy.status(s,job.host_id)['paused']
    if waiting and waiting_hosts is not None:
        waiting_hosts.add(job.host_id)
    return waiting


def loop(role="embedded"):
    from .worker_registry import Registration
    try:
        with Registration(role) as reporter:
            _loop(reporter)
    finally:ai.transport.close()

def periodic_ticks(now,state):
    """Isolate independent leader producers; retry failures without a hot loop."""
    from .worker_registry import IdentityLost
    from . import scheduler_fence
    callbacks=(('patch schedules','scheduling','tick'),('scanner schedules','incidents','schedule_tick'),
               ('startup schedules','persistence','schedule_tick'),('incident AI plans','incidents','auto_plan_tick'),
               ('response monitoring','response_monitor','schedule_tick'),('service monitoring','service_monitor','schedule_tick'),
               ('execution scans','execution_scans','schedule_tick'),
               ('trusted verification','repository_verification','tick'),
               ('firmware exception notifications','firmware_notifications','tick'),
               ('schedule settings notifications','schedule_settings','tick'),
               ('plan review notifications','plan_notifications','tick'),
               ('release plan notifications','release_notifications','tick'),
               ('AI price checks','price_refresh','tick'))
    for name,module,attribute in callbacks:
        due,failures=state.get(name,(0,0))
        if now<due:continue
        try:
            callback=getattr(importlib.import_module('.'+module,__package__),attribute)
            began=time.perf_counter()
            if module in ('repository_verification','firmware_notifications','schedule_settings','plan_notifications','release_notifications','price_refresh'):
                with scheduler_fence.independent():
                    callback(now)
            else:
                callback(now)
            if name=='patch schedules' and now>=state.get('next_metrics',0):
                state['next_metrics']=now+300
                try:
                    from .patch_insights import sample
                    sample(now,time.perf_counter()-began)
                except Exception:log.exception('Patch metrics sampling failed')
        except (IdentityLost, scheduler_fence.LeadershipLost):raise  # Control-plane identity loss must still stop admission.
        except Exception:
            failures=min(failures+1,5)
            delay=min(300,30*2**(failures-1))
            state[name]=(now+delay,failures)
            log.exception('Periodic %s tick failed; retry in %ss',name,delay)
        else:state[name]=(now+30,0)


def _loop(reporter):
    from .worker_registry import IdentityLost,capacities
    from . import scheduler_fence
    event_schedule=EventPollSchedule(event_poll_interval())
    capacity=getattr(reporter,'capacity',None) or capacities()
    reserve_scoring_slot=getattr(reporter,'reserve_scoring',False)
    scoring_concurrency = getattr(reporter, 'scoring_concurrency', 1)
    scoring_group = None
    # Drain the AI pool before releasing a scoring fence, even after identity loss.
    with (
        concurrent.futures.ThreadPoolExecutor(max_workers=capacity['polls']) as polls,
        concurrent.futures.ThreadPoolExecutor(max_workers=capacity['jobs']) as jobs,
        ExitStack() as scoring_lifetime,
        concurrent.futures.ThreadPoolExecutor(max_workers=capacity['ai']) as ai,
    ):
        leader=Lock('scheduler');is_leader=False
        active_polls={}; active_jobs={}; ai_tasks={}; last_poll=0; leader_since=0; last_cleanup=0; notification_task=None; tick_state={}; last_ai=0; last_advisory_reconcile=0; next_ai='scoring'
        shutting_down=False
        while True:
            shutting_down=stop.wait(1) or shutting_down
            # Finished observation/delivery futures must be consumed even when
            # this tick satisfies the terminal shutdown condition.
            for host_id,future in list(active_polls.items()):
                if future.done() and not getattr(future,'_mp_reaped',False):
                    future._mp_reaped=True
                    del active_polls[host_id]
                    try:outcome=future.result()
                    except Exception:
                        outcome=None
                        log.exception('Host poll failed outside its handler')
                    event_schedule.completed(host_id,outcome,time.monotonic())
            if notification_task is not None and notification_task.done() and not getattr(notification_task,'_mp_reaped',False):
                notification_task._mp_reaped=True
                try: notification_task.result()
                except Exception: log.exception('Notification delivery failed outside its handler')
            if shutting_down and not active_jobs and not ai_tasks and all(getattr(future,'_mp_reaped',False) for future in active_polls.values()) and (notification_task is None or getattr(notification_task,'_mp_reaped',False)):break
            if shutting_down:time.sleep(.25)
            reporter.stopping=shutting_down
            try:
                now=time.time()
                if is_leader:
                    try:valid=leader.owned()
                    except scheduler_fence.LeadershipLost as error:
                        log.warning('Scheduler renewal stopped: %s', error)
                        valid=False
                    except Exception:valid=False
                    if not valid:
                        try:leader.release()
                        except Exception:pass
                        is_leader=False
                assigned_ai = [kind for future,kind in ai_tasks.items() if not future.done()]
                draining=reporter.heartbeat(
                    is_leader,[key for key,(future,_) in active_jobs.items() if not future.done()],
                    sum(future.running() for future in active_polls.values()),len(assigned_ai),
                    sum(not future.running() and not future.done() for future in active_polls.values()),
                    notification_task is not None and not notification_task.done(),assigned_ai.count('scoring'))
                worker_health.touch()
                draining=draining or shutting_down
                if draining and is_leader:leader.release();is_leader=False
                if not draining and not is_leader:
                    is_leader=leader.acquire(False)
                    # Telemetry silence before this point is the coordinator's own gap, not the servers'.
                    if is_leader:leader_since=now
                if is_leader:
                    ai_runs.heartbeat()
                    if now-last_advisory_reconcile>=5:
                        try:reconcile_interrupted_advisory_jobs()
                        except Exception:log.exception('Advisory plan recovery failed')
                        last_advisory_reconcile=now
                for future in list(ai_tasks):
                    if future.done():
                        try:future.result()
                        except Exception as error:ai_runs.task_failure(error)
                        del ai_tasks[future]
                if scoring_group is not None and 'scoring' not in ai_tasks.values():
                    scoring_lifetime.close()
                    scoring_group = None
                for key,(future,_) in list(active_jobs.items()):
                    if future.done():
                        try: future.result()
                        except Exception: log.exception('Job worker failed outside its operation handler')
                        del active_jobs[key]
                if draining:
                    ai_transport.close(wait=False)
                    continue
                busy_hosts={host_id for _,host_id in active_jobs.values()}
                if is_leader:
                    with scheduler_fence.producing(leader.scheduler_token):
                        periodic_ticks(now,tick_state)
                with Session() as s:
                    busy_hosts.update(s.scalars(select(Job.host_id).where(Job.state.in_(operations.QUARANTINE_STATES))))
                    if is_leader and now-last_poll>=30:
                        hosts=list(s.scalars(select(Host).where(Host.enabled==True,Host.deleted_at==0)))
                        event_schedule.full((h.id for h in hosts),active_polls,polls)
                        for h in hosts:
                            if h.state!='enrolling' and bool(h.inventory) and now-h.last_repo>config(s)['repo_minutes']*60:
                                existing=s.scalar(select(Job).where(Job.host_id==h.id,Job.action.in_(['refresh','service-refresh']),Job.state.in_(['queued','running'])))
                                # Failure backoff is independent of last successful refresh.
                                latest=s.scalar(select(Job).where(Job.host_id==h.id,Job.action.in_(['refresh','service-refresh'])).order_by(Job.created.desc()))
                                if not existing and (not latest or now-latest.created>300):
                                    # A full per-server queue must not abort the fleet-wide tick.
                                    try:
                                        with scheduler_fence.producing(leader.scheduler_token):
                                            enqueue(s,h.id,'refresh')
                                    except host_lifecycle.QueueFull:log.warning('Refresh not queued for host %s: server queue is full',h.id)
                        last_poll=now
                        operations.collect_alerts(observing_since=leader_since)
                        # In-app only; a failure must not stop the coordinator tick.
                        try:
                            from . import worker_registry
                            worker_registry.publish_notifications()
                        except Exception:log.exception('Expected-worker notifications failed')
                        try:
                            from . import controller_registry
                            controller_registry.publish_notifications()
                        except Exception:log.exception('Expected-controller notifications failed')
                    elif is_leader:
                        event_schedule.tick(time.monotonic(),active_polls,polls,capacity['polls'],busy_hosts)
                    # Resume observation, never the package transaction, after worker loss.
                    resume_busy={host_id for _,host_id in active_jobs.values()}
                    for j in s.scalars(select(Job).where(Job.state=='running',Job.action=='release-upgrade',Job.host_id.in_(host_lifecycle.active_ids()))):
                        if len(active_jobs)>=capacity['jobs']:break
                        if submit_job(jobs,j,active_jobs,resume_busy):busy_hosts.add(j.host_id)
                    hold_cache={};window_cache={};closed_patch_windows=set()
                    # Recheck each scan and never cache permission to start an AI plan.
                    waiting_plan_hosts=set()
                    for j in s.scalars(select(Job).where(Job.state=='queued',Job.next_at<=now,Job.host_id.not_in(busy_hosts),Job.host_id.in_(host_lifecycle.active_ids())).order_by((Job.next_at==RUN_NEXT).desc(),Job.created)):
                        if len(active_jobs)>=capacity['jobs']: break
                        if j.host_id in busy_hosts:continue
                        if j.host_id in closed_patch_windows and j.action in ('patch','repair','release-upgrade') and not j.payload.get('_schedule'):continue
                        if ai_plan_waiting(s,j,waiting_plan_hosts):continue
                        scope=response_hold_scope(j)
                        hold_scope=(j.host_id,*scope.values())
                        if hold_scope not in hold_cache:
                            hold_cache[hold_scope]=operations.host_quarantined(s,j.host_id,exclude=j.id,**scope)
                        if hold_cache[hold_scope]:continue
                        eligible=operations.eligible(s,j,window_cache)
                        if not eligible and j.action in ('patch','repair','release-upgrade') and not j.payload.get('_schedule') and window_cache.get(j.host_id) is False:
                            closed_patch_windows.add(j.host_id)
                        if j.id not in active_jobs and eligible:
                            submit_job(jobs,j,active_jobs,busy_hosts)
                if is_leader and now-last_cleanup>3600:
                    with Session() as s:
                        cutoff=now-config(s)['history_days']*86400
                        prune_history(s,cutoff)
                        for entry in s.scalars(select(Setting).where(Setting.key.like('session:%') | Setting.key.like('enroll:%') | Setting.key.like('oidc-state:%'))):
                            if entry.value.get('expires',now+1)<now: s.delete(entry)
                        s.commit()
                    # Separate short batches; never holds the cleanup transaction.
                    try:notifications.prune_arrivals(cutoff)
                    except Exception:log.exception('Notification arrival pruning failed')
                    try:notifications.prune_resolved(cutoff)
                    except Exception:log.exception('Resolved notification pruning failed')
                    last_cleanup=now
                if is_leader and (notification_task is None or notification_task.done()): notification_task=polls.submit(operations.deliver_one)
                if now-last_ai>=5:
                    # No executor backlog: release slots while quota/retry work
                    # waits. Alternate purposes even with a serial pool. Only the
                    # coordinator scores; any supported worker may claim triage.
                    owner=(reporter.id,reporter.boot) if hasattr(reporter,'id') else None
                    open_slots = capacity['ai'] - len(ai_tasks)
                    reserve_scoring = is_leader and reserve_scoring_slot
                    scoring_active = sum(kind == 'scoring' for kind in ai_tasks.values())
                    scoring_available = is_leader and scoring_active < scoring_concurrency
                    scoring_turn = open_slots > 1 or (open_slots == 1 and (reserve_scoring or next_ai == 'scoring'))
                    if scoring_available and scoring_turn and scoring_group is not None:
                        scoring_available = scoring_group.fence.owned()
                    if scoring_available and scoring_turn:
                        try:
                            with Session() as s:
                                scoring_available = update_scores.needs_dispatch(s)
                        except Exception:
                            # Keep normal dispatch if the optional hint fails. The
                            # scoring worker still checks settings and recovery.
                            log.exception('Update scoring dispatch check failed')
                    while len(ai_tasks)<capacity['ai']:
                        if scoring_available and (reserve_scoring or next_ai == 'scoring'):
                            if scoring_concurrency > 1:
                                if scoring_group is None:
                                    group = update_scores.ScoringGroup()
                                    if not group.acquire():
                                        scoring_available = False
                                        continue
                                    scoring_lifetime.callback(group.release)
                                    scoring_group = group
                                future = ai.submit(update_scores.run_one, group=scoring_group)
                            else:
                                future = ai.submit(update_scores.run_one)
                            ai_tasks[future] = 'scoring'
                            scoring_active += 1
                            next_ai = 'triage'
                            scoring_available = False
                        elif reserve_scoring and not scoring_active and len(ai_tasks) == capacity['ai'] - 1:
                            # Keep the last slot available for the next eligible scoring batch.
                            break
                        else:
                            ai_tasks[ai.submit(investigate_one,owner)]='triage';next_ai='scoring'
                    last_ai=now
            except scheduler_fence.LeadershipLost as error:
                log.warning('Stopping scheduler admission: %s', error)
                if is_leader:
                    is_leader=False
                    try:leader.release()
                    except Exception:log.exception('Scheduler release failed')
            except IdentityLost:
                if is_leader:leader.release();is_leader=False
                if hasattr(reporter,'id'):
                    from . import ai_claims
                    ai_claims.abandon_owner((reporter.id,reporter.boot))
                raise
            except Exception: log.exception('Scheduler tick failed')
        if is_leader:leader.release()
def start():
    stop.clear()
    t=threading.Thread(target=loop,daemon=True); t.start(); return t

def main():
    """Standalone worker startup (``python -m app.worker``); callable so tests cover it (#2485)."""
    from .db import init
    import signal
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(name)s %(message)s')
    from .database_config import runtime_guard
    with runtime_guard():
        from .worker_preflight import admission
        from .worker_registry import source_version
        admission(source_version())
        init()
        from .ai_control_migration import migrate_implicit_legacy
        migrate_implicit_legacy()  # once, non-expanding, audited (#1039)
        signal.signal(signal.SIGTERM,lambda *args:stop.set())
        signal.signal(signal.SIGINT,lambda *args:stop.set())
        loop(role="worker")

if __name__=='__main__':
    main()
