"""Read-only fleet projections. Samples never grant permission to execute a job."""
import logging
import statistics
import time
from sqlalchemy import case, func, select
from sqlalchemy.orm import load_only
from . import freezes, freeze_reviews, notifications, operations, recovery_readiness, scheduling, install_times
from .db import Audit, Host, Job, Package, Session, Setting, config

DAY = 86400
HISTORY = 'patch-insights:history'
TIMING = 'patch-insights:timing:'
log = logging.getLogger(__name__)


def missed(s, run):
    """One durable bell item per missed run, including dispatcher-first expiry."""
    try:
        with s.begin_nested():
            notifications.publish(s, source='patch-schedules', kind='missed-window',
                subject_type='patch-run', subject_id=run.id, subject_revision='expired',
                host_id=run.host_id, minimum_role='admin', deep_link='#schedules',
                severity='critical' if run.trigger == 'critical' else 'high',
                reason=f'{run.trigger.capitalize()} patch window missed. {run.detail[:900]}')
    except Exception:
        log.exception('Missed-window notification failed for %s', run.id)


def gate_preview(s, schedule, host, now):
    """Evaluate the same stored windows and gates for one server without planning jobs."""
    from . import host_lifecycle, patch_deferral_store, schedule_precedence
    policy = schedule.policy
    horizon = now + 62 * DAY
    duration = policy['window_minutes'] * 60
    try:
        rows = freezes.effective(s, now)
    except ValueError:
        rows = None
    rows, exceptions = freeze_reviews.preview(s, host.id, rows, now)
    options = dict(host_id=host.id, host_active=host_lifecycle.active(host),
                   response_hold=operations.host_quarantined(s, host.id), freeze_rows=rows,
                   windows=scheduling.window_settings(s, [host.id])[host.id])

    def gates(trigger, at):
        bypass = trigger != 'regular' and policy[trigger]['bypass_window']
        result = schedule_precedence.evaluate(now=at, trigger=trigger, bypass_window=bypass, **options)
        if (result['next_eligible_at'] or 0) >= horizon:
            result.update(next_eligible_known=False, next_eligible_at=None)
        return result

    packages = list(s.scalars(select(Package).where(Package.host_id == host.id, Package.candidate != '')
                            .order_by(Package.name)))
    installed = [p for p in packages if p.dpkg_state.endswith(' installed')]
    unlocked = [p for p in installed if not p.held]
    records = patch_deferral_store.policy(s)
    deferred = patch_deferral_store.blocked(records, unlocked, host.id, now) if records is not None else set()
    triggers = []
    for trigger in schedule_precedence.TRIGGERS:
        if trigger != 'regular' and not policy[trigger]['enabled']:
            continue
        current = gates(trigger, now)
        selected = scheduling.candidates(s, host.id, policy, trigger, now, unlocked, deferrals=records)
        current['selected_count'] = len(selected)
        triggers.append(current)

    # A clear server gate between recurring windows is not a regular start.
    regular = None
    for due in scheduling.occurrences(policy, max(schedule.updated, now-duration), horizon):
        at = max(now, due)
        if at >= due+duration:
            continue
        opening = gates('regular', at)['next_eligible_at']
        if opening is None:
            break
        if opening < due+duration:
            regular = opening
            break
    return {'enabled': policy['enabled'], 'revision': schedule.revision, 'evaluated_at': now,
            'patch_exceptions': exceptions, 'next_regular_window': regular, 'triggers': triggers, 'authorizes_dispatch': False,
            'held_count': len(installed)-len(unlocked), 'deferred_count': len(deferred),
            'deferrals_valid': records is not None}


def conflicts(s, policy, exclude='', now=None):
    now = time.time() if now is None else now
    end = now + 62*DAY
    targets = set(s.scalars(select(Host.id).where(Host.enabled.is_(True), Host.deleted_at == 0)))
    if not policy['all_hosts']:
        targets.intersection_update(policy['host_ids'])
    starts = list(scheduling.occurrences(policy, now, end))
    intervals = [(t, t+policy['window_minutes']*60) for t in starts]
    warnings = []
    if not targets:
        warnings.append('No active servers in scope.')
    if not starts:
        warnings.append('No regular occurrence in the next 62 days.')
    for row in s.scalars(select(scheduling.PatchSchedule).order_by(scheduling.PatchSchedule.id)):
        p = row.policy
        if row.id == exclude or not p['enabled']:
            continue
        shared = targets if p['all_hosts'] else targets.intersection(p['host_ids'])
        if shared and any(a < t+p['window_minutes']*60 and t < b
                          for t in scheduling.occurrences(p, now-DAY, end+DAY) for a,b in intervals):
            warnings.append(f"Overlaps {p['name']} on {len(shared)} server(s).")
    try:
        rows = freezes.effective(s, now)
    except ValueError:
        rows = []
        warnings.append('Invalid freeze or holiday policy blocks dispatch.')
    for freeze in rows:
        shared = targets if freezes.fleet_wide(freeze) else targets.intersection(freeze['server_ids'])
        if shared and any(a < freeze['end'] and freeze['start'] < b for a,b in intervals):
            warnings.append(f"Change freeze on {len(shared)} server(s): {freeze['reason']}")
    windows=scheduling.window_settings(s,targets)
    closed=sum(bool(intervals) and all(install_times.next_window(w,a,b) is None for a,b in intervals)
               for w in windows.values() if w)
    if closed:
        warnings.append(f'{closed} server(s) have no regular start inside their maintenance windows.')
    busy = set(s.scalars(select(Job.host_id).where(scheduling.patch_blocker(s, now)).distinct()))
    if targets & busy:
        warnings.append(f'{len(targets & busy)} server(s) currently have competing work or recovery holds.')
    return {'warnings':warnings, 'occurrences':len(starts), 'servers':len(targets)}


def totals(s, now, ids=None):
    query = select(Package.host_id,
        func.sum(case(((Package.priority=='critical') & (Package.available_since>0) &
                       (Package.available_since < now-DAY), 1), else_=0)),
        func.sum(case(((Package.priority=='high') & (Package.available_since>0) &
                       (Package.available_since < now-7*DAY), 1), else_=0)),
        func.sum(case(((Package.available_since<=0) | (Package.available_since>now), 1), else_=0))
    ).join(Host,Host.id==Package.host_id).where(Host.enabled.is_(True), Host.deleted_at==0,
        Package.candidate!='',Package.priority.in_(('critical','high')))
    if ids is not None:
        query=query.where(Package.host_id.in_(ids))
    return {host:(int(c),int(h),int(u)) for host,c,h,u in s.execute(query.group_by(Package.host_id))}


def history(s):
    row=s.get(Setting,HISTORY)
    return row.value if row else {}


def sample(now, duration):
    """Leader-only. Persist one daily compliance point plus the latest scheduler timing."""
    with Session() as s:
        prior=history(s)
        trend=prior.get('trend',[])
        if not trend or now-trend[-1]['at']>=3600:
            from .fleet_queries import compliance_summary
            compliance=compliance_summary(s,now)
            counts=totals(s,now)
            point={'at':now,'servers':{row['key']:row['servers'] for row in compliance['groups']},
                   'total':compliance['denominator']['servers'],'critical':sum(v[0] for v in counts.values()),
                   'high':sum(v[1] for v in counts.values()),'unknown':sum(v[2] for v in counts.values())}
            trend=([p for p in trend if p['at']//DAY < now//DAY]+[point])[-30:]
        s.merge(Setting(key=HISTORY,value={'trend':trend,'at':now,'scheduler_ms':round(duration*1000,2)}))
        s.commit()


def record_patch(host_id, seconds, result, protected_snapshot):
    """Capture only timing and verification flags after the operation commits."""
    with Session() as s:
        now=time.time()
        key=TIMING+host_id
        row=s.get(Setting,key)
        values=dict(row.value) if row else {}
        if result.get('outcome')=='rolled_back':
            if result.get('original_state_verified') is True:
                values['verified']=now
        else:
            values['durations']=(values.get('durations',[])+[round(seconds,2)])[-20:]
        if protected_snapshot:
            values['snapshot']=now
        s.merge(Setting(key=key,value=values))
        s.commit()


def minutes_left(windows, now):
    if not windows:return None
    import datetime
    date=datetime.datetime.fromtimestamp(now,datetime.timezone.utc)
    minute=date.hour*60+date.minute+date.second/60
    return max((w['end']-minute for w in windows if date.weekday() in w['days']
                and w['start']<=minute<w['end']),default=0)


def dashboard(s, offset=0, now=None):
    now=time.time() if now is None else now
    start=time.perf_counter()
    s.scalar(select(1))
    latency=round((time.perf_counter()-start)*1000,2)
    hosts=list(s.scalars(select(Host).options(load_only(Host.id,Host.name,Host.last_seen,
        Host.state,Host.fingerprint,Host.integrity,Host.repo_error,Host.last_repo))
        .where(Host.enabled.is_(True),Host.deleted_at==0).order_by(Host.name,Host.id).offset(offset).limit(51)))
    ids=[h.id for h in hosts[:50]]
    windows=scheduling.window_settings(s,ids)
    holds=operations.quarantined_hosts(s,ids)
    policies=operations.recovery_policies(s,ids)
    enabled=[p.policy for p in s.scalars(select(scheduling.PatchSchedule)) if p.policy['enabled']]
    jobs={}
    for owner,action in s.execute(select(Job.host_id,Job.action).where(Job.host_id.in_(ids),
            scheduling.patch_blocker(s,now)).distinct()):
        jobs.setdefault(owner,[]).append(action)
    timings={r.key:r.value for r in s.scalars(select(Setting).where(Setting.key.in_(
        [prefix+i for i in ids for prefix in (TIMING,'rollback-check:')])))}
    counts=totals(s,now,ids)
    freeze_cache={'*freeze':freezes.in_force(s,now)}
    receipt=s.get(Setting,'recovery-receipts')
    drills=recovery_readiness.readiness(receipt.value.get('items',[]) if receipt else [],now)
    cfg=config(s)
    rows=[]
    inventory_ids=set(s.scalars(select(Host.id).where(Host.id.in_(ids),func.json_length(Host.inventory)>0))) if s.bind.dialect.name=='mysql' else set(
        s.scalars(select(Host.id).where(Host.id.in_(ids),func.json(Host.inventory)!='{}')))
    for h in hosts[:50]:
        blockers=[]
        if not h.fingerprint: blockers.append('Enrollment incomplete')
        if h.state!='online' or now-h.last_seen>120: blockers.append('Offline or stale telemetry')
        if h.id not in inventory_ids: blockers.append('Inventory missing')
        if h.integrity: blockers.append('Integrity findings')
        if h.repo_error or not h.last_repo or now-h.last_repo>cfg['repo_minutes']*120:
            blockers.append('Repository refresh required')
        if h.id in holds: blockers.append('Operation or response hold')
        if jobs.get(h.id): blockers.append('Work pending: '+', '.join(sorted(jobs[h.id])))
        if freeze_reviews.dispatch(s,h.id,'patch',now,freeze_cache)[0]: blockers.append('Change freeze or invalid freeze settings')
        left=minutes_left(windows[h.id],now)
        if left==0: blockers.append('Outside regular maintenance window')
        matched=[p for p in enabled if p['all_hosts'] or h.id in p['host_ids']]
        if not matched: blockers.append('No enabled schedule')
        elif not any(p['recovery']==policies[h.id] for p in matched):
            blockers.append('Recovery policy mismatch')
        t=timings.get(TIMING+h.id,{})
        durations=t.get('durations',[])
        estimate=statistics.median(durations) if durations else None
        check=timings.get('rollback-check:'+h.id,{})
        evidence={'Rollback enabled':policies[h.id]['rollback'],
                  'Adapter confirmed within 30 days':check.get('adapter') is True and 0<=now-check['at']<=30*DAY,
                  'Snapshot taken within 30 days':0<=now-t.get('snapshot',-31*DAY)<=30*DAY,
                  'Verified rollback within 30 days':0<=now-t.get('verified',-31*DAY)<=30*DAY}
        c,high,unknown=counts.get(h.id,(0,0,0))
        rows.append(dict(id=h.id,name=h.name,blockers=blockers,critical=c,high=high,unknown=unknown,
            recovery_score=25*sum(evidence.values()),evidence=evidence,seconds=estimate,
            samples=len(durations),minutes_left=left,overrun=left is not None and left>0 and
            estimate is not None and estimate>left*60))
    queued,oldest=s.execute(select(func.count(),func.min(Job.created)).where(Job.state=='queued')).one()
    completed=s.scalar(select(func.count()).select_from(Audit).where(Audit.action.like('complete %'),Audit.created>=now-3600))
    return dict(rows=rows,offset=offset,more=len(hosts)>50,queued=queued,oldest_seconds=max(0,now-oldest) if oldest is not None else 0,
                completions=completed,db_ms=latency,drill_ready=drills['ready'],**history(s))
