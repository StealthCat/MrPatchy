"""Latest patch outcome per server, for the server page and the dashboard (#3283).

A refused or failed patch attempt is recorded on its job and, for schedules, on
the run row. Only Patch schedules read those, so a server could stop receiving
updates (for example because logrotate.service is failed and the recovery
policy needs clean service health) while its own page showed nothing.

Read-only: this module reports recorded outcomes. It starts, retries and
approves nothing.
"""
import re

from sqlalchemy import case, func, select

from .db import Host, Job
from .scheduling import PatchRun, PatchSchedule

# Outcomes that mean the server did not get its updates. A cancelled attempt is
# neither: it reflects a changed schedule or a disabled server, not the host.
JOB_ATTENTION = ('failed', 'recovery_required', 'interrupted', 'blocked')
JOB_FINISHED = JOB_ATTENTION + ('complete',)
RUN_ATTENTION = ('failed', 'blocked', 'skipped', 'interrupted', 'recovery_required')
RUN_FINISHED = RUN_ATTENTION + ('complete', 'no_updates')
LIMIT = 200
DETAIL = 1000
UNIT = re.compile(r'(?<![A-Za-z0-9_.:@\\-])[A-Za-z0-9_:@\\-][A-Za-z0-9_.:@\\-]{0,254}'
                  r'\.(?:service|socket|target|mount|automount|swap|timer|path|slice|scope)(?![A-Za-z0-9_-]|\.[A-Za-z0-9])')
LABELS = {
    'failed': 'Patching failed',
    'blocked': 'Patching blocked',
    'skipped': 'Patch window missed',
    'interrupted': 'Patching interrupted',
    'recovery_required': 'Patch recovery needed',
}
SUMMARIES = {
    'failed': 'The last patch attempt failed.',
    'blocked': 'Patching is blocked until the recorded condition is resolved.',
    'skipped': 'The last scheduled patch window passed without patching this server.',
    'interrupted': 'The last patch attempt was interrupted. Its outcome is unverified.',
    'recovery_required': 'The last patch attempt needs recovery review before patching can continue.',
}


def units(detail):
    """Unit names quoted in a recorded reason, in order, without duplicates."""
    return list(dict.fromkeys(match.group(0) for match in UNIT.finditer(detail or '')))[:20]


def summary(state, detail):
    """One plain sentence for the recorded outcome. Never asserts more than the record does."""
    named = units(detail)
    text = ', '.join(named[:5]) + (' and %d more' % (len(named) - 5) if len(named) > 5 else '')
    plural = len(named) != 1
    if named and detail.startswith('Pre-patch health failed'):
        return 'Patching did not run: %s %s in a failed state. No package changes were attempted.' % (
            text, 'are' if plural else 'is')
    if named and detail.startswith('Post-patch service health regressed'):
        return 'Updates were installed, then service health regressed. Units named: %s.' % text
    if detail.startswith('Pre-patch health failed: collector is inactive'):
        return 'Patching did not run: the collector on this server is inactive. No package changes were attempted.'
    return SUMMARIES[state]


def tail(column):
    """Last DETAIL characters, with a positive offset that works on SQLite and MySQL."""
    start = case((func.char_length(column) > DETAIL, func.char_length(column) - (DETAIL - 1)), else_=1)
    return func.substr(column, start, DETAIL)


REASON = 400


def recorded(head, tail):
    """``(reason, detail)`` for one job output.

    The worker writes the reason on the first line and any receipt after it, so the summary and
    unit names come from that line. A longer output keeps it and then its end, within DETAIL.
    """
    head, tail = head or '', tail or ''
    reason = head.split('\n', 1)[0]
    if len(head) < DETAIL or head == tail:
        return reason, head
    return reason, reason[:REASON] + '\n\u2026\n' + tail[-(DETAIL - len(reason[:REASON]) - 3):]


def latest_jobs(s, scope):
    newest = (select(Job.host_id, func.max(Job.created).label('created'))
              .where(Job.action == 'patch', Job.state.in_(JOB_FINISHED), Job.host_id.in_(scope))
              .group_by(Job.host_id).subquery())
    rows = s.execute(select(Job.host_id, Job.id, Job.state, Job.created)
                     .join(newest, (newest.c.host_id == Job.host_id) & (newest.c.created == Job.created))
                     .where(Job.action == 'patch', Job.state.in_(JOB_FINISHED)).order_by(Job.id))
    return {host_id: {'job_id': job_id, 'run_id': '', 'state': state, 'at': created}
            for host_id, job_id, state, created in rows}


def latest_runs(s, scope):
    newest = (select(PatchRun.host_id, func.max(PatchRun.due).label('due'))
              .where(PatchRun.state.in_(RUN_FINISHED), PatchRun.host_id.in_(scope))
              .group_by(PatchRun.host_id).subquery())
    rows = s.execute(select(PatchRun.host_id, PatchRun.id, PatchRun.state, PatchRun.due, PatchRun.job_id, PatchRun.schedule_id)
                     .join(newest, (newest.c.host_id == PatchRun.host_id) & (newest.c.due == PatchRun.due))
                     .where(PatchRun.state.in_(RUN_FINISHED)).order_by(PatchRun.id))
    return {host_id: {'job_id': job_id, 'run_id': run_id, 'state': state, 'at': due, 'schedule_id': schedule_id}
            for host_id, run_id, state, due, job_id, schedule_id in rows}


def current(s, scope, limit=LIMIT, *, offset=0):
    """Servers in ``scope`` (a select of host ids) whose newest finished patch outcome needs attention."""
    jobs, runs = latest_jobs(s, scope), latest_runs(s, scope)
    chosen = {}
    for host_id in set(jobs) | set(runs):
        job, run = jobs.get(host_id), runs.get(host_id)
        # The job is the execution record; a run decides only when it is newer or never reached a job.
        entry = job if job and (not run or job['at'] >= run['at'] or run['job_id'] == job['job_id']) else run
        attention = JOB_ATTENTION if entry is job else RUN_ATTENTION
        if entry['state'] in attention:
            chosen[host_id] = entry
    if not chosen:
        return {'items': [], 'total': 0, 'more': 0}
    names = dict(s.execute(select(Host.id, Host.name).where(Host.id.in_(list(chosen)))).all())
    ordered = sorted(chosen, key=lambda host_id: (-chosen[host_id]['at'], names.get(host_id, ''), host_id))
    shown = ordered[offset:offset + limit]
    job_ids = [chosen[h]['job_id'] for h in shown if not chosen[h]['run_id']]
    run_ids = [chosen[h]['run_id'] for h in shown if chosen[h]['run_id']]
    outputs = {job_id: recorded(head, end) for job_id, head, end in s.execute(select(Job.id, func.substr(Job.output, 1, DETAIL), tail(Job.output)).where(Job.id.in_(job_ids)))} if job_ids else {}
    details = dict(s.execute(select(PatchRun.id, PatchRun.detail).where(PatchRun.id.in_(run_ids))).all()) if run_ids else {}
    # Which schedule queued a failing job, so the notice can name it.
    owners = dict(s.execute(select(PatchRun.job_id, PatchRun.schedule_id).where(PatchRun.job_id.in_(job_ids))).all()) if job_ids else {}
    schedule_ids = {chosen[h].get('schedule_id') or owners.get(chosen[h]['job_id'], '') for h in shown} - {''}
    schedules = {}
    if schedule_ids:
        for schedule_id, policy in s.execute(select(PatchSchedule.id, PatchSchedule.policy).where(PatchSchedule.id.in_(schedule_ids))):
            schedules[schedule_id] = str(policy.get('name', ''))[:120] if isinstance(policy, dict) else ''
    items = []
    for host_id in shown:
        entry = chosen[host_id]
        reason, detail = ((details.get(entry['run_id']) or '',)*2 if entry['run_id'] else outputs.get(entry['job_id'])) or ('', '')
        schedule_id = entry.get('schedule_id') or owners.get(entry['job_id'], '')
        items.append({
            'host_id': host_id, 'name': names.get(host_id, ''), 'state': entry['state'], 'label': LABELS[entry['state']],
            'at': entry['at'], 'source': 'schedule' if schedule_id else 'manual',
            'schedule_id': schedule_id, 'schedule_name': schedules.get(schedule_id, ''),
            'job_id': entry['job_id'], 'summary': summary(entry['state'], reason),
            'detail': detail or 'No reason was recorded for this attempt.', 'units': units(reason)})
    return {'items': items, 'total': len(ordered), 'more': max(0, len(ordered) - offset - len(shown))}
