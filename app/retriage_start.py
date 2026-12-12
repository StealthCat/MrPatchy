"""Report whether newly queued Re-triage work can start now (#2785).

Re-triage only queues work. Pause, the shared start gates and per-server pause
still decide when a provider call starts. This module reads those after the
queue commit and describes them; it never refuses, rolls back or admits work.
"""
import logging

from . import ai_control_status, ai_policy
from .db import Host, Session

log = logging.getLogger(__name__)

UNREADABLE = ('The current AI start state could not be read; the request stays queued and starts '
              'when AI pause, the shared start gates and server pause allow.')


def _paused(session, host_ids):
    if not host_ids:
        return 0
    query = ai_policy.paused_ids().where(Host.id.in_(sorted(host_ids)))
    return len(set(session.scalars(query)))


def read(host_ids):
    """Return the start state for work on ``host_ids``, or ``None`` if it cannot be read."""
    try:
        with Session() as session:
            snapshot = ai_control_status.snapshot(session)
            paused = _paused(session, set(host_ids))
    except Exception:
        log.exception('Re-triage start state could not be read')
        return None
    return {
        'can_start_now': snapshot['can_start_now'] and not paused,
        'next_start_at': snapshot['next_start_at'],
        'blockers': [{key: item[key] for key in ('code', 'message', 'next_at', 'recheck_at')}
                     for item in snapshot['blockers']],
        'paused_servers': paused,
        'servers': len(set(host_ids)),
        'generated_at': snapshot['generated_at'],
    }


def explain(start):
    """Return the sentences to append to a queue confirmation, or ''."""
    if start is None:
        return ' ' + UNREADABLE
    parts = []
    if start['blockers']:
        reasons = ' '.join(item['message'].rstrip('.') + '.' for item in start['blockers'])
        parts.append('Provider calls cannot start now: ' + reasons)
    if start['paused_servers']:
        count = start['paused_servers']
        parts.append(f"AI is paused on {count} of the {start['servers']} selected server(s); "
                     'their queued work waits until an administrator resumes AI there.')
    return ''.join(' ' + part for part in parts)
