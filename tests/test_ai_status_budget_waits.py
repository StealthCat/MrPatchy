"""AI worker status names investigations waiting on the daily spend cap (#2771)."""
import time

import pytest

from app import ai_retry, ai_runs
from app.db import Behavior, Host, Session, Setting
from app.security import seal

AMOUNTS = (' This investigation\'s call needs a conservative reservation of $0.20, more than the $0.10 that '
           'remained of the shared daily AI spend cap of $1.00 (UTC day) when it was admitted.')
TRANSIENT = 'Transient or interrupted investigations are waiting for retry eligibility. Configuration failures require review.'


def seed(now, retries, *, paused=(), inactive=()):
    with Session() as s:
        s.merge(Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture',
                                             'ai_control_mode': 'unthrottled'}))
        s.merge(Setting(key='openai_key', value={'encrypted': seal('private-key')}))
        s.merge(Setting(key='worker:heartbeat', value={'seen': now}))
        for host_id in ('host', 'paused', 'inactive'):
            s.add(Host(id=host_id, name=host_id, address='192.0.2.1', fingerprint='', enabled=host_id != 'inactive'))
        for host_id in paused:
            s.add(Setting(key='server-ai:' + host_id, value={'paused': True}))
        s.flush()
        signature = ai_retry.configuration(s)
        for index, (host_id, state, next_at, reason) in enumerate(retries):
            s.add(Behavior(id=f'b{index}', host_id=host_id, first_seen=now - 100 - index, attempted=0, evidence={}))
            s.add(ai_retry.TriageRetry(subject=f'b{index}', configuration=signature, attempts=1, state=state,
                                       next_at=next_at, reason=reason))
        s.commit()
    with Session() as s:
        return ai_runs.status(s)


def test_budget_waits_are_counted_and_explained(admin):
    now = time.time()
    status = seed(now, [
        ('host', 'deferred', now + 600, ai_retry.BUDGET_WAIT_REASON),
        ('host', 'deferred', now + 600, ai_retry.BUDGET_WAIT_REASON + AMOUNTS),
        ('host', 'deferred', now + 600, ai_retry.FOLLOW_UP_BUDGET_WAIT_REASON),
        ('paused', 'deferred', now + 600, ai_retry.BUDGET_WAIT_REASON),
    ], paused=('paused',))
    assert status['budget_deferred'] == 3
    assert status['reason'] == 'backoff' and status['ready'] == 0
    assert status['retry_at'] == pytest.approx(now + 600, abs=0.001, rel=0)
    assert status['message'] == (
        '3 investigation(s) are waiting for the daily AI spend cap to reset or for headroom to be released; '
        'no provider request was sent for them. Configuration failures require review.')


def test_mixed_timed_waits_mention_other_retries(admin):
    now = time.time()
    status = seed(now, [
        ('host', 'deferred', now + 600, ai_retry.BUDGET_WAIT_REASON),
        ('host', 'deferred', now + 60, 'Transient failure; queued until retry eligibility. Existing hourly and AI policy limits still apply.'),
        ('host', 'deferred', now + 90, ai_retry.RATE_WAIT_REASON),
    ])
    assert status['budget_deferred'] == 1
    assert status['retry_at'] == pytest.approx(now + 60, abs=0.001, rel=0)
    assert status['message'].startswith('1 investigation(s) are waiting for the daily AI spend cap')
    assert 'Other investigations are waiting for transient-failure, rate or interrupted-attempt retry eligibility.' in status['message']


@pytest.mark.parametrize('retries', [
    [('host', 'deferred', 600, 'Transient failure; queued until retry eligibility. Existing hourly and AI policy limits still apply.')],
    [('host', 'deferred', 600, ai_retry.RATE_WAIT_REASON)],
    # Due, paused-host, wildcard-lookalike and blocked rows are not current daily-cap waits.
    [('host', 'deferred', 600, 'Waiting for the daily AI spend cap%'),
     ('paused', 'deferred', 600, ai_retry.BUDGET_WAIT_REASON),
     ('host', 'blocked', 0, ai_retry.BUDGET_WAIT_REASON)],
])
def test_other_waits_keep_existing_message(admin, retries):
    now = time.time()
    status = seed(now, [(host, state, now + delay if delay else 0, reason) for host, state, delay, reason in retries],
                  paused=('paused',))
    assert status['budget_deferred'] == 0
    assert status['reason'] == 'backoff' and status['message'] == TRANSIENT


def test_due_budget_wait_is_ready_not_counted(admin):
    now = time.time()
    status = seed(now, [('host', 'deferred', now - 1, ai_retry.BUDGET_WAIT_REASON)])
    assert status['budget_deferred'] == 0 and status['ready'] == 1 and status['reason'] == 'ready'


def test_api_exposes_budget_deferred(admin):
    now = time.time()
    seed(now, [('host', 'deferred', now + 600, ai_retry.BUDGET_WAIT_REASON)])
    body = admin.get('/api/investigation-status').json()
    assert body['budget_deferred'] == 1 and body['message'].startswith('1 investigation(s) are waiting')
