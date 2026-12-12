"""#2162: admission loads triage retry state with the subject, not in a separate read.

``ai_claims._admit`` already reads the candidate and its server lifecycle under the
host queue gate. The retry row it writes on every claim is loaded by that same
statement, so a successful claim issues no standalone ``ai_triage_retries`` read.
"""
from decimal import Decimal

import pytest
from sqlalchemy import event

from app import ai_claims, ai_retry
from app.db import Behavior, Host, Session, Setting, engine
from app.security import seal

SUBJECT = 'retry-read-subject'
HOST = 'retry-read-host'


def seed(mode='rate', cap=10.0, evidence=None):
    with Session() as s:
        s.add_all([
            Host(id=HOST, name='Fixture', address='192.0.2.1', fingerprint=''),
            Behavior(id=SUBJECT, host_id=HOST, evidence=evidence or {
                'executable': '/srv/fixture', 'sha256': 'a' * 64, 'uid': '1000', 'identity_verified': True}),
            Setting(key='config', value={'ai_enabled': True, 'ai_model': 'gpt-6-luna',
                                         'ai_control_mode': mode, 'ai_daily_cap_usd': cap,
                                         'ai_budget_timezone': 'UTC'}),
            Setting(key='openai_key', value={'encrypted': seal('fixture-key')}),
        ])
        s.commit()


def counted_acquire():
    standalone = []
    admission = []

    def capture(_conn, _cursor, statement, *_args):
        sql = ' '.join(statement.lower().split())
        if sql.startswith('select ai_triage_retries.'):
            standalone.append(sql)
        elif sql.startswith('select behaviors.') and 'left outer join ai_triage_retries' in sql:
            admission.append(sql)

    event.listen(engine, 'before_cursor_execute', capture)
    try:
        lease = ai_claims.acquire()
    finally:
        event.remove(engine, 'before_cursor_execute', capture)
    return lease, standalone, admission


def interrupted_row(configuration, attempts):
    with Session() as s:
        s.add(ai_retry.TriageRetry(subject=SUBJECT, configuration=configuration, attempts=attempts,
                                   state='interrupted', next_at=0, provider_until=0, reason='earlier'))
        s.commit()


@pytest.mark.parametrize('existing', ('none', 'same_configuration', 'changed_configuration'))
def test_claim_writes_retry_state_without_a_separate_retry_read(admin, existing):
    seed()
    with Session() as s:
        signature = ai_retry.configuration(s)
    if existing == 'same_configuration':
        interrupted_row(signature, 2)
    elif existing == 'changed_configuration':
        interrupted_row('older-signature', 4)

    lease, standalone, admission = counted_acquire()

    assert lease is not None and lease.subject == SUBJECT
    with lease:
        assert standalone == []
        assert len(admission) == 1
        with Session() as s:
            retry = s.get(ai_retry.TriageRetry, SUBJECT)
            assert retry.configuration == signature
            assert retry.attempts == (3 if existing == 'same_configuration' else 1)
            assert retry.state == 'interrupted'
            assert retry.provider_until == 0
            assert retry.next_at == pytest.approx(s.get(Behavior, SUBJECT).attempted + 3600)
            assert retry.reason == 'Interrupted attempt; waiting for the one-hour recovery interval.'


@pytest.mark.parametrize('existing', (False, True))
def test_over_cap_block_uses_the_admission_read(admin, existing):
    # A one-hundredth-of-a-cent cap is smaller than any conservative reservation.
    seed(mode='daily_cap', cap=0.0001)
    with Session() as s:
        signature = ai_retry.configuration(s)
    if existing:
        interrupted_row(signature, 2)

    lease, standalone, admission = counted_acquire()

    assert lease is None
    assert standalone == []
    assert len(admission) == 1
    with Session() as s:
        retry = s.get(ai_retry.TriageRetry, SUBJECT)
        assert retry.state == 'blocked' and retry.next_at == 0
        assert retry.configuration == signature
        assert retry.attempts == (2 if existing else 0)
        assert retry.reason.startswith(f'The daily spend cap (${Decimal("0.0001"):.4f})')
        assert s.get(ai_claims.Claim, SUBJECT) is None


def test_retry_helpers_still_read_the_row_when_none_is_supplied(admin):
    seed()
    with Session() as s:
        signature = ai_retry.configuration(s)
    interrupted_row(signature, 2)
    with Session() as s:
        row = s.get(Behavior, SUBJECT)
        retry = ai_retry.begin(s, row, signature, 100.0)
        assert retry.attempts == 3 and retry.next_at == 3700.0
        s.commit()
    with Session() as s:
        row = s.get(Behavior, SUBJECT)
        retry = ai_retry.over_cap(s, row, signature, Decimal('2'), Decimal('1'))
        assert retry.state == 'blocked' and retry.attempts == 3
