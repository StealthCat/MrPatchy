"""A lease check reads its claim and subject together, and its settings together (#2164).

``Lease.validate`` runs before every provider/SSH call, on each renewal and in
every lease mutation. It must keep every existing rejection while reading the
claim, subject and server lifecycle in one statement, and the configuration,
credential and worker record in one settings statement.
"""
import threading
import time

import pytest
from sqlalchemy import event

from app import ai_claims, worker_registry
from app.db import Behavior, Host, Session, Setting, engine
from app.security import seal


@pytest.fixture
def seeded(admin):
    with Session() as s:
        s.add_all([
            Host(id='validate-host', name='Fixture', address='192.0.2.1', fingerprint=''),
            Behavior(id='validate-subject', host_id='validate-host',
                     evidence={'executable': '/srv/fixture', 'padding': 'x' * 4096}),
            Setting(key='config', value={'ai_enabled': True, 'ai_model': 'fixture'}),
            Setting(key='openai_key', value={'encrypted': seal('fixture-key')}),
        ])
        s.commit()


def selects(action, rejected=False):
    """SELECTs this thread issues; a worker heartbeat thread is ignored."""
    me, statements = threading.get_ident(), []

    def capture(conn, cursor, statement, parameters, context, executemany):
        if threading.get_ident() == me and statement.lstrip().upper().startswith('SELECT'):
            statements.append(' '.join(statement.split()))

    event.listen(engine, 'before_cursor_execute', capture)
    try:
        if rejected:
            with pytest.raises(ai_claims.Lost):
                action()
        else:
            action()
    finally:
        event.remove(engine, 'before_cursor_execute', capture)
    return statements


def test_live_lease_check_issues_one_claim_read_and_one_settings_read(seeded):
    lease = ai_claims.acquire()
    assert lease is not None
    statements = selects(lease.check)
    assert len(statements) == 2
    claim_read, settings_read = statements
    assert claim_read.startswith('SELECT ai_triage_claims.')
    assert 'behaviors.evidence' in claim_read
    assert 'hosts.enabled, hosts.deleted_at' in claim_read
    assert 'hosts.inventory' not in claim_read and 'hosts.telemetry' not in claim_read
    assert 'FROM settings' in settings_read
    with lease:
        pass


def test_registered_worker_lease_check_adds_no_statement(seeded):
    with worker_registry.Registration() as node:
        owner = (node.id, node.boot)
        lease = ai_claims.acquire(owner)
        assert lease is not None
        statements = selects(lease.check)
        assert len(statements) == 2
        assert 'FROM settings' in statements[1]
        # Renewal takes the same two reads under the claim lock.
        assert len([sql for sql in selects(lease.renew) if 'ai_triage_claims' in sql or 'FROM settings' in sql]) == 2
        with lease:
            pass


@pytest.mark.parametrize('state', ['expired', 'replaced'])
def test_fenced_claim_loads_no_behavior_evidence_or_host(seeded, state):
    lease = ai_claims.acquire()
    with Session() as s:
        claim = s.get(ai_claims.Claim, lease.subject)
        if state == 'expired':
            claim.expires = 0
        else:
            claim.token = 'replacement'
        s.commit()
    statements = selects(lease.check, rejected=True)
    assert len(statements) == 1 and statements[0].startswith('SELECT ai_triage_claims.')
    # The behavior and host join only matches a live claim with this token.
    with Session() as s:
        result = s.execute(ai_claims._lease_read(lease, time.time())).one()
    assert result.Behavior is None and result.managed_host_id is None
    assert result.enabled is None and result.deleted_at is None
    assert lease.lost.is_set()


@pytest.mark.parametrize('change', ['boot', 'heartbeat', 'missing'])
def test_registered_worker_changes_still_fence_the_lease(seeded, change):
    with worker_registry.Registration() as node:
        lease = ai_claims.acquire((node.id, node.boot))
        assert lease is not None
        with Session() as s:
            record = s.get(Setting, worker_registry.record_key(node.id))
            if change == 'boot':
                record.value = {**record.value, 'boot_id': 'f' * 32}
            elif change == 'heartbeat':
                record.value = {**record.value, 'heartbeat': 0}
            else:
                s.delete(record)
            s.commit()
        selects(lease.check, rejected=True)
        assert lease.lost.is_set()


def test_draining_worker_keeps_its_existing_lease(seeded):
    with worker_registry.Registration() as node:
        lease = ai_claims.acquire((node.id, node.boot))
        assert lease is not None
        worker_registry.request_control(node.id, node.boot, 0, 'drain', 'Planned fixture maintenance', 'admin')
        assert len(selects(lease.check)) == 2
        with lease:
            pass
