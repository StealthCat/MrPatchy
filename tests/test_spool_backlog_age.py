"""Agent-clock backlog age is evidence, never a guess from controller time (#1938)."""
from types import SimpleNamespace

import pytest

from app import agent_spool_health as health
from app.db import Host, Session

NOW = 1_800_000_000


def host(pending=2, oldest=900, reported=1000, collected=NOW, **fields):
    spool = {'pending': pending, 'queued_bytes': 100, 'capacity_bytes': 1000,
             'oldest_observed': oldest, 'reported_at': reported}
    spool.update(fields)
    return SimpleNamespace(id='h', name='fixture', enabled=True, deleted_at=0,
                           telemetry={'collected': collected, 'spool': spool})


def test_age_uses_agent_clock_despite_controller_clock_skew():
    item = health.health(host(), NOW)
    assert item['oldest_age_seconds'] == 100
    assert item['oldest_age_status'] == 'available'
    assert 'oldest_observation_age' not in item['unavailable_metrics']


@pytest.mark.parametrize('oldest,reported', [
    (1001, 1000), (-1, 1000), (True, 1000), ('900', 1000),
    (float('nan'), 1000), (float('inf'), 1000), (900, float('inf')),
    (900, True), (900, 10**400), (None, 1000)])
def test_invalid_or_future_age_never_appears_healthy(oldest, reported):
    item = health.health(host(oldest=oldest, reported=reported), NOW)
    assert item['oldest_age_seconds'] is None
    assert item['oldest_age_status'] == 'unavailable' and item['oldest_age_reason']
    assert 'oldest_observation_age' in item['unavailable_metrics']


def test_empty_is_explicit_but_legacy_empty_is_not_zero():
    item = health.health(host(pending=0, oldest=None), NOW)
    assert item['oldest_age_status'] == 'empty' and item['oldest_age_seconds'] is None
    legacy = host(pending=0)
    legacy.telemetry['spool'].pop('reported_at')
    legacy.telemetry['spool'].pop('oldest_observed')
    item = health.health(legacy, NOW)
    assert item['oldest_age_status'] == 'unavailable' and item['oldest_age_seconds'] is None
    assert health.health(host(pending=0, oldest=900), NOW)['oldest_age_status'] == 'unavailable'


def test_stale_report_does_not_assert_a_current_age():
    item = health.health(host(collected=NOW-3600), NOW)
    assert item['status'] == 'stale'
    assert item['oldest_age_status'] == 'stale' and item['oldest_age_seconds'] is None


def test_fleet_maximum_excludes_stale_disabled_and_unknown_with_coverage():
    rows = [host(), host(oldest=200), host(pending=0, oldest=None), host(collected=NOW-3600), host(reported=None)]
    disabled = host(oldest=1); disabled.enabled = False; rows.append(disabled)
    result = health.fleet(rows, NOW)
    assert result['oldest_age_seconds'] == 800
    assert result['oldest_age_coverage'] == {'available': 2, 'empty': 1, 'stale': 1, 'unavailable': 1}
    assert result['counts']['total'] == 5


def test_api_uses_saved_small_report_and_fleet_projection(admin):
    from sqlalchemy import event
    from app.db import engine
    from app.identity import User
    import re
    import time
    with Session() as s:
        for n, oldest in enumerate((900, 200)):
            h = host(oldest=oldest, collected=time.time())
            s.add(Host(id='age'+str(n), name='age', address='192.0.2.1', fingerprint='fixture',
                       telemetry=h.telemetry, inventory={'unused': 'x'*100_000}, baseline={'unused':'private'}))
        s.get(User, 'admin').role = 'viewer'
        s.commit()
    item = admin.get('/api/hosts/age0/spool-health').json()
    assert item['oldest_age_seconds'] == 100
    statements = []
    def capture(conn, cursor, statement, *args): statements.append(statement)
    event.listen(engine, 'before_cursor_execute', capture)
    try: result = admin.get('/api/spool-health').json()
    finally: event.remove(engine, 'before_cursor_execute', capture)
    assert result['oldest_age_seconds'] == 800
    queries = [q for q in statements if 'FROM hosts' in q and 'hosts.telemetry' in q]
    assert len(queries) == 1
    assert set(re.findall(r'hosts\.(\w+)', queries[0].split(' FROM ')[0])) == {'id','name','enabled','deleted_at','telemetry'}
    assert 'private' not in str(result) and 'oldest_observed' not in str(result)


def test_complete_fleet_age_coverage_is_not_marked_unimplemented():
    result = health.fleet([host(), host(pending=0, oldest=None)], NOW)
    assert result['oldest_age_seconds'] == 100
    assert 'oldest_observation_age' not in result['unavailable_metrics']


def test_agent_reports_whole_queue_oldest_time_and_empty_after_ack(tmp_path, monkeypatch):
    from target import agent
    monkeypatch.setattr(agent, 'ROOT', tmp_path)
    monkeypatch.setattr(agent, 'SPOOL_READY', set())
    monkeypatch.setattr(agent.time, 'time', lambda: NOW)
    for n in range(10):
        agent.spool([], NOW - n * 100)
    report = agent.pending_events()
    assert report['spool']['reported_at'] == NOW
    assert report['spool']['oldest_observed'] == NOW - 900
    assert len(report['events']) == 8 and report['spool']['pending'] == 10
    agent.acknowledge([row['id'] for row in report['events']])
    report = agent.pending_events()
    assert report['spool']['oldest_observed'] == NOW - 900
    agent.acknowledge([row['id'] for row in report['events']])
    report = agent.pending_events()
    assert report['events'] == [] and report['spool']['oldest_observed'] is None
    assert report['spool']['reported_at'] == NOW


def test_agent_age_and_counters_share_read_snapshot_during_ack(tmp_path, monkeypatch):
    from contextlib import contextmanager
    from target import agent
    monkeypatch.setattr(agent, 'ROOT', tmp_path)
    monkeypatch.setattr(agent, 'SPOOL_READY', set())
    monkeypatch.setattr(agent.time, 'time', lambda: NOW)
    agent.spool([], NOW-100); agent.spool([], NOW-10)
    ids = [row['id'] for row in agent.pending_events()['events']]
    real, raced = agent.spool_db, False
    class Racing:
        def __init__(self, db): self.db = db
        def execute(self, sql, *args):
            nonlocal raced
            cursor = self.db.execute(sql, *args)
            if sql.startswith('SELECT id,observed') and not raced:
                raced = True
                agent.acknowledge(ids)
            return cursor
        def __getattr__(self, name): return getattr(self.db, name)
    @contextmanager
    def racing():
        with real() as db: yield Racing(db)
    monkeypatch.setattr(agent, 'spool_db', racing)
    report = agent.pending_events()
    assert [row['id'] for row in report['events']] == ids
    assert report['spool']['pending'] == 2
    assert report['spool']['oldest_observed'] == NOW-100
    assert agent.pending_events()['spool']['pending'] == 0
