"""Opt-in acceptance test for capped scoring across an actual MySQL restart."""
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import json
import os
import re
import subprocess
import threading
import time
from types import SimpleNamespace
import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from app import ai, ai_budget, ai_runs, update_scores
from app.coordination import Lock
from app.db import Host, Package, Session, engine
from tests.test_ai_daily_cap_billable_paths import (
    NOW, RESET, clock as clock, configure, ledger_rows, respond, scores, seed_scoring,
)

DATABASE_NAME = 'mrpatchy_scoring_restart'
SERVICE_LABEL = 'com.mrpatchy.acceptance'


def docker(*args):
    result = subprocess.run(
        ['docker', *args], capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == 0, f'Disposable MySQL container command failed: docker {args[0]}'
    return result.stdout


@pytest.fixture
def restart_container():
    container = os.environ.get('MRPATCHY_TEST_SCORING_RESTART_CONTAINER')
    if container is None:
        pytest.skip('Requires the dedicated MySQL restart validation service')
    assert re.fullmatch(r'[0-9a-f]{64}', container), 'Expected a complete test container ID'
    url = engine.url
    assert (url.drivername, url.host, url.database, url.username) == (
        'mysql+pymysql', '127.0.0.1', DATABASE_NAME, DATABASE_NAME,
    ), 'Expected the dedicated local MySQL test connection'
    [info] = json.loads(docker('inspect', '--type', 'container', container))
    config = info['Config']
    assert info['Id'] == container and info['State']['Running']
    assert config['Image'] == 'mysql:8.4'
    assert (config.get('Labels') or {}).get(SERVICE_LABEL) == 'scoring-restart'
    assert any(
        mount['Destination'] == '/var/lib/mysql' and mount['Type'] == 'volume' and mount['RW']
        for mount in info['Mounts']
    ), 'The restart test requires a retained MySQL data volume'
    bindings = info['NetworkSettings']['Ports']['3306/tcp'] or []
    assert any(
        binding['HostPort'] == str(url.port) and binding['HostIp'] in ('127.0.0.1', '0.0.0.0')
        for binding in bindings
    ), 'The tested connection must reach the labeled disposable container'
    return container


def wait_for_database():
    deadline = time.monotonic() + 45
    while True:
        try:
            with engine.connect() as connection:
                assert connection.scalar(text('SELECT 1')) == 1
            return
        except DBAPIError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.25)


def add_host(identifier, name, available_since):
    with Session.begin() as session:
        session.add(Host(id=identifier, name=name, address='192.0.2.12',
                         fingerprint='', state='online', inventory={'os': 'ID=debian'}))
        session.add(Package(id=f'{identifier}:{name}', host_id=identifier, name=name,
                            installed='1', candidate='2', available_since=available_since))


def test_scoring_reservations_survive_mysql_restart(restart_container, request, clock, monkeypatch):
    # The admin fixture recreates the schema. Validate the isolated target first.
    request.getfixturevalue('admin')
    configure(Decimal('10'))
    seed_scoring()
    monkeypatch.setattr(update_scores, '_MEMO', {})
    run_ids = iter([uuid.UUID(int=1), uuid.UUID(int=2), uuid.UUID(int=3)])
    monkeypatch.setattr(update_scores, 'uuid', SimpleNamespace(uuid4=lambda: next(run_ids)))
    release = threading.Event()
    entered = {name: threading.Event() for name in ('fixture', 'independent')}
    sent = []
    reply = respond(scores)

    def post(*args, **kwargs):
        [name] = [item['package'] for item in json.loads(kwargs['json']['input'])]
        sent.append(name)
        if name in entered:
            entered[name].set()
            assert release.wait(45), 'The restart fixture did not release the provider reply'
        return reply(*args, **kwargs)

    monkeypatch.setattr(ai.transport, 'post', post)
    group = update_scores.ScoringGroup()
    assert group.acquire()
    stopped = False
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            try:
                first = pool.submit(update_scores.run_one, group=group)
                assert entered['fixture'].wait(15)
                add_host('cap-independent', 'independent', NOW - 50)
                second = pool.submit(update_scores.run_one, group=group)
                assert entered['independent'].wait(15)
                transmitted = {row.id: row for row in ledger_rows()}
                assert len(transmitted) == 2
                assert all(row.status == 'sent' and row.call_id for row in transmitted.values())

                docker('stop', '--time', '10', restart_container)
                stopped = True
                with pytest.raises(DBAPIError), engine.connect() as connection:
                    connection.scalar(text('SELECT 1'))
                release.set()
                assert all(isinstance(future.exception(timeout=25), DBAPIError) for future in (first, second))
            finally:
                release.set()
    finally:
        try:
            group.release()
        except DBAPIError as error:
            # Native shutdown closes the connection that owned the scoring fence.
            assert stopped and error.connection_invalidated
        finally:
            if stopped:
                docker('start', restart_container)
                wait_for_database()

    with Session() as session:
        before_recovery = session.scalars(select(update_scores.UpdateScore)).all()
        assert len(before_recovery) == 2
        assert all((row.state, row.score) == ('running', None) for row in before_recovery)
    add_host('cap-later', 'later', NOW + 1)
    clock.value = NOW + 6
    with Lock('scheduler'):
        update_scores.run_one()

    assert sent == ['fixture', 'independent', 'later']
    with Session() as session:
        rows = {row.name: row for row in session.scalars(select(update_scores.UpdateScore))}
        later = rows.pop('later')
        assert (later.state, later.score) == ('complete', 40)
        assert len(rows) == 2
        assert {row.run_id for row in rows.values()} == {receipt.run_id for receipt in transmitted.values()}
        assert all((row.state, row.score, row.attempted) == ('error', None, NOW) for row in rows.values())
        for receipt in transmitted.values():
            run = session.get(ai_runs.AIRun, receipt.run_id)
            assert (run.state, run.calls) == ('interrupted', 1)
            retained = session.get(ai_budget.BudgetEntry, receipt.id)
            assert (retained.status, retained.call_id, retained.reservation_usd, retained.reset_at) == (
                'sent', receipt.call_id, receipt.reservation_usd, RESET,
            )
        [settled] = session.scalars(select(ai_budget.BudgetEntry).where(
            ai_budget.BudgetEntry.run_id == later.run_id,
        )).all()
        assert settled.status == 'settled' and settled.actual_usd > 0
        budget = ai_budget.status(session)
        amount = sum(receipt.reservation_usd for receipt in transmitted.values())
        assert budget['unreconciled_call_count'] == 2
        assert Decimal(budget['uncertain_usd']) == amount
        assert Decimal(budget['counted_usd']) == amount + settled.actual_usd
