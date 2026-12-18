"""Kill isolated producer and acknowledgement processes across real WAL commits."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sqlite3
import subprocess
import sys
import time
from types import SimpleNamespace
import uuid

import pytest

from app import worker
from app.db import Observation, Session
from target import agent


CHILD = """
from contextlib import contextmanager
import os, sys
from pathlib import Path
if not hasattr(os, 'statvfs'):
    def unsupported(*args):
        raise OSError('statvfs unavailable')
    os.statvfs = unsupported
from target import agent
agent.ROOT = Path(sys.argv[1])
action, phase, event_id = sys.argv[2:]
original = agent.spool_db
@contextmanager
def interrupted():
    with original() as db:
        yield db
        if phase == 'before':
            os._exit(73)
        db.commit()
        if phase == 'checkpoint':
            db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()
        os._exit(73)
agent.spool_db = interrupted
if action == 'append':
    agent.spool([{'capture':'sample'}], 50)
else:
    agent.acknowledge([event_id])
"""


@pytest.mark.parametrize('action', ['append', 'ack'])
@pytest.mark.parametrize('phase', ['before', 'after', 'checkpoint'])
def test_torn_writer_recovers_payload_counters_and_epoch(tmp_path, monkeypatch, action, phase):
    monkeypatch.setattr(agent, 'ROOT', tmp_path)
    agent.spool([{'capture':'sample'}], 40)
    initial = agent.pending_events()
    event_id = initial['events'][0]['id']
    child = subprocess.run([sys.executable, '-c', CHILD, str(tmp_path), action, phase, event_id],
                           cwd=Path(__file__).resolve().parents[1], timeout=20)
    assert child.returncode == 73
    agent.SPOOL_READY.discard(str(tmp_path/'events.db'))
    current = agent.pending_events()
    counters = current['spool']
    appended = int(action == 'append' and phase != 'before')
    removed = int(action == 'ack' and phase != 'before')
    assert counters['counter_epoch'] == initial['spool']['counter_epoch']
    assert counters['pending'] == counters['pending_observations'] == len(current['events']) == 1+appended-removed
    assert counters['acknowledged_batches'] == counters['acknowledged_observations'] == removed
    assert counters['queued_bytes'] == initial['spool']['queued_bytes']*(1+appended-removed)
    if not removed:
        assert current['events'][0]['id'] == event_id
    with agent.spool_db() as db:
        assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
        assert db.execute('PRAGMA synchronous').fetchone()[0] == 2


def test_append_owns_write_snapshot_before_reading_capacity(tmp_path, monkeypatch):
    monkeypatch.setattr(agent, 'ROOT', tmp_path)
    agent.spool([], 1)
    real = agent.spool_total
    def guarded(db, name):
        if name == 'queued_bytes':
            competing = sqlite3.connect(tmp_path/'events.db', timeout=0)
            try:
                with pytest.raises(sqlite3.OperationalError, match='locked'):
                    competing.execute('BEGIN IMMEDIATE')
            finally:
                competing.close()
        return real(db, name)
    with monkeypatch.context() as patch:
        patch.setattr(agent, 'spool_total', guarded)
        agent.spool([], 2)
    def producer(kind):
        for i in range(25):
            agent.spool([{'capture':kind}], 10+i)
    def consumer():
        for _ in range(12):
            agent.acknowledge([row['id'] for row in agent.pending_events()['events']])
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(producer, kind) for kind in ('ebpf','sample')]+[pool.submit(consumer)]
        for job in jobs:
            job.result()
    stats = agent.pending_events()['spool']
    with agent.spool_db() as db:
        count, size = db.execute('SELECT COUNT(*), COALESCE(SUM(length(CAST(payload AS BLOB))),0) FROM events').fetchone()
    assert stats['queued_bytes'] == size and stats['pending'] == count
    assert stats['pending']+stats['acknowledged_batches'] == 52
    assert stats['pending_observations']+stats['acknowledged_observations'] == 50


def test_retry_checks_exact_epoch_even_when_mysql_rounds_json(admin, monkeypatch):
    host = SimpleNamespace(id='mysql-replay')
    event = {'id': str(uuid.uuid4()), 'observed': 1797528882.7040033, 'processes': []}
    monkeypatch.setattr(worker.time, 'time', lambda: 1797528883.0)
    with Session() as s:
        assert worker.ingest_events(s, host, {'events': [event]}) == [event['id']]
        s.commit()
    with Session() as s:
        assert worker.ingest_events(s, host, {'events': [event]}) == [event['id']]
        for changed in (dict(event, observed=1797528882.704003), dict(event, processes=[{}])):
            with pytest.raises(ValueError, match='identity conflict'):
                worker.ingest_events(s, host, {'events': [changed]})
        assert s.query(Observation).count() == 1


def test_no_ack_for_failed_commit_mismatched_identity_or_stale_receipt(admin, monkeypatch):
    snapshot = {'events':[{'id':str(uuid.uuid4()), 'observed':time.time(), 'processes':[]}]}
    host = SimpleNamespace(id='replay')
    calls = []
    def ack(h, req, **kwargs):
        with Session() as reader:
            assert reader.query(Observation).count() == 1
        calls.append(req)
    monkeypatch.setattr(worker.ssh, 'call', ack)
    with Session() as s:
        with monkeypatch.context() as patch:
            def fail():
                raise RuntimeError('commit refused')
            patch.setattr(s, 'commit', fail)
            with pytest.raises(RuntimeError, match='commit refused'):
                worker.drain_events(s, host, snapshot)
    assert not calls
    with Session() as s:
        worker.drain_events(s, host, snapshot)
    with Session() as s:
        worker.drain_events(s, host, snapshot)
        with pytest.raises(ValueError, match='Committed observation IDs'):
            worker.drain_events(s, host, snapshot, ingested_ids=[str(uuid.uuid4())])
        with pytest.raises(ValueError, match='identity conflict'):
            worker.drain_events(s, host, {'events':[dict(snapshot['events'][0], observed=1.0)]})
    assert len(calls) == 2 and calls[0] == calls[1]


@pytest.mark.parametrize('action', ['append', 'ack'])
@pytest.mark.parametrize('damage', ['truncated', 'checksum'])
def test_damaged_final_wal_frame_replays_only_intact_transactions(tmp_path, monkeypatch, action, damage):
    # Alter an offline test copy only. Simulate an incomplete final transaction
    # without mistaking recovery of the earlier prefix for recovery of lost data.
    import shutil
    original = tmp_path / 'original'
    original.mkdir()
    monkeypatch.setattr(agent, 'ROOT', original)
    agent.spool([{'capture':'sample'}], 40)
    initial = agent.pending_events()
    event_id = initial['events'][0]['id']
    child = subprocess.run([sys.executable, '-c', CHILD, str(original), action, 'after', event_id],
                           cwd=Path(__file__).resolve().parents[1], timeout=20)
    assert child.returncode == 73
    copy = tmp_path / 'copy'
    copy.mkdir()
    for name in ('events.db', 'events.db-wal'):
        shutil.copyfile(original/name, copy/name)
    wal = copy / 'events.db-wal'
    tail = bytearray(wal.read_bytes())
    assert len(tail) > 32 + 24
    if damage == 'truncated':
        del tail[-1]
    else:
        tail[-1] ^= 1
    wal.write_bytes(tail)
    monkeypatch.setattr(agent, 'ROOT', copy)
    current = agent.pending_events()
    assert current['events'] == initial['events']
    for key in ('counter_epoch', 'queued_bytes', 'pending', 'pending_observations',
                'dropped', 'acknowledged_batches', 'acknowledged_observations'):
        assert current['spool'][key] == initial['spool'][key]
    agent.acknowledge([event_id])
    agent.acknowledge([event_id])
    agent.spool([{'capture':'sample'}], 60)
    with agent.spool_db() as db:
        assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    stats = agent.pending_events()['spool']
    assert stats['pending_observations'] == stats['acknowledged_observations'] == 1
    assert stats['counter_epoch'] == initial['spool']['counter_epoch']


PERMISSION_CASE = """
import os, sqlite3, stat, tempfile
from pathlib import Path
from target import agent

if os.geteuid() == 0:
    import pwd
    user = pwd.getpwnam('nobody')
    os.setgroups([])
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)
assert os.geteuid() != 0
os.umask(0o077)
with tempfile.TemporaryDirectory(dir='/tmp') as work:
    agent.ROOT = root = Path(work)
    agent.spool([{'capture':'sample'}], 10)
    initial = agent.pending_events()
    ids = [initial['events'][0]['id']]
    path = root / 'events.db'
    with agent.spool_db() as db:
        db.execute('SELECT * FROM events').fetchall()
        for name in ('events.db', 'events.db-wal', 'events.db-shm'):
            info = (root/name).stat()
            assert info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
    for target, mode in ((path, 0o400), (root, 0o500)):
        original = stat.S_IMODE(target.stat().st_mode)
        target.chmod(mode)
        try:
            for operation in (lambda: agent.spool([{'capture':'sample'}],20), lambda: agent.acknowledge(ids)):
                try:
                    operation()
                except PermissionError:
                    assert target == path
                except sqlite3.OperationalError as exc:
                    assert exc.sqlite_errorcode & 255 in (sqlite3.SQLITE_READONLY, sqlite3.SQLITE_CANTOPEN, sqlite3.SQLITE_IOERR)
                else:
                    raise AssertionError('write unexpectedly succeeded')
        finally:
            target.chmod(original)
        if target == path:
            assert not (root/'events.db-shm').exists()
        agent.SPOOL_READY.clear()
        current = agent.pending_events()
        assert current['events'] == initial['events']
        for key in ('counter_epoch','queued_bytes','pending','acknowledged_observations','dropped'):
            assert current['spool'][key] == initial['spool'][key]
    agent.acknowledge(ids)
    agent.acknowledge(ids)
    agent.spool([{'capture':'sample'}],30)
    final = agent.pending_events()['spool']
    assert final['acknowledged_observations'] == final['pending_observations'] == 1
"""


@pytest.mark.skipif(not sys.platform.startswith('linux') or sys.version_info < (3,11),
                    reason='Linux file modes and SQLite exception codes')
def test_spool_permission_loss_and_restoration():
    subprocess.run([sys.executable, '-B', '-c', PERMISSION_CASE],
                   cwd=Path(__file__).resolve().parents[1], timeout=30, check=True)
