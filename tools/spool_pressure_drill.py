"""Manual #107 drill inside an empty, private 4 MiB tmpfs. See docs/checkpoints/107.md."""
import json
import os
from pathlib import Path
import sqlite3
import sys
import subprocess
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

from target import agent, bridge

LIMIT = 4 * 1024 * 1024


def exercise(folder, action):
    agent.ROOT = folder
    if action == 'reserve':
        config = folder / 'spool.json'
        config.write_text(json.dumps(agent.spool_config_document(262144, reserve_bytes=524288)))
        config.chmod(0o600)
    agent.spool([{'capture': 'exec'}], 10)
    before = agent.pending_events()
    first = before['events'][0]['id']
    incoming = [{'capture': 'sample', 'payload': 'x' * 131072}]
    # Hold the WAL open before the disk fills so the failing operation
    # reaches the writer instead of failing to create shared memory.
    with agent.spool_db() as db:
        db.execute('SELECT count(*) FROM events').fetchone()
        with tempfile.TemporaryFile(dir=folder) as filler:
            remaining = 262144 if action == 'reserve' else 0
            available = agent.spool_free_bytes()
            assert remaining < available <= LIMIT
            os.posix_fallocate(filler.fileno(), 0, available - remaining)
            assert agent.spool_free_bytes() == remaining
            if action == 'reserve':
                agent.spool(incoming, 20)
            else:
                try:
                    if action == 'ack':
                        agent.acknowledge([first])
                    else:
                        agent.spool(incoming, 20)
                except sqlite3.OperationalError as exc:
                    if exc.sqlite_errorcode not in (sqlite3.SQLITE_FULL, sqlite3.SQLITE_IOERR_WRITE):
                        raise
                    print(action, exc.sqlite_errorname)
                else:
                    raise AssertionError('expected a failed write')
    agent.SPOOL_READY.clear()
    after = agent.pending_events()
    assert before['events'] == after['events']
    for key in ('counter_epoch', 'queued_bytes', 'pending_observations', 'acknowledged_observations'):
        assert after['spool'][key] == before['spool'][key], key
    lost = int(action == 'reserve')
    assert after['spool']['dropped'] == after['spool']['reserve_lost_observations'] == lost
    assert after['spool']['enqueued_observations'] == 1 + lost
    with agent.spool_db() as db:
        assert db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
    agent.spool(incoming, 30)
    agent.acknowledge([first])
    agent.acknowledge([first])
    final = agent.pending_events()
    assert [event['observed'] for event in final['events']] == [30]
    assert final['spool']['acknowledged_observations'] == 1
    assert final['spool']['counter_epoch'] == before['spool']['counter_epoch']
    assert final['spool']['dropped'] == lost
    print(action, 'replay and recovery passed')


def checkpoint(folder):
    # A separate writer holds the WAL open, fails to checkpoint, then exits
    # without SQLite cleanup. The parent recovers from committed WAL frames.
    agent.ROOT = folder
    agent.spool([{'capture': 'exec'}], 10)
    before = agent.pending_events()
    script = """
import os, sqlite3, sys
from pathlib import Path
from target import agent

agent.ROOT = Path(sys.argv[1])
with agent.spool_db() as db:
    db.execute('SELECT count(*) FROM events').fetchone()
    agent.spool([{'capture': 'sample', 'payload': 'x' * 131072}], 20)
    free = agent.spool_free_bytes()
    assert 0 < free <= 4194304
    os.posix_fallocate(int(sys.argv[2]), 0, free)
    assert agent.spool_free_bytes() == 0
    try:
        db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchall()
    except sqlite3.OperationalError as exc:
        if exc.sqlite_errorcode == sqlite3.SQLITE_FULL:
            print('checkpoint', exc.sqlite_errorname, flush=True)
            os._exit(73)
        raise
    raise AssertionError('checkpoint unexpectedly completed')
"""
    with tempfile.TemporaryFile(dir=folder) as filler:
        fd = filler.fileno()
        child = subprocess.run([sys.executable, '-B', '-c', script, str(folder), str(fd)],
                               pass_fds=(fd,), timeout=20, check=False)
        assert child.returncode == 73
    agent.SPOOL_READY.clear()
    after = agent.pending_events()
    assert [event['observed'] for event in after['events']] == [10, 20]
    assert before['events'][0] == after['events'][0]
    assert after['spool']['counter_epoch'] == before['spool']['counter_epoch']
    assert after['spool']['pending_observations'] == 2 and not after['spool']['dropped']
    with agent.spool_db() as db:
        assert db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone() == (0, 0, 0)
        assert db.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
    print('checkpoint restart and recovery passed')


def collector(folder):
    agent.ROOT = folder
    agent.spool([{'capture': 'exec'}], 10)
    fake = SimpleNamespace(AGENT_FILES=[], AGENT_DROPIN=folder / 'missing', atomic=bridge.atomic)
    with agent.spool_db() as db, tempfile.TemporaryFile(dir=folder) as filler:
        db.execute('SELECT count(*) FROM events').fetchone()
        available = agent.spool_free_bytes()
        assert 0 < available <= LIMIT
        os.posix_fallocate(filler.fileno(), 0, available)
        assert agent.spool_free_bytes() == 0

        class Stop:
            requested = False
            pauses = 0

            def pause(self, seconds):
                self.pauses += 1
                if self.pauses == 1:
                    assert not (folder / 'telemetry.json').exists()
                    filler.truncate(0)
                else:
                    self.requested = True

        with patch.object(agent, '_bridge', return_value=fake), \
                patch.object(agent, 'collect', return_value=([{'capture': 'sample'}], [])), \
                patch.object(agent, 'telemetry_snapshot', return_value={'ok': True}), \
                patch.object(agent, 'inventory', return_value={}):
            agent.collect_until_stopped(Stop())
    assert json.loads((folder / 'telemetry.json').read_text()) == {'ok': True}
    assert len(agent.pending_events()['events']) == 2
    print('collector resumed without a service restart')


def main():
    if not __debug__ or len(sys.argv) != 2 or sys.version_info < (3, 11):
        raise SystemExit('Use python3.11+ without -O and supply a private drill mount')
    root = Path(sys.argv[1]).resolve(strict=True)
    info = os.statvfs(root)
    if (not root.is_mount() or info.f_blocks * info.f_frsize != LIMIT or any(root.iterdir())
            or not any(line.split()[4] == str(root) and ' - tmpfs mrpatchy-drill ' in line
                       for line in Path('/proc/self/mountinfo').read_text().splitlines())):
        raise SystemExit('Requires an empty 4 MiB tmpfs named mrpatchy-drill')
    with tempfile.TemporaryDirectory(dir=root) as folder:
        checkpoint(Path(folder))
    with tempfile.TemporaryDirectory(dir=root) as folder:
        collector(Path(folder))
    for action in ('append', 'ack', 'reserve'):
        with tempfile.TemporaryDirectory(dir=root) as folder:
            exercise(Path(folder), action)


if __name__ == '__main__':
    main()
