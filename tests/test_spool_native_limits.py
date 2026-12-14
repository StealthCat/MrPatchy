"""Exercise real SQLite and kernel write limits without exhausting the test host."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

CHILD = """
from contextlib import contextmanager
from pathlib import Path
import resource
import signal
import sqlite3
import sys
from target import agent

agent.ROOT = Path(sys.argv[1])
fault, action, identifier = sys.argv[2:]
original = agent.spool_db

@contextmanager
def limited():
    with original() as db:
        if fault == 'pages':
            count = db.execute('PRAGMA page_count').fetchone()[0]
            assert db.execute('PRAGMA max_page_count='+str(count)).fetchone()[0] == count
        else:
            # Only this child is constrained. Open the WAL before denying growth.
            db.execute('SELECT count(*) FROM events').fetchone()
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (4096, 4096))
        yield db

agent.spool_db = limited
try:
    if action == 'append':
        agent.spool([{'capture':'exec','payload':'x'*131072}], 20)
    else:
        agent.acknowledge([identifier])
except sqlite3.OperationalError as error:
    # Python 3.10 does not expose sqlite_errorcode.
    expected = 'database or disk is full' if fault == 'pages' else 'disk I/O error'
    if str(error) != expected:
        raise
else:
    raise AssertionError('Write succeeded despite the test limit')
"""


@unittest.skipUnless(sys.platform == 'linux', 'Requires Linux file size limits')
class SpoolWriteLimits(unittest.TestCase):
    def test_append_at_sqlite_page_limit(self):
        self.exercise('pages', 'append')

    def test_append_at_kernel_file_limit(self):
        self.exercise('file', 'append')

    def test_ack_at_kernel_file_limit(self):
        self.exercise('file', 'ack')

    def exercise(self, fault, action):
        from target import agent

        with tempfile.TemporaryDirectory() as folder, patch.object(agent, 'ROOT', Path(folder)), \
                patch.object(agent, 'SPOOL_READY', set()):
            agent.spool([{'capture': 'sample'}], 10)
            before = agent.pending_events()
            first = before['events'][0]['id']
            subprocess.run([sys.executable, '-B', '-c', CHILD, folder, fault, action, first],
                           cwd=Path(__file__).resolve().parents[1], timeout=30, check=True)
            agent.SPOOL_READY.clear()
            after = agent.pending_events()
            self.assertEqual(before['events'], after['events'])
            for key in ('pending', 'queued_bytes', 'counter_epoch', 'pending_observations',
                        'enqueued_observations', 'acknowledged_observations', 'dropped'):
                self.assertEqual(before['spool'][key], after['spool'][key], key)
            with agent.spool_db() as db:
                self.assertEqual(db.execute('PRAGMA integrity_check').fetchall(), [('ok',)])
            agent.spool([{'capture': 'exec', 'payload': 'x'*131072}], 20)
            agent.acknowledge([first])
            agent.acknowledge([first])
            final = agent.pending_events()
            self.assertEqual([row['observed'] for row in final['events']], [20])
            self.assertEqual(final['spool']['acknowledged_observations'], 1)
            self.assertEqual(final['spool']['pending_observations'], 1)
            self.assertEqual(final['spool']['enqueued_observations'], 2)
            self.assertEqual(final['spool']['counter_epoch'], before['spool']['counter_epoch'])
