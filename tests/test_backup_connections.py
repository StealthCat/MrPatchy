"""Retain strong references so GC cannot conceal a missing SQLite close."""
from contextlib import closing
import sqlite3

import pytest

from scripts import backup
from tests.test_recovery_ssh import deployment, recovery_module


def track(monkeypatch):
    opened = []
    connect = sqlite3.connect

    def record(*args, **kwargs):
        db = connect(*args, **kwargs)
        opened.append(db)
        return db

    monkeypatch.setattr(sqlite3, 'connect', record)
    return opened


def assert_closed(opened):
    assert opened
    for db in opened:
        with pytest.raises(sqlite3.ProgrammingError, match='closed'):
            db.execute('SELECT 1')


@pytest.mark.parametrize('missing_key', [True, False])
def test_backup_and_restore_close_before_return(tmp_path, monkeypatch, missing_key):
    source = tmp_path/'data'
    source.mkdir()
    archive = tmp_path/'snapshot.tgz'
    with closing(sqlite3.connect(source/'mrpatchy.db')) as db:
        db.execute('CREATE TABLE probe (id INTEGER)')
    opened = track(monkeypatch)
    if missing_key:
        with pytest.raises(ValueError, match='Missing secret.key'):
            backup.backup(source, archive)
    else:
        (source/'secret.key').write_bytes(b'fixture')
        backup.backup(source, archive)
        assert_closed(opened)
        backup.restore(archive, tmp_path/'restored')
        assert len(opened) == 3
    assert_closed(opened)


@pytest.mark.parametrize('failure', [True, False])
def test_recovery_closes_snapshot_before_packaging(tmp_path, monkeypatch, failure):
    data, others = deployment(tmp_path)
    recovery = recovery_module()
    monkeypatch.delenv('DATABASE_URL', raising=False)
    opened = track(monkeypatch)
    calls = []

    def pack(args, **kwargs):
        assert_closed(opened)
        calls.append(args[:2])

    monkeypatch.setattr(recovery, 'run', pack)
    if failure:
        def fail(db):
            raise ValueError('injected snapshot inspection failure')
        monkeypatch.setattr(recovery, 'sqlite_key_hosts', fail)
        with pytest.raises(ValueError, match='injected snapshot'):
            recovery.backup_locked(data, *others)
        assert not calls
    else:
        recovery.backup_locked(data, *others)
        assert calls == [['restic', 'backup'], ['restic', 'check']]
    assert_closed(opened)
