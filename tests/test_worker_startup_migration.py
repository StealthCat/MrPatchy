"""Standalone worker startup applies the legacy AI admission migration before scheduling (#2485, #1039)."""
import contextlib
import logging
import signal

from sqlalchemy import select

from app import ai_control_migration as migration
from app import database_config, db, worker, worker_preflight
from app.db import Audit, Session, Setting, config

IMPLICIT = {'ai_enabled': False, 'ai_model': '', 'ai_hourly_limit': 6, 'ai_update_hourly_limit': 20,
            'history_days': 45}


def store(value):
    with Session() as s:
        s.merge(Setting(key='config', value=value));s.commit()


def stored():
    with Session() as s:
        return dict(s.get(Setting, 'config').value)


def audits():
    with Session() as s:
        return list(s.scalars(select(Audit).where(Audit.action == migration.ACTION)))


def start_worker(monkeypatch):
    """Run ``worker.main()`` with the scheduler loop stubbed; return the recorded startup steps."""
    steps = []
    real_guard, real_admission = database_config.runtime_guard, worker_preflight.admission
    real_init, real_migrate = db.init, migration.migrate_implicit_legacy

    @contextlib.contextmanager
    def guard():
        with real_guard():
            steps.append('guard')
            yield
            steps.append('guard-exit')

    def record(name, real):
        def call(*args, **kwargs):
            steps.append(name)
            return real(*args, **kwargs)
        return call

    def loop(role=None):
        with Session() as s:
            steps.append(('loop', role, config(s)['ai_control_mode']))

    monkeypatch.setattr(database_config, 'runtime_guard', guard)
    monkeypatch.setattr(worker_preflight, 'admission', record('admission', real_admission))
    monkeypatch.setattr(db, 'init', record('init', real_init))
    monkeypatch.setattr(migration, 'migrate_implicit_legacy', record('migrate', real_migrate))
    monkeypatch.setattr(worker, 'loop', loop)
    monkeypatch.setattr(signal, 'signal', lambda *args: steps.append('signal'))
    monkeypatch.setattr(logging, 'basicConfig', lambda **kwargs: None)
    worker.main()
    return steps


def test_worker_start_migrates_implicit_legacy_before_scheduling(client, monkeypatch):
    store(IMPLICIT)
    with Session() as s:
        assert config(s)['ai_control_mode'] == 'legacy'

    steps = start_worker(monkeypatch)

    # Inside the runtime guard: admission, then schema init, then the migration, then the loop.
    assert steps == ['guard', 'admission', 'init', 'migrate', 'signal', 'signal',
                     ('loop', 'worker', 'rate'), 'guard-exit']
    value = stored()
    assert value == IMPLICIT | {'ai_control_mode': 'rate', 'ai_rate_per_hour': 6}
    [event] = audits()
    assert '6/hour' in event.detail and 'No admission or spend control was expanded' in event.detail


def test_second_worker_start_writes_nothing(client, monkeypatch):
    store(IMPLICIT)
    start_worker(monkeypatch)
    value = stored()

    steps = start_worker(monkeypatch)

    assert ('loop', 'worker', 'rate') in steps
    assert stored() == value and len(audits()) == 1


def test_worker_start_leaves_explicit_modes_untouched(client, monkeypatch):
    for mode in ('legacy', 'rate', 'daily_cap', 'rate_and_daily', 'unthrottled'):
        value = IMPLICIT | {'ai_control_mode': mode, 'ai_rate_per_hour': 300}
        store(value)
        steps = start_worker(monkeypatch)
        assert ('loop', 'worker', mode) in steps
        assert stored() == value
    assert audits() == []
