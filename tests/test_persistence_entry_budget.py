"""Negotiated inventory budgets preserve legacy peers and honest coverage."""
import json
import os
import stat
import time
from contextlib import contextmanager
from pathlib import PurePosixPath
from types import SimpleNamespace

import pytest

from app import persistence
from target import agent, bridge


@pytest.fixture
def tree(monkeypatch):
    roots = ('/etc/fail2ban', '/etc/systemd/system', '/opt/startup-custom')
    counts = dict(zip(roots, (166, 120, 24)))
    monkeypatch.setattr(agent, 'Path', PurePosixPath)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', roots)
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'validate_custom_paths', lambda paths: list(roots))
    monkeypatch.setattr(agent, 'lvm_tag_listing', lambda paths: False)
    monkeypatch.setattr(agent, 'dkms_source_listing', lambda paths: False)
    fake_os = SimpleNamespace(**vars(os))
    fake_os.stat = lambda *a, **k: SimpleNamespace(st_mode=stat.S_IFLNK | 0o777,
        st_uid=0, st_gid=0, st_size=8, st_mtime_ns=1, st_dev=1, st_ino=1, st_ctime_ns=1)
    fake_os.readlink = lambda *a, **k: '/usr/bin/true'
    monkeypatch.setattr(agent, 'os', fake_os)

    @contextmanager
    def root(path):
        yield 1

    def entries(fd, path, report, deadline, gap, **kwargs):
        for n in range(counts[str(path)]):
            report['entries_examined'] += 1
            yield fd, path, str(n)

    monkeypatch.setattr(agent, 'scan_root', root)
    monkeypatch.setattr(agent, 'scan_entries', entries)
    return roots, counts


def test_negotiated_inventory_covers_fail2ban_units_and_later_paths(tree):
    roots, _ = tree
    report = agent.persistence_inventory(time.monotonic() + 15, entry_limit=1024)
    assert report['state'] == 'collected'
    assert len(report['entries']) == 310
    assert any(row['path'].startswith(roots[-1] + '/') for row in report['entries'])
    persistence.validate(report, entry_limit=1024)


def test_new_agent_keeps_legacy_budget_and_names_unwalked_scope(tree):
    roots, _ = tree
    report = agent.persistence_inventory(time.monotonic() + 15)
    assert len(report['entries']) == 256
    assert report['state'] == 'incomplete'
    assert report['unwalked_roots'] == list(roots[1:])
    assert roots[1] in ' '.join(report['gaps'])
    assert 'Inventory: Persistence inventory budget exhausted' in report['gaps']
    persistence.validate(report, entry_limit=256)


def test_negotiated_limit_still_discloses_exhaustion(tree):
    roots, counts = tree
    counts[roots[0]] = 1100
    report = agent.persistence_inventory(time.monotonic() + 15, entry_limit=1024)
    assert len(report['entries']) == 1024
    assert report['state'] == 'incomplete'
    assert report['unwalked_roots'] == list(roots)
    persistence.validate(report, entry_limit=1024)


@pytest.mark.parametrize('limit', [True, 0, -1, 1025, '1024', 1.5])
def test_invalid_requested_limits_rejected_before_collection(tree, limit):
    with pytest.raises(ValueError):
        agent.persistence_inventory(time.monotonic() + 15, entry_limit=limit)


def test_controller_does_not_accept_unsolicited_expansion(tree):
    report = agent.persistence_inventory(time.monotonic() + 15, entry_limit=1024)
    with pytest.raises(ValueError):
        persistence.validate(report, entry_limit=256)
    persistence.validate(report)  # previously validated stored receipt
    report.pop('entry_limit')
    with pytest.raises(ValueError):
        persistence.validate(report, entry_limit=1024)


def test_new_controller_accepts_legacy_inventory(tree):
    report = agent.persistence_inventory(time.monotonic() + 15)
    report.pop('entry_limit', None)
    report.pop('unwalked_roots', None)
    persistence.validate(report, entry_limit=1024)


@pytest.mark.parametrize('action', ['security-inspect', 'security-inspect-custom'])
def test_bridge_only_passes_negotiation_to_capable_agent(monkeypatch, action):
    calls = []
    current = SimpleNamespace(persistence_entry_budget=lambda value: value,
        security_inspect=lambda *args, **kwargs: calls.append((args, kwargs)) or {})
    monkeypatch.setattr(bridge, 'managed', lambda name: current)
    request = dict(action=action, packages=[], persistence=True, cron_jobs=True,
                   persistence_entry_limit=1024)
    bridge.handle(request)
    assert calls[-1][1] == {'entry_limit': 1024}
    del current.persistence_entry_budget
    bridge.handle(request)
    assert calls[-1][1] == {}  # old agent still has its four-argument API
    current.persistence_entry_budget = lambda value: value
    request.pop('persistence_entry_limit')
    bridge.handle(request)
    assert calls[-1][1] == {}


def test_receipt_byte_overflow_is_an_explicit_incomplete_inventory(monkeypatch):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    inv = dict(scope=['/etc/cron.d'], entries=[{'path': '/etc/cron.d/x', 'padding': 'x' * 2_000_000}],
               state='collected', gaps=[], missing_roots=[], skipped=0, entries_examined=1,
               entry_limit=1024)
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *a, **k: inv)
    report = agent.security_inspect([], entry_limit=1024)
    assert len(json.dumps(report).encode()) <= agent.SECURITY_INSPECTION_REPORT_LIMIT
    assert report['state'] == report['persistence']['state'] == 'incomplete'
    assert report['persistence']['entries'] == []
    assert report['persistence']['unwalked_roots'] == inv['scope']
    assert 'receipt' in ' '.join(report['persistence']['gaps']).lower()
    persistence.validate(report['persistence'], entry_limit=1024)


@pytest.mark.skipif(os.name == 'nt', reason='Native descriptor-relative traversal requires POSIX')
def test_native_regular_files_exceed_legacy_cap_without_losing_later_root(tmp_path, monkeypatch):
    roots = [tmp_path / name for name in ('fail2ban', 'systemd', 'custom')]
    for root, count in zip(roots, (166, 120, 24)):
        root.mkdir()
        for n in range(count):
            (root / str(n)).write_text('metadata-only fixture')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', tuple(map(str, roots)))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'lvm_tag_listing', lambda paths: False)
    monkeypatch.setattr(agent, 'dkms_source_listing', lambda paths: False)
    old = agent.persistence_inventory(time.monotonic() + 15)
    assert len(old['entries']) == 256 and old['state'] == 'incomplete'
    current = agent.persistence_inventory(time.monotonic() + 15, entry_limit=1024)
    assert len(current['entries']) == 310 and current['state'] == 'collected'
    assert current['gaps'] == []
    persistence.validate(current, entry_limit=1024)


def test_worker_negotiates_and_persists_large_receipt(admin, monkeypatch):
    from app import incidents, worker
    from app.db import Host, Job, Session
    rows = [dict(path=f'/etc/cron.d/{n}', kind='regular', uid=0, gid=0, mode=420,
                 size=1, mtime_ns=1, sha256='a' * 64) for n in range(310)]
    inv = dict(scope=['/etc/cron.d'], entries=rows, state='collected', gaps=[],
               missing_roots=[], skipped=0, entries_examined=310, entry_limit=1024)
    report = dict(version=1, trust_basis='target_local_package_database', state='collected',
                  packages=[], persistence=inv)
    with Session() as s:
        s.add(Host(id='budget-host', name='Budget host', address='192.0.2.1', fingerprint='test'))
        s.commit()
        with pytest.raises(ValueError):
            incidents.record_inspection(s, 'budget-host', 'unsolicited', report)
    queued = admin.post('/api/hosts/budget-host/security/inspections',
                        json={'packages': [], 'persistence': True}).json()['job_id']

    def call(host, request, **kwargs):
        assert request['persistence_entry_limit'] == 1024
        return report

    monkeypatch.setattr(worker.ssh, 'call', call)
    worker.execute(queued)
    with Session() as s:
        assert s.get(Job, queued).state == 'complete'
        stored = s.get(incidents.Inspection, queued).report['persistence']
        assert len(stored['entries']) == 310
        persistence.validate(stored)


@pytest.mark.parametrize('reported', [True, 0, 1025, '1024'])
def test_controller_rejects_invalid_reported_budget(tree, reported):
    inv = agent.persistence_inventory(time.monotonic() + 15)
    inv['entry_limit'] = reported
    with pytest.raises(ValueError):
        persistence.validate(inv, entry_limit=1024)


def test_large_inventory_keeps_bounded_request_key_sidecars_valid():
    rows = [dict(path=f'/etc/request-key.d/{n}.conf', kind='regular', uid=0, gid=0,
                 mode=420, size=0, mtime_ns=1, sha256='a' * 64,
                 request_key=agent.parse_request_key(b'')) for n in range(310)]
    inv = dict(scope=['/etc/request-key.d'], entries=rows, state='collected', gaps=[],
               missing_roots=[], skipped=0, entries_examined=310, entry_limit=1024,
               request_key_order=[r['path'] for r in rows],
               request_key_dpkg=dict(files=[dict(path=r['path'], md5='a' * 32) for r in rows],
                                     search=None, packages=None, error='too_many_files'))
    persistence.validate(inv, entry_limit=1024)
    # Query allowance stays 65: expanded metadata coverage never expands commands.
    inv['request_key_dpkg']['error'] = None
    with pytest.raises(ValueError):
        persistence.validate(inv, entry_limit=1024)



def test_entry_bytes_bound_collection_before_receipt_assembly(tree, monkeypatch):
    roots, counts = tree
    counts[roots[0]] = 1024
    monkeypatch.setattr(agent.os, 'readlink', lambda *a, **k: '/' + 'x' * 4095)
    report = agent.persistence_inventory(time.monotonic() + 15, entry_limit=1024)
    assert report['state'] == 'incomplete'
    assert 0 < len(report['entries']) < 256
    assert sum(len(json.dumps(row).encode()) for row in report['entries']) <= agent.PERSISTENCE_ENTRY_BYTES
    assert report['unwalked_roots'] == list(roots)
    persistence.validate(report, entry_limit=1024)



def test_global_exhaustion_marker_survives_full_gap_list(tree, monkeypatch):
    original = agent.scan_entries

    def entries(fd, path, report, deadline, gap, **kwargs):
        for n in range(50):
            gap(path / f'unreadable-{n}', 'OSError')
        yield from original(fd, path, report, deadline, gap, **kwargs)

    monkeypatch.setattr(agent, 'scan_entries', entries)
    report = agent.persistence_inventory(time.monotonic() + 15)
    assert len(report['gaps']) == 50
    assert 'Inventory: Persistence inventory budget exhausted' in report['gaps']
    assert report['unwalked_roots'] == list(tree[0][1:])
    persistence.validate(report)
