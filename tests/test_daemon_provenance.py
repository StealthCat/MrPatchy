import time

import pytest

from app import daemon_provenance as daemon, persistence, startup_ai, startup_packages
from app.db import Session
from target import agent
from tests.test_request_key_dpkg import store
from tests.test_request_key_rpm import unowned as rpm_unowned
from tests.test_startup_packages import unowned


def capture(monkeypatch, rpm):
    paths = sorted(daemon.DAEMON_CONFIGS)
    hashes = dict.fromkeys(paths, 'b'*32)
    def bounded(args, **kwargs):
        if rpm:
            assert args[:3] == ['rpm', '--noplugins', '-qf'] and args[-1] in hashes
            return rpm_unowned(args[-1])['stdout'], '', 1
        assert args == ['dpkg-query', '-S', '--', *paths]
        return '', unowned(paths)['search']['stderr'], 1
    monkeypatch.setattr(agent._bridge(), 'bounded', bounded)
    deadline = time.monotonic()+10
    inv = {'scope': paths, 'entries': [{'path': path, 'kind': 'regular', 'mode': 420, 'uid': 0,
           'gid': 0, 'mtime_ns': 0, 'size': 12, 'sha256': 'c'*64} for path in paths],
           'state': 'collected', 'skipped': 0, 'gaps': [], 'missing_roots': []}
    if rpm:
        inv['daemon_rpm'] = agent.startup_file_rpm(hashes, deadline, daemon.config_path, daemon.MAX_FILES)
    else:
        inv['startup_dpkg'] = agent.startup_package_queries({'daemon': hashes}, deadline)
    return inv


def test_agent_controller_scope_matches():
    assert agent.DAEMON_CONFIGS == daemon.DAEMON_CONFIGS
    for path in daemon.DAEMON_CONFIGS:
        assert agent.startup_package_group(path) == 'daemon'
        for other in (path+'.bak', path+'/../private', path+'*'):
            assert agent.startup_package_group(other) != 'daemon' and not daemon.config_path(other)


@pytest.mark.parametrize('rpm', [True, False])
def test_package_labels_and_ai_do_not_include_queries(admin, monkeypatch, rpm):
    inv = capture(monkeypatch, rpm)
    store(inv)
    page = admin.get('/api/hosts/one/security/startup-inventory').json()
    assert len(page['items']) == daemon.MAX_FILES
    assert all(row['package_origin']['provenance'] == 'custom' for row in page['items'])
    with Session() as session:
        plan = startup_ai.file_review(session, 'one', inv)
    assert plan['items'] and all(set(r['package_origin']) == {'basis', 'provenance'} for r in plan['items'])
    assert 'dpkg-query:' not in repr((plan, page)) and 'not owned by' not in repr((plan, page))


@pytest.mark.parametrize('rpm', [True, False])
def test_receipt_must_cover_exactly_regular_files(monkeypatch, rpm):
    inv = capture(monkeypatch, rpm)
    persistence.validate(inv)
    inv['entries'].pop()
    with pytest.raises(ValueError):
        persistence.validate(inv)
    inv = capture(monkeypatch, rpm)
    data = inv['daemon_rpm'] if rpm else inv['startup_dpkg']['daemon']
    data.update(error='query_failed', search=None, packages=None)
    persistence.validate(inv)
    records, _ = startup_packages.evaluate(inv)
    assert len(records) == daemon.MAX_FILES and all(x['provenance']=='unknown' for x in records.values())
    monkeypatch.setattr(agent, 'SECURITY_INSPECTION_REPORT_LIMIT', 1)
    agent.trim_startup_packages({'persistence': inv})
    assert 'daemon_rpm' not in inv and 'startup_dpkg' not in inv
    persistence.validate(inv)


def test_no_mixed_backends(monkeypatch):
    inv = capture(monkeypatch, True)
    inv.update(capture(monkeypatch, False))
    with pytest.raises(ValueError):
        persistence.validate(inv)
