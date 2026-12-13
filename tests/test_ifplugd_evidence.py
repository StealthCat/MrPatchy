from contextlib import nullcontext
from types import SimpleNamespace
import time

import pytest

from app import ifplugd_provenance as origin, persistence, startup_inventory
from target import agent
from tests.test_ifplugd_provenance import STOCK, SEARCH, PACKAGES
from tests.test_ifplugd_scope import entry, inventory, store


def fixture():
    rows = [{**entry(f['path']), 'sha256': f['sha256']} for f in STOCK]
    data = inventory(['/etc/ifplugd', '/etc/init.d', '/etc/default/ifplugd'], rows)
    data['ifplugd_status'] = {'package': 'installed', 'process': 'observed', 'udev': 'observed',
                              'udev_sha256': 'f' * 64}
    data['ifplugd_dpkg'] = {
        'files': [{'path': f['path'], 'md5': f['md5']} for f in STOCK] +
                 [{'path': origin.UDEV, 'md5': 'a' * 32}],
        'search': {**SEARCH, 'stdout': SEARCH['stdout'] + 'ifplugd: ' + origin.UDEV + '\n'},
        'packages': PACKAGES, 'error': None}
    return data


def test_dpkg_classes_and_udev_are_read_only(admin):
    data = fixture()
    persistence.validate(data)
    store(data, data)
    url = '/api/hosts/one/security/startup-inventory'
    response = admin.get(url).json()
    view = response['ifplugd_evidence']
    files = {item['path']: item for item in view['files']}
    assert files[origin.UDEV]['provenance'] == 'unverifiable'
    assert files[origin.DEFAULTS]['basis'] == 'maintainer_script_template'
    assert view['process'] == 'observed' and view['package'] == 'installed'
    assert view['authorizes_response'] is False and view['safety'] == 'not_assessed'
    assert 'stdout' not in repr(view) and 'md5' not in view
    assert 'ifplugd_evidence' not in admin.get(url + '?q=unrelated').json()


@pytest.mark.parametrize('field,value', [('package', True), ('process', 'running'), ('udev', 'not_found'),
                                         ('udev_sha256', 'bad'), ('extra', 'unexpected')])
def test_status_is_closed_and_digest_bound(field, value):
    data = fixture()
    data['ifplugd_status'][field] = value
    with pytest.raises(ValueError):
        persistence.validate(data)


def test_evidence_requires_all_and_only_observed_paths():
    data = fixture()
    data['ifplugd_dpkg']['files'].pop()
    with pytest.raises(ValueError):
        persistence.validate(data)
    del data['ifplugd_dpkg']
    assert startup_inventory.ifplugd_evidence_view(data)['state'] == 'not_reported'
    del data['ifplugd_status']
    persistence.validate(data)
    assert startup_inventory.ifplugd_evidence_view(data) is None


def test_missing_literal_udev_owner_can_be_a_merged_usr_alias():
    data = fixture()
    data['ifplugd_dpkg']['search'] = {
        **SEARCH, 'stderr': SEARCH['stderr'] + 'dpkg-query: no path found matching pattern ' + origin.UDEV + '\n'}
    view = startup_inventory.ifplugd_evidence_view(data)
    helper = next(item for item in view['files'] if item['path'] == origin.UDEV)
    assert helper['provenance'] == 'unknown' and 'udev_alias_unresolved' in helper['gaps']


def test_query_arguments_and_refusal(monkeypatch):
    calls = []
    def bounded(argv, **kwargs):
        calls.append(argv)
        if argv[1] == '-S':
            return 'ifplugd: ' + origin.UDEV + '\n', '', 0
        if argv[-1] == 'ifplugd' and 'Status-Status' in argv[2]:
            return 'installed', '', 0
        return PACKAGES['stdout'], '', 0
    monkeypatch.setattr(agent, '_bridge', lambda: SimpleNamespace(rpm_backend=lambda: False, bounded=bounded))
    monkeypatch.setattr(agent, 'ifplugd_udev', lambda d: {'state': 'observed', 'sha256': 'a'*64, 'md5': 'b'*32})
    monkeypatch.setattr(agent, 'ifplugd_running', lambda d: 'not_seen')
    report = {}
    agent.ifplugd_evidence(report, {}, time.monotonic()+5)
    assert report['ifplugd_status']['package'] == 'installed'
    assert calls[1] == ['dpkg-query', '-S', '--', origin.UDEV]
    assert report['ifplugd_dpkg']['files'] == [{'path': origin.UDEV, 'md5': 'b'*32}]
    agent.ifplugd_evidence(report, {origin.ACTION_D + '/x*': 'a'*32}, time.monotonic()+5)
    assert report['ifplugd_dpkg']['error'] == 'query_failed'
    assert all('x*' not in str(call) for call in calls)


def test_process_scan_is_bounded_and_requires_exact_executable(monkeypatch):
    monkeypatch.setattr(agent.os, 'scandir', lambda p: nullcontext([SimpleNamespace(name='12')]))
    monkeypatch.setattr(agent.os, 'readlink', lambda p: '/tmp/ifplugd')
    assert agent.ifplugd_running(time.monotonic()+2) == 'not_seen'
    monkeypatch.setattr(agent.os, 'readlink', lambda p: '/usr/sbin/ifplugd')
    assert agent.ifplugd_running(time.monotonic()+2) == 'observed'
    assert agent.ifplugd_running(0) == 'unknown'
    def denied(path):
        raise PermissionError()
    monkeypatch.setattr(agent.os, 'readlink', denied)
    assert agent.ifplugd_running(time.monotonic()+2) == 'unknown'


def test_paths_match():
    for p in [origin.UDEV, origin.ACTION_D + '/x/y', origin.ACTION_D + '/..', '/tmp/foo',
              origin.ACTION_D + '/a\nb', origin.ACTION_D + '/x', *(f['path'] for f in STOCK)]:
        assert (p == origin.UDEV or agent.ifplugd_package_path(p)) == origin.ifplugd_path(p)


def test_advisory_uses_only_derived_labels_for_already_reviewed_files(admin):
    from app import startup_ai
    from app.db import Session
    data = fixture()
    store(data, data)
    with Session() as session:
        review = startup_ai.file_review(session, 'one', data)
    by_path = {item['path']: item for item in review['items']}
    assert by_path[origin.DEFAULTS]['ifplugd_origin'] == {
        'provenance': 'unverifiable', 'basis': 'maintainer_script_template'}
    assert origin.UDEV not in by_path
    assert 'stdout' not in repr(review) and 'udev_sha256' not in repr(review)
    assert 'ifplugd_status' not in repr(review)


@pytest.mark.parametrize('replaced', [False, True])
def test_inventory_pairs_real_digests_and_rejects_changed_udev(tmp_path, monkeypatch, replaced):
    import hashlib
    import os
    from pathlib import PurePosixPath

    # Keep the real capture loop and descriptor hashing. Adapt only the fixed Linux paths.
    action = tmp_path / 'ifplugd.action'
    helper = tmp_path / 'ifplugd.agent'
    action.write_bytes(b'fixture action bytes')
    helper.write_bytes(b'fixture udev bytes')
    table = tmp_path / 'hosts.allow'
    table.write_bytes(b'ALL: LOCAL\n')
    definition = tmp_path / 'sample.conf'
    definition.write_bytes(b'[Definition]\nactionban = example <ip>\n')
    rule = tmp_path / 'demo.conf'
    rule.write_bytes(b'[Definition]\nfailregex = example <HOST>\n')
    prefix = '/etc/fail2ban/'
    inputs = (origin.ACTION, '/etc/hosts.allow', prefix+'action.d/sample.conf', prefix+'filter.d/demo.conf')
    files = {p.name: p for p in (action, helper, table, definition, rule)}
    class FixtureOS:
        def __getattr__(self, name):
            return getattr(os, name)

        def stat(self, name, **kwargs):
            # On Windows path stat and handle stat can report different ctimes
            # immediately after creation. Use separate handles for both samples.
            if os.name == 'nt':
                with files[name].open('rb') as stream:
                    return os.fstat(stream.fileno())
            return files[name].stat()

        def open(self, name, flags, **kwargs):
            path = action if replaced and name == helper.name else files[name]
            return os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0))

        def fstat(self, fd):
            return tmp_path.stat() if fd == -1 else os.fstat(fd)

    monkeypatch.setattr(agent, 'os', FixtureOS())
    monkeypatch.setattr(agent, 'Path', PurePosixPath)
    monkeypatch.setattr(agent, 'scan_root', lambda p: nullcontext(-1))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', inputs)
    monkeypatch.setattr(agent, 'validate_custom_paths', lambda paths: list(inputs))
    monkeypatch.setattr(agent, 'lvm_tag_listing', lambda paths: False)
    monkeypatch.setattr(agent, 'ifplugd_running', lambda deadline: 'not_seen')
    monkeypatch.setattr(agent, 'fail2ban_process', lambda deadline: 'not_seen')
    monkeypatch.setattr(agent, 'tcp_wrapper_consumers', lambda deadline: {'executables': [], 'limited': True})
    bridge = agent._bridge()
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(bridge, 'bounded', lambda *a, **kw: ('', '', 1))
    result = agent.persistence_inventory(time.monotonic()+5, cron_jobs=True)
    assert result['fail2ban_actions'][inputs[2]] == agent.reduce_fail2ban_action(definition.read_bytes())
    assert result['fail2ban_support'][inputs[3]] == agent.reduce_fail2ban_action(rule.read_bytes(), support=True)
    assert result['fail2ban_host'] == {'process':'not_seen'}
    assert result['startup_dpkg']['tcp_wrappers']['files'] == [
        {'path': '/etc/hosts.allow', 'md5': hashlib.md5(table.read_bytes(), usedforsecurity=False).hexdigest()}]
    assert next(e for e in result['entries'] if e['path'] == origin.ACTION)['sha256'] == hashlib.sha256(action.read_bytes()).hexdigest()
    digests = {f['path']: f['md5'] for f in result['ifplugd_dpkg']['files']}
    assert digests[origin.ACTION] == hashlib.md5(action.read_bytes(), usedforsecurity=False).hexdigest()
    if replaced:
        assert result['ifplugd_status']['udev'] == 'unknown' and origin.UDEV not in digests
    else:
        assert result['ifplugd_status']['udev_sha256'] == hashlib.sha256(helper.read_bytes()).hexdigest()
        assert digests[origin.UDEV] == hashlib.md5(helper.read_bytes(), usedforsecurity=False).hexdigest()
    assert 'ifplugd_status' not in agent.persistence_inventory(time.monotonic()+5)
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: True)
    rpm = agent.persistence_inventory(time.monotonic()+5, cron_jobs=True)
    assert 'startup_dpkg' not in rpm
    assert rpm['tcp_wrapper_host'] == {'executables': [], 'limited': True, 'setup': None}
