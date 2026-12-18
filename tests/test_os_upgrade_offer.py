"""Ubuntu release-offer probe during inventory refresh (#1940, part of #305)."""
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import event, inspect

from app import host_lifecycle, os_upgrade, os_upgrade_notifications, ssh, worker
from app.db import Host, Session, Setting, engine
from target import bridge, release

NOW = 1_800_000_000.0
JAMMY = 'ID=ubuntu\nVERSION_ID="22.04"\n'
OFFERED = "Checking for a new Ubuntu release\nNew release '24.04.1 LTS' available.\nRun 'do-release-upgrade' to upgrade to it.\n"


def test_execution_requires_one_complete_matching_offer():
    raw = {'result': 'completed', 'exit': 0, 'output': OFFERED}
    assert release.ubuntu_offered(raw, '24.04')
    assert not release.ubuntu_offered(raw, '26.04')
    for invalid in (dict(raw, exit=1), dict(raw, exit=False), dict(raw, result='timeout')):
        assert not release.ubuntu_offered(invalid, '24.04')
    for output in ("Release '24.04' is unavailable.", OFFERED * 2,
                   OFFERED + "New release '26.10' available. trailing junk",
                   "No new release found.\n" + OFFERED,
                   OFFERED.ljust(bridge.UPGRADE_OFFER_TAIL)):
        assert not release.ubuntu_offered(dict(raw, output=output), '24.04')
        assert os_upgrade.classify_offer(dict(raw, output=output))['state'] == 'unknown'


def inventory(os_text=JAMMY, collected=NOW - 60):
    return {'os': os_text, 'status': '', 'files': {}, 'collected': collected}


def saved_with(offer, os_text=JAMMY):
    value = os_upgrade.snapshot(inventory(os_text))
    if offer is not None:
        value['offer'] = offer
    return value


def online():
    return SimpleNamespace(state='online', enabled=True, deleted_at=0, inventory=None)


# --- Bridge: exact, bounded, check-only command ---------------------------------

def test_bridge_runs_only_the_check_mode_with_bounds(monkeypatch):
    calls = []

    def fake(args, **kwargs):
        calls.append((args, kwargs))
        return OFFERED, '', 0
    monkeypatch.setattr(bridge, 'bounded', fake)
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(Path, 'is_file', lambda self: self.as_posix() == '/usr/bin/do-release-upgrade')
    assert bridge.handle({'action': 'upgrade-offer'}) == {'result': 'completed', 'exit': 0, 'output': OFFERED}
    [(args, kwargs)] = calls
    assert args == ['do-release-upgrade', '-c']
    assert kwargs['timeout'] == 60 and kwargs['limit'] == 65536
    assert kwargs['stdin'] is subprocess.DEVNULL and kwargs['return_status'] is True
    assert kwargs['env'] == {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'}
    assert set(kwargs['allowed_codes']) == set(range(256))


def test_bridge_never_names_an_upgrade_mode():
    source = Path(bridge.__file__).read_text()
    start = source.index('UPGRADE_OFFER_COMMAND=')
    block = source[start:source.index('def rpm_backend')]
    for forbidden in ('DistUpgradeViewNonInteractive', "'-f'", '--frontend', "'-d'", 'apt-get', "'-p'"):
        assert forbidden not in block
    assert bridge.UPGRADE_OFFER_COMMAND == ('do-release-upgrade', '-c')


def test_bridge_reports_missing_tool_without_running(monkeypatch):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(Path, 'is_file', lambda self: False)
    monkeypatch.setattr(bridge, 'bounded', lambda *a, **k: pytest.fail('must not run'))
    assert bridge.upgrade_offer() == {'result': 'missing_tool'}


def test_bridge_reports_unsupported_on_rpm(monkeypatch):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: True)
    monkeypatch.setattr(bridge, 'bounded', lambda *a, **k: pytest.fail('must not run'))
    assert bridge.upgrade_offer() == {'result': 'unsupported'}


@pytest.mark.parametrize('error,expected', [
    (FileNotFoundError(), 'missing_tool'), (TimeoutError(), 'timeout'),
    (subprocess.TimeoutExpired('x', 1), 'timeout'),
    (RuntimeError('Operation output exceeded 16 MB limit'), 'output_limit'), (RuntimeError('killed'), 'failed')])
def test_bridge_maps_failures_to_reasons(monkeypatch, error, expected):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(Path, 'is_file', lambda self: True)

    def fail(*a, **k):
        raise error
    monkeypatch.setattr(bridge, 'bounded', fail)
    assert bridge.upgrade_offer() == {'result': expected}


def test_bridge_returns_only_a_bounded_tail(monkeypatch):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(Path, 'is_file', lambda self: True)
    monkeypatch.setattr(bridge, 'bounded', lambda *a, **k: ('x' * 10000, 'tail', 1))
    result = bridge.upgrade_offer()
    assert len(result['output']) == bridge.UPGRADE_OFFER_TAIL and result['output'].endswith('tail')


def test_real_subprocess_timeout_and_output_limit_are_enforced(monkeypatch):
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(bridge, 'UPGRADE_OFFER_TIMEOUT', 0.5)
    monkeypatch.setattr(bridge, 'UPGRADE_OFFER_COMMAND', ('sleep', '30'))
    started = time.monotonic()
    assert bridge.upgrade_offer() == {'result': 'timeout'}
    assert time.monotonic() - started < 10
    monkeypatch.setattr(bridge, 'UPGRADE_OFFER_TIMEOUT', 10)
    monkeypatch.setattr(bridge, 'UPGRADE_OFFER_COMMAND', ('yes',))
    assert bridge.upgrade_offer() == {'result': 'output_limit'}


# --- Controller classification ---------------------------------------------------

@pytest.mark.parametrize('raw,expected', [
    ({'result': 'completed', 'exit': 0, 'output': OFFERED}, {'state': 'available', 'version': '24.04.1'}),
    ({'result': 'completed', 'exit': 0, 'output': "New release '24.04' available.\n"}, {'state': 'available', 'version': '24.04'}),
    ({'result': 'completed', 'exit': 1, 'output': 'Checking for a new Ubuntu release\nNo new release found.\n'}, {'state': 'not_offered'}),
    ({'result': 'completed', 'exit': 1, 'output': OFFERED}, {'state': 'unknown', 'reason': 'malformed_output'}),
    ({'result': 'completed', 'exit': 0, 'output': 'No new release found.\n'}, {'state': 'unknown', 'reason': 'malformed_output'}),
    ({'result': 'completed', 'exit': 0, 'output': OFFERED + "New release '24.10' available.\n"}, {'state': 'unknown', 'reason': 'malformed_output'}),
    # Two identical offer lines are still not exactly one line.
    ({'result': 'completed', 'exit': 0, 'output': OFFERED + "New release '24.04.1 LTS' available.\n"}, {'state': 'unknown', 'reason': 'malformed_output'}),
    ({'result': 'completed', 'exit': 0, 'output': "New release '24.04 LTS' available. <script>\n"}, {'state': 'unknown', 'reason': 'malformed_output'}),
    ({'result': 'completed', 'exit': 2, 'output': 'boom'}, {'state': 'unknown', 'reason': 'non_zero_exit'}),
    ({'result': 'completed', 'exit': True, 'output': OFFERED}, {'state': 'unknown', 'reason': 'malformed_output'}),
    ({'result': 'completed', 'exit': 0, 'output': 'x' * 5000}, {'state': 'unknown', 'reason': 'malformed_output'}),
    ({'result': 'timeout'}, {'state': 'unknown', 'reason': 'timeout'}),
    ({'result': 'missing_tool'}, {'state': 'unknown', 'reason': 'missing_tool'}),
    ({'result': 'something-else'}, {'state': 'unknown', 'reason': 'malformed_output'}),
    (['not', 'a', 'dict'], {'state': 'unknown', 'reason': 'malformed_output'}),
])
def test_classify_offer(raw, expected):
    assert os_upgrade.classify_offer(raw, NOW) == {**expected, 'probed_at': NOW}


LTS_NONE = (
    'Checking for a new Ubuntu release\n'
    'There is no development version of an LTS available.\n'
    'To upgrade to the latest non-LTS development release \n'
    'set Prompt=normal in /etc/update-manager/release-upgrades.\n'
)


@pytest.mark.parametrize('code, output, state', [
    (1, LTS_NONE, 'not_offered'),
    (1, LTS_NONE.replace(' \n', '\n'), 'not_offered'),
    (0, LTS_NONE, 'unknown'),
    (1, 'Failed to download release metadata\n' + LTS_NONE, 'unknown'),
    (1, LTS_NONE + 'connection failed\n', 'unknown'),
    (1, LTS_NONE.split('To upgrade')[0], 'unknown'),
    (0, LTS_NONE + OFFERED, 'unknown'),
    (0, OFFERED + 'No new release found.\n', 'unknown'),
    (1, OFFERED + LTS_NONE, 'unknown'),
    (1, LTS_NONE + LTS_NONE, 'unknown'),
])
def test_lts_no_offer_transcript(code, output, state):
    raw = {'result': 'completed', 'exit': code, 'output': output}
    expected = {'state': state, 'probed_at': NOW}
    if state == 'unknown':
        expected['reason'] = 'malformed_output'
    assert os_upgrade.classify_offer(raw, NOW) == expected


# --- Status overlay ----------------------------------------------------------------

def offer(state, **extra):
    return {'state': state, 'probed_at': NOW - 3600, 'from_version': '22.04', 'to_version': '24.04', **extra}


def test_ubuntu_without_a_probe_keeps_supported():
    assert os_upgrade.status(online(), NOW, saved=saved_with(None))['status'] == 'supported'


def test_offered_ubuntu_is_available_with_the_offered_version():
    r = os_upgrade.status(online(), NOW, saved=saved_with(offer('available', version='24.04.1')))
    assert (r['status'], r['offered_version'], r['to_version'], r['offer_checked'], r['checked']) == \
        ('available', '24.04.1', '24.04', NOW - 3600, NOW - 60)


def test_not_offered_and_unknown_states():
    r = os_upgrade.status(online(), NOW, saved=saved_with(offer('not_offered')))
    assert r['status'] == 'not_offered' and 'not offering' in r['message']
    r = os_upgrade.status(online(), NOW, saved=saved_with(offer('unknown', reason='missing_tool')))
    assert (r['status'], r['reason']) == ('unknown', 'missing_tool') and 'update-manager-core' in r['message']


@pytest.mark.parametrize('probed_at', [NOW - 8 * 86400, 0, NOW + 86400])
def test_stale_or_future_probe_is_unknown_not_available(probed_at):
    r = os_upgrade.status(online(), NOW, saved=saved_with(offer('available', version='24.04.1', probed_at=probed_at)))
    assert (r['status'], r['reason']) == ('unknown', 'stale')


def test_probe_time_is_independent_of_inventory_collection():
    # Fresh inventory does not refresh an old probe, and a fresh probe does not rescue old inventory.
    r = os_upgrade.status(online(), NOW, saved=saved_with(offer('available', version='24.04.1', probed_at=NOW - 8 * 86400)))
    assert r['status'] == 'unknown' and r['checked'] == NOW - 60
    old = os_upgrade.snapshot(inventory(collected=NOW - 8 * 86400))
    old['offer'] = offer('available', version='24.04.1')
    assert os_upgrade.status(online(), NOW, saved=old)['status'] == 'stale'


def test_unexpected_offered_release_is_not_available():
    r = os_upgrade.status(online(), NOW, saved=saved_with(offer('available', version='24.10')))
    assert (r['status'], r['reason']) == ('unknown', 'unexpected_version')


@pytest.mark.parametrize('bad', [
    'available', {'state': 'maybe', 'probed_at': NOW}, offer('available', version='24.04; rm -rf /'),
    offer('available', version=None), offer('available', version='24.04', from_version='24.04'),
    offer('available', version='24.04', to_version='26.04'), offer('unknown', reason='made-up'),
    offer('available', version='24.04', probed_at='yesterday'), offer('available', version='24.04', probed_at=10**400)])
def test_malformed_offer_is_unknown(bad):
    r = os_upgrade.status(online(), NOW, saved=saved_with(bad))
    assert r['status'] == 'unknown' and 'malformed' in r['message']


def test_debian_ignores_any_offer_field():
    debian = 'ID=debian\nVERSION_ID="12"\n'
    plain = os_upgrade.status(online(), NOW, saved=saved_with(None, debian))
    with_offer = os_upgrade.status(online(), NOW, saved=saved_with(offer('not_offered'), debian))
    assert plain == with_offer and plain['status'] == 'available'


def test_offered_ubuntu_raises_the_existing_upgrade_notification():
    host = SimpleNamespace(state='online', enabled=True, deleted_at=0, id='h')
    status = os_upgrade_notifications.classify(host, saved_with(offer('available', version='24.04.1')), NOW)
    assert status['distribution'] == 'ubuntu' and 'Ubuntu 22.04 can move to Ubuntu 24.04' in os_upgrade_notifications.message(status)
    assert os_upgrade_notifications.classify(host, saved_with(offer('not_offered')), NOW) is None
    assert os_upgrade_notifications.classify(host, saved_with(None), NOW) is None


# --- Storage and the worker refresh path --------------------------------------------

def make_host(s, host_id, os_text=JAMMY):
    s.add(Host(id=host_id, name=host_id, address='192.0.2.70', fingerprint='fixture', state='online', last_seen=time.time()))
    s.flush()
    h = s.get(Host, host_id)
    worker.save_inventory(s, h, {**inventory(os_text), 'collected': time.time()})
    s.commit()
    return h


def stored(host_id):
    with Session() as s:
        return s.get(Setting, os_upgrade.PREFIX + host_id).value


def test_refresh_probe_records_offer_and_agent_inventory_keeps_it(admin, monkeypatch):
    calls = []

    def call(host, payload, timeout=60, **kwargs):
        calls.append((host.id, payload, timeout))
        return {'result': 'completed', 'exit': 0, 'output': OFFERED}
    monkeypatch.setattr(ssh, 'call', call)
    with Session() as s:
        h = make_host(s, 'jammy1')
        worker.probe_upgrade_offer(s, h, h.inventory)
    assert calls == [('jammy1', {'action': 'upgrade-offer'}, 90)]
    value = stored('jammy1')
    assert value['offer']['state'] == 'available' and value['offer']['version'] == '24.04.1'
    row = next(h for h in admin.get('/api/hosts').json() if h['id'] == 'jammy1')
    assert row['os_upgrade']['status'] == 'available' and row['os_upgrade']['offered_version'] == '24.04.1'
    summary = admin.get('/api/hosts/jammy1/summary').json()['host']
    assert summary['os_upgrade'] == row['os_upgrade']
    assert len(calls) == 1
    # A later agent-sourced inventory (no probe) keeps the last offer for the same path.
    with Session() as s:
        h = s.get(Host, 'jammy1')
        worker.save_inventory(s, h, {**inventory(), 'collected': time.time() + 5})
        s.commit()
    assert stored('jammy1')['offer']['version'] == '24.04.1'
    # A changed OS drops it: the offer no longer describes this server's path.
    with Session() as s:
        h = s.get(Host, 'jammy1')
        worker.save_inventory(s, h, {**inventory('ID=ubuntu\nVERSION_ID="24.04"\n'), 'collected': time.time() + 10})
        s.commit()
    assert 'offer' not in stored('jammy1')
    summary = admin.get('/api/hosts/jammy1/summary').json()['host']
    assert summary['os_upgrade']['status'] != 'available'
    assert 'offer_checked' not in summary['os_upgrade']


def test_refresh_probe_skips_debian_and_records_transport_failures(admin, monkeypatch):
    calls = []

    def fail(host, payload, timeout=60, **kwargs):
        calls.append(host.id)
        raise RuntimeError('Unsupported action')
    monkeypatch.setattr(ssh, 'call', fail)
    with Session() as s:
        d = make_host(s, 'bookworm1', 'ID=debian\nVERSION_ID="12"\n')
        worker.probe_upgrade_offer(s, d, d.inventory)
        u = make_host(s, 'jammy2')
        worker.probe_upgrade_offer(s, u, u.inventory)
    assert calls == ['jammy2']
    assert 'offer' not in stored('bookworm1')
    assert stored('jammy2')['offer']['reason'] == 'probe_failed'
    row = next(h for h in admin.get('/api/hosts').json() if h['id'] == 'jammy2')
    assert (row['os_upgrade']['status'], row['os_upgrade']['reason']) == ('unknown', 'probe_failed')


def test_inactive_server_is_not_recorded(admin, monkeypatch):
    def inactive(*a, **k):
        raise host_lifecycle.Inactive('disabled')
    monkeypatch.setattr(ssh, 'call', inactive)
    with Session() as s:
        h = make_host(s, 'jammy3')
        worker.probe_upgrade_offer(s, h, h.inventory)
    assert 'offer' not in stored('jammy3')


def test_update_repos_probes_after_committing_inventory(admin, monkeypatch):
    seen, visible = [], []
    # A whole-second timestamp survives the MySQL JSON float round-trip exactly.
    fresh = int(time.time()) + 30

    def call(host, payload, timeout=60, **kwargs):
        seen.append(payload['action'])
        if payload['action'] == 'inventory':
            return {**inventory(), 'collected': fresh}
        # Record what another session sees while the probe runs; asserting here would be
        # caught by the transport handler and hidden as probe_failed.
        visible.append(stored('jammy4')['collected'])
        return {'result': 'completed', 'exit': 1, 'output': 'No new release found.\n'}
    monkeypatch.setattr(ssh, 'call', call)
    monkeypatch.setattr(worker.package_backend, 'refresh', lambda *a, **k: ([], 'ok'))
    with Session() as s:
        h = make_host(s, 'jammy4')
        worker.update_repos(s, h)
    assert seen == ['inventory', 'upgrade-offer', 'container-workloads', 'python-dependencies', 'jar-dependencies', 'npm-dependencies']
    # The new inventory was already committed and visible to other sessions during every probe.
    assert visible == [fresh] * 5
    assert stored('jammy4')['offer']['state'] == 'not_offered'


def test_host_list_runs_no_probe_and_loads_no_inventory(admin, monkeypatch):
    monkeypatch.setattr(ssh, 'call', lambda *a, **k: pytest.fail('listing must not reach a server'))
    with Session() as s:
        for index in range(20):
            h = Host(id='offer-' + str(index), name='Offer', address='192.0.2.1', fingerprint='test', state='online',
                     inventory={**inventory(), 'collected': time.time(), 'unused': 'x' * 100000})
            s.add(h)
            s.flush()
            os_upgrade.store(s, h, h.inventory)
            os_upgrade.record_offer(s, h, {'result': 'completed', 'exit': 0, 'output': OFFERED})
        s.commit()
    queries, loaded = [], []

    def sql(conn, cursor, statement, parameters, context, many):
        queries.append(statement)

    def load(host, context):
        loaded.append(host.id)
        assert 'inventory' in inspect(host).unloaded
    event.listen(engine, 'before_cursor_execute', sql)
    event.listen(Host, 'load', load)
    try:
        response = admin.get('/api/hosts')
    finally:
        event.remove(engine, 'before_cursor_execute', sql)
        event.remove(Host, 'load', load)
    assert response.status_code == 200 and len(loaded) == 20
    assert len([q for q in queries if 'FROM hosts' in q]) == 1
    assert all(item['os_upgrade']['status'] == 'available' for item in response.json())
