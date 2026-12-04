"""The agent's cloud-init script listing is validated and evaluated in Startup Files (#1271 increment 3)."""
import copy
import os
import time

import pytest

from app import persistence, startup_inventory
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

ROOT = '/var/lib/cloud/scripts'


def _listed(entries, complete=True, noexec=False):
    return {'state': 'listed', 'complete': complete, 'noexec': noexec, 'entries': entries}


def _inventory(listing, scope=(ROOT,)):
    return {'scope': list(scope), 'state': 'collected', 'entries': [], 'gaps': [], 'skipped': 0,
            'missing_roots': [], 'cloud_init_scripts': listing}


def _tree(tmp_path):
    marker = tmp_path / 'ran'
    root = tmp_path / 'scripts'
    for name in ('per-boot', 'per-instance', 'vendor'):
        (root / name).mkdir(parents=True)
    run = root / 'per-boot' / '10-mount'
    run.write_text(f'#!/bin/sh\ntouch {marker}\nTOKEN=not-a-real-secret\n')
    run.chmod(0o755)
    (root / 'per-boot' / '05-off').write_text(f'#!/bin/sh\ntouch {marker}\n')
    (root / 'per-boot' / '05-off').chmod(0o644)
    hidden = root / 'per-boot' / '.hidden'
    hidden.write_text(f'#!/bin/sh\ntouch {marker}\n')
    hidden.chmod(0o700)
    (root / 'per-boot' / 'sub').mkdir()
    target = tmp_path / 'elsewhere.sh'
    target.write_text(f'#!/bin/sh\ntouch {marker}\n')
    target.chmod(0o755)
    os.symlink(target, root / 'per-boot' / '20-link')
    os.symlink(tmp_path / 'missing', root / 'per-boot' / '30-dangling')
    # per-instance is empty and per-once is absent.
    return root, marker


def _collect(tmp_path, monkeypatch, cron_jobs=True):
    root, marker = _tree(tmp_path)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'CLOUD_INIT_SCRIPTS_ROOT', str(root))
    return agent.persistence_inventory(time.monotonic() + 5, cron_jobs=cron_jobs), root, marker


def test_agent_lists_directories_as_metadata_without_running_or_reading(tmp_path, monkeypatch):
    result, root, marker = _collect(tmp_path, monkeypatch)
    listing = result['cloud_init_scripts']
    assert set(listing) == {'per-boot', 'per-instance', 'per-once'}
    assert listing['per-once'] == {'state': 'absent'}
    assert listing['per-instance'] == {'state': 'listed', 'complete': True, 'noexec': listing['per-instance']['noexec'],
                                       'entries': []}
    boot = listing['per-boot']
    assert boot['state'] == 'listed' and boot['complete'] is True and boot['noexec'] in (True, False, None)
    entries = {e['name']: e for e in boot['entries']}
    assert [e['name'] for e in boot['entries']] == sorted(entries)
    assert entries['10-mount'] == {'name': '10-mount', 'type': 'file', 'mode': 0o755}
    assert entries['05-off'] == {'name': '05-off', 'type': 'file', 'mode': 0o644}
    assert entries['sub'] == {'name': 'sub', 'type': 'directory'}
    link = entries['20-link']
    assert link['type'] == 'symlink' and link['link_target'] == str(tmp_path / 'elsewhere.sh')
    assert link['target']['type'] == 'file' and link['target']['mode'] == 0o755
    assert entries['30-dangling']['target'] is None
    assert not marker.exists() and 'not-a-real-secret' not in repr(result)
    # The fixture root stands in for /var/lib/cloud/scripts, which the controller requires in scope.
    result['scope'].append(ROOT)
    persistence.validate(result)


def test_listing_is_only_reported_for_startup_inspections_in_scope(tmp_path, monkeypatch):
    result, _, _ = _collect(tmp_path, monkeypatch, cron_jobs=False)
    assert 'cloud_init_scripts' not in result
    # A saved custom path above the root walks it instead, and the built-in root leaves scope.
    custom = agent.persistence_inventory(time.monotonic() + 5, [str(tmp_path)], True)
    assert 'cloud_init_scripts' not in custom


def test_controller_evaluates_the_listing_with_the_contract(tmp_path, monkeypatch):
    result, _, _ = _collect(tmp_path, monkeypatch)
    # The controller always assesses the real /var/lib/cloud/scripts names.
    view = startup_inventory.cloud_init_view(result)
    boot = next(d for d in view['directories'] if d['module'] == 'scripts_per_boot')
    assert [s['name'] for s in boot['scripts']] == ['.hidden', '10-mount', '20-link']
    assert [s['order'] for s in view['scripts']] == [1, 2, 3]
    assert view['scripts'][0]['argv'] == [ROOT + '/per-boot/.hidden'] and view['scripts'][0]['hidden_name']
    skipped = {s['name']: s['reason'] for s in boot['skipped']}
    assert skipped == {'05-off': 'not_executable', '30-dangling': 'stat_failed', 'sub': 'directory'}
    once = next(d for d in view['directories'] if d['module'] == 'scripts_per_once')
    assert once['state'] == 'absent' and once['complete'] and once['scripts'] == []
    assert view['origin'] == 'not_assessed' and view['verdict'] is None


def test_noexec_directory_skips_scripts():
    view = startup_inventory.cloud_init_view(_inventory({
        'per-boot': _listed([{'name': 'a', 'type': 'file', 'mode': 0o755}], noexec=True),
        'per-instance': {'state': 'absent'}, 'per-once': {'state': 'absent'}}))
    assert view['scripts'] == [] and view['complete']
    assert view['directories'][0]['skipped'][0]['reason'] == 'noexec_mount'


@pytest.mark.parametrize('listing,code', [
    ({'per-boot': _listed([], complete=False), 'per-instance': {'state': 'absent'}, 'per-once': {'state': 'absent'}},
     'listing_incomplete'),
    ({'per-boot': {'state': 'unreadable'}, 'per-instance': {'state': 'absent'}, 'per-once': {'state': 'absent'}},
     'directory_unreadable'),
    ({'per-instance': {'state': 'absent'}, 'per-once': {'state': 'absent'}}, 'directory_not_observed'),
    ({'per-boot': _listed([{'name': 'l', 'type': 'symlink'}]), 'per-instance': {'state': 'absent'},
      'per-once': {'state': 'absent'}}, 'symlink_target_unobserved'),
])
def test_unobserved_evidence_is_a_blocking_gap(listing, code):
    persistence.validate(_inventory(listing))
    view = startup_inventory.cloud_init_view(_inventory(listing))
    assert not view['complete'] and code in {g['code'] for g in view['gaps']}


def _bad(mutate):
    listing = {'per-boot': _listed([{'name': 'a', 'type': 'file', 'mode': 0o755},
                                    {'name': 'l', 'type': 'symlink', 'link_target': '/x',
                                     'target': {'type': 'file', 'mode': 0o755, 'noexec': None}}])}
    mutate(listing)
    return listing


@pytest.mark.parametrize('mutate', [
    lambda l: l.update({'vendor': {'state': 'absent'}}),
    lambda l: l.update({'per-once': {'state': 'gone'}}),
    lambda l: l.update({'per-once': {'state': 'absent', 'entries': []}}),
    lambda l: l['per-boot'].update({'complete': 1}),
    lambda l: l['per-boot'].update({'noexec': 'no'}),
    lambda l: l['per-boot'].pop('noexec'),
    lambda l: l['per-boot'].update({'entries': [{'name': 'a', 'type': 'file', 'mode': 0o755}] * 2}),
    lambda l: l['per-boot'].update({'entries': [{'name': str(i), 'type': 'other'} for i in range(257)]}),
    lambda l: l['per-boot']['entries'][0].update({'name': 'a/b'}),
    lambda l: l['per-boot']['entries'][0].update({'name': '..'}),
    lambda l: l['per-boot']['entries'][0].update({'name': 'a\nb'}),
    lambda l: l['per-boot']['entries'][0].update({'name': 'x' * 256}),
    lambda l: l['per-boot']['entries'][0].update({'mode': 0o10000}),
    lambda l: l['per-boot']['entries'][0].update({'mode': True}),
    lambda l: l['per-boot']['entries'][0].update({'sha256': 'a' * 64}),
    lambda l: l['per-boot']['entries'][0].update({'type': 'fifo'}),
    lambda l: l['per-boot']['entries'][1].update({'link_target': ''}),
    lambda l: l['per-boot']['entries'][1].update({'link_target': '/x\x00'}),
    lambda l: l['per-boot']['entries'][1].update({'target': {'type': 'file', 'mode': 0o755}}),
    lambda l: l['per-boot']['entries'][1].update({'target': {'type': 'symlink', 'mode': 0, 'noexec': None}}),
    lambda l: l['per-boot']['entries'][1].update({'content': '#!/bin/sh'}),
])
def test_controller_rejects_malformed_listings(mutate):
    persistence.validate(_inventory(_bad(lambda l: None)))
    with pytest.raises(ValueError):
        persistence.validate(_inventory(_bad(mutate)))


def test_listing_requires_the_directory_in_scope():
    listing = {'per-boot': {'state': 'absent'}}
    with pytest.raises(ValueError, match='Unscoped'):
        persistence.validate(_inventory(listing, scope=('/etc/cron.d',)))


@pytest.mark.parametrize('over', [False, True])
def test_listing_never_displaces_the_file_receipt(monkeypatch, over):
    import json
    from target import bridge

    listing = {'per-boot': _listed([{'name': 'n%03d' % i, 'type': 'other'} for i in range(200)])}
    inventory = _inventory(listing)
    inventory['entries'] = [{'path': ROOT + '/per-boot/a', 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o755,
                             'size': 1, 'mtime_ns': 1, 'sha256': 'a' * 64}]
    monkeypatch.setattr(bridge, 'rpm_backend', lambda: False)
    monkeypatch.setattr(agent.time, 'time', lambda: 123.0)
    monkeypatch.setattr(agent, 'persistence_inventory', lambda *_: copy.deepcopy(inventory))
    size = len(json.dumps(agent.security_inspect([], cron_jobs=True)))
    monkeypatch.setattr(agent, 'SECURITY_INSPECTION_REPORT_LIMIT', size - 1 if over else size, raising=False)
    result = agent.security_inspect([], cron_jobs=True)['persistence']
    assert result['entries'] == inventory['entries']
    assert ('cloud_init_scripts' in result) is not over


def test_startup_files_api_shows_the_evaluation(admin):
    listing = {'per-boot': _listed([{'name': '10-mount', 'type': 'file', 'mode': 0o755}]),
               'per-instance': {'state': 'absent'}, 'per-once': {'state': 'absent'}}
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1,
                         report={'persistence': _inventory(copy.deepcopy(listing))}))
        s.commit()
    view = admin.get('/api/hosts/one/security/startup-inventory').json()
    assert view['cloud_init']['scripts'][0]['path'] == ROOT + '/per-boot/10-mount'
    assert view['cloud_init']['scripts'][0]['runs_as'] == 'root' and view['cloud_init']['complete']
    later = admin.get('/api/hosts/one/security/startup-inventory?offset=25').json()
    assert 'cloud_init' not in later
