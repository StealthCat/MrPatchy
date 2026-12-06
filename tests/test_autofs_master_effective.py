"""#1375 increment 7: Startup Files evaluates the master map autofs.conf and the environment file select."""
import time

import pytest

from app import autofs_program_maps as apm
from app import persistence, startup_inventory
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

from test_autofs_master_selection import STOCK_CONF, STOCK_ENV

MASTER = persistence.AUTOFS_MASTER
CONF = persistence.AUTOFS_CONF
DEFAULTS, SYSCONFIG = persistence.AUTOFS_ENVIRONMENT_FILES
MASTER_TEXT = '/prog program:/opt/p\n/misc auto.misc\n'


def row(path, kind='regular', **extra):
    return {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 10, 'mtime_ns': 1,
            'sha256': 'a' * 64, **extra}


def master(text=MASTER_TEXT):
    return row(MASTER, autofs={'text': text, 'error': None})


def config(path, text):
    """The row an agent reports: the reduction is computed by the agent's own reducer from the full text."""
    report = agent.reduce_autofs_config(text.encode('utf-8'), path != CONF)
    persistence.validate_autofs_config(report, path)
    return row(path, autofs_config=report)


def inventory(*entries, scope=(MASTER, CONF, DEFAULTS, SYSCONFIG), missing=None, state='collected'):
    present = {MASTER, *(e["path"] for e in entries)}
    if missing is None:
        missing = [p for p in scope if p not in present]
    return {'scope': list(scope), 'entries': [master(), *entries] if not any(e['path'] == MASTER for e in entries)
            else list(entries), 'gaps': [], 'missing_roots': list(missing), 'skipped': 0, 'state': state}


def view(inv, family=None):
    entry = next(e for e in inv['entries'] if e['path'] == MASTER)
    return startup_inventory.autofs_view(entry, inv, family)


def codes(v, blocking=None):
    return {g['code'] for g in v['gaps'] if blocking is None or g['blocking'] is blocking}


def mounts(v):
    return [e['mount_point'] for e in v['entries']]


def test_stock_files_select_auto_master_and_list_it_as_effective():
    v = view(inventory(config(CONF, STOCK_CONF), config(DEFAULTS, STOCK_ENV)), 'debian')
    sel = v['selection']
    # The packaged autofs.conf sets master_map_name = auto.master explicitly.
    assert sel['complete'] is True and sel['source'] == 'autofs.conf' and sel['effective_name'] == MASTER
    assert sel['reads_auto_master'] is True and sel['environment_path'] == DEFAULTS
    assert mounts(v) == ['/prog', '/misc']
    assert not codes(v) & {'autofs_conf_not_observed', 'environment_not_observed', 'precedence_not_verified'}
    # The listed entries are exactly the contract's own result for the default master map.
    direct = apm.evaluate_master(None, files={MASTER: MASTER_TEXT}, stats={MASTER: {'kind': 'regular', 'mode': 0o644}})
    assert [e['resolved'] for e in v['entries']] == [e['resolved'] for e in direct['entries']]
    assert v['complete'] is False and v['authorizes_response'] is False and v['origin'] == 'not_assessed'


def test_absent_configuration_files_in_complete_scope_are_the_default():
    v = view(inventory())
    assert v['selection']['source'] == 'default' and v['selection']['reads_auto_master'] is True
    assert {s['state'] for s in v['selection']['sources']} == {'absent'}
    assert mounts(v) == ['/prog', '/misc']


def test_other_selected_master_map_is_not_listed_as_effective():
    inv = inventory(config(CONF, '[ autofs ]\nmaster_map_name = auto.custom\n'))
    v = view(inv)
    sel = v['selection']
    assert sel['complete'] is True and sel['source'] == 'autofs.conf' and sel['effective_name'] == 'auto.custom'
    assert sel['reads_auto_master'] is False
    assert v['entries'] == [] and v['programs'] == []
    assert any(g['code'] == 'master_file_not_observed' and g['path'] == '/etc/auto.custom' for g in v['gaps'])
    # Search and the catalog follow the selection: /etc/auto.master entries are not effective.
    entry = next(e for e in inv['entries'] if e['path'] == MASTER)
    assert '/prog' not in startup_inventory.autofs_text(entry, inv) and '/prog' in startup_inventory.autofs_text(entry)
    label = next(r['label'] for r in startup_inventory.catalog_rows(inv) if r['id'] == 'autofs')
    assert 'selects auto.custom from autofs.conf · 0 master-map entries' in label


@pytest.mark.parametrize('name', ['auto.master', MASTER])
def test_explicit_auto_master_is_effective(name):
    v = view(inventory(config(CONF, f'master_map_name = {name}\n')))
    assert v['selection']['source'] == 'autofs.conf' and v['selection']['reads_auto_master'] is True
    assert mounts(v) == ['/prog', '/misc']


@pytest.mark.parametrize('conf, state', [
    (row(CONF), 'not_reported'),  # an agent from before increment 6 hashes the file without a reduction
    (row(CONF, kind='symlink'), 'not_followed'),
    (row(CONF, autofs_config={'text': None, 'error': 'binary'}), 'binary'),
    (row(CONF, autofs_config={'text': None, 'error': 'over_limit'}), 'over_limit'),
])
def test_unobserved_autofs_conf_leaves_the_selection_undetermined(conf, state):
    v = view(inventory(conf))
    sel = v['selection']
    assert sel['complete'] is False and sel['source'] == 'undetermined' and sel['reads_auto_master'] is None
    assert sel['sources'][0] == {'path': CONF, 'state': state}
    assert 'autofs_conf_not_observed' in codes(v, True)
    # /etc/auto.master is still listed, as the assumed default, so nothing reported is hidden.
    assert mounts(v) == ['/prog', '/misc']


def test_unreported_file_outside_complete_scope_is_not_assumed_absent():
    v = view(inventory(scope=(MASTER,)))
    assert v['selection']['complete'] is False
    assert [s['state'] for s in v['selection']['sources']] == ['not_in_scope'] * 3
    assert {'autofs_conf_not_observed', 'environment_not_observed'} <= codes(v, True)
    partial = view(inventory(missing=[], state='partial'))
    assert partial['selection']['complete'] is False
    assert partial['selection']['sources'][0]['state'] == 'not_in_scope'


def test_view_without_inventory_keeps_the_blocking_gaps():
    v = startup_inventory.autofs_view(master())
    assert v['selection']['complete'] is False
    assert {'map_paths_not_observed', 'nsswitch_not_observed', 'autofs_conf_not_observed'} <= codes(v, True)


def test_package_family_chooses_the_environment_file():
    env = config(DEFAULTS, 'MASTER_MAP_NAME=auto.other\n')
    # RPM hosts read /etc/sysconfig/autofs, which is absent, so the Debian file does not apply.
    rpm = view(inventory(config(CONF, STOCK_CONF), env), 'rpm')
    assert rpm['selection']['environment_path'] == SYSCONFIG and rpm['selection']['complete'] is True
    assert rpm['selection']['effective_name'] == MASTER
    assert mounts(rpm) == ['/prog', '/misc']
    # Debian hosts read it; its precedence over autofs.conf is not modelled, so the selection is undetermined.
    deb = view(inventory(config(CONF, STOCK_CONF), env), 'debian')
    assert deb['selection']['environment_path'] == DEFAULTS and deb['selection']['complete'] is False
    assert 'precedence_not_verified' in codes(deb, True)
    assert deb['selection']['candidates'] == [MASTER, 'auto.other']
    # Unknown family: the one present file is used.
    unknown = view(inventory(config(CONF, STOCK_CONF), env))
    assert unknown['selection']['environment_path'] == DEFAULTS and unknown['selection']['complete'] is False


def test_matching_environment_and_conf_settings_select_that_map():
    v = view(inventory(config(CONF, 'master_map_name = auto.site\n'), config(SYSCONFIG, 'MASTER_MAP_NAME="auto.site"\n')),
              'rpm')
    assert v['selection']['complete'] is True and v['selection']['effective_name'] == 'auto.site'
    assert v['entries'] == []


def test_both_environment_files_without_a_family_are_ambiguous():
    v = view(inventory(config(CONF, STOCK_CONF), config(DEFAULTS, STOCK_ENV), config(SYSCONFIG, STOCK_ENV)))
    assert v['selection']['complete'] is False and 'environment_file_ambiguous' in codes(v, True)
    assert mounts(v) == ['/prog', '/misc']
    assert view(inventory(config(CONF, STOCK_CONF), config(DEFAULTS, STOCK_ENV), config(SYSCONFIG, STOCK_ENV)),
                'rpm')['selection']['complete'] is True


@pytest.mark.parametrize('reported, unobserved', [(DEFAULTS, SYSCONFIG), (SYSCONFIG, DEFAULTS)])
def test_unobserved_counterpart_environment_file_is_not_assumed_absent(reported, unobserved):
    """Coordinator review: an unknown family with one environment file reported and the other out of scope."""
    inv = inventory(config(CONF, STOCK_CONF), config(reported, STOCK_ENV), scope=(MASTER, CONF, reported))
    v = view(inv)
    sel = v['selection']
    assert {s['path']: s['state'] for s in sel['sources']}[unobserved] == 'not_in_scope'
    assert sel['complete'] is False and sel['source'] == 'undetermined' and sel['reads_auto_master'] is None
    assert sel['effective_name'] is None and sel['master_map_name'] is None
    assert 'environment_file_not_observed' in codes(v, True)
    # /etc/auto.master is still listed as the assumed default.
    assert mounts(v) == ['/prog', '/misc']
    # Proven absent (complete scope, missing root): the single present file is used as before.
    proven = view(inventory(config(CONF, STOCK_CONF), config(reported, STOCK_ENV)))
    assert proven['selection']['complete'] is True and proven['selection']['environment_path'] == reported
    assert 'environment_file_not_observed' not in codes(proven)
    # A known family names its file, so the unobserved counterpart does not matter.
    family = 'debian' if reported == DEFAULTS else 'rpm'
    assert view(inv, family)['selection']['complete'] is True


def test_secret_values_never_reach_the_view():
    secret = 'hunter2-do-not-show'
    v = view(inventory(config(CONF, f'[ autofs ]\nmaster_map_name = auto.master\nauth_conf_file = {secret}\n'),
                       config(DEFAULTS, f'OPTIONS="-p {secret}"\nLDAP_PASSWORD={secret}\n')), 'debian')
    assert secret not in repr(v)


def test_page_rows_search_and_catalog_use_the_host_package_family(admin):
    inv = inventory(config(CONF, STOCK_CONF), config(DEFAULTS, 'MASTER_MAP_NAME=auto.other\n'))
    persistence.validate(inv)
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test', inventory={'package_manager': 'rpm'}))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    page = admin.get('/api/hosts/one/security/startup-inventory').json()
    autofs = next(r for r in page['items'] if r['path'] == MASTER)['autofs']
    # The RPM host reads the absent /etc/sysconfig/autofs, so the Debian file's setting does not apply.
    assert autofs['selection']['environment_path'] == SYSCONFIG and autofs['selection']['family'] == 'rpm'
    assert autofs['selection']['effective_name'] == MASTER and [e['mount_point'] for e in autofs['entries']] == ['/prog', '/misc']
    label = next(r['label'] for r in page['catalog'] if r['id'] == 'autofs')
    assert 'selects /etc/auto.master from autofs.conf · 2 master-map entries' in label
    found = admin.get('/api/hosts/one/security/startup-inventory', params={'q': '/opt/p'}).json()['items']
    assert [r['path'] for r in found] == [MASTER]
