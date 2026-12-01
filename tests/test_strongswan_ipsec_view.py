"""Startup Files evaluation of legacy ipsec.conf updown commands (#1624 increment 9)."""
from __future__ import annotations

import random

import pytest

from app import persistence, startup_inventory
from app import strongswan_ipsec_conf as sic
from target import agent

CONF = '/etc/ipsec.conf'
SITE = '/etc/ipsec.d/site.conf'
RPM_CONF = '/etc/strongswan/ipsec.conf'
RPM_SITE = '/etc/strongswan/ipsec.d/site.conf'
SECRET = 'hunter2-not-real'
MAIN = f'''config setup
\tuniqueids=no

conn %default
\tleftfirewall=no

conn site
\tleft=%defaultroute
\tright=198.51.100.7
\tleftupdown=/usr/local/bin/up.sh "two words" ; logger $PLUTO_VERB
\tpsk={SECRET}
\tauto=start

conn fw
\talso=site
\tleftupdown=
\tleftfirewall=yes
\tauto=add

conn both
\tleftfirewall=yes
\tleftupdown=/bin/true
\tauto=add

conn off
\tleftupdown=/bin/never
\tauto=ignore

include ipsec.d/*.conf
'''
SITE_TEXT = '''conn remote
\tleft=198.51.100.9
\tright=192.0.2.1
\trightupdown=/usr/local/sbin/right.sh
\tauto=route
'''


def _row(path, text=None, kind='regular', report=True):
    text = text or ''
    row = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1, 'sha256': 'a' * 64}
    if kind == 'symlink':
        row = {**{k: v for k, v in row.items() if k != 'sha256'}, 'target': '/elsewhere'}
    elif report and persistence.ipsec_conf_reads(path):
        row['ipsec_conf'] = agent.parse_ipsec_conf(text.encode())
    return row


def _inventory(rows, scope=('/etc/ipsec.conf', '/etc/ipsec.d'), missing=(), state='collected'):
    inventory = {'scope': list(scope), 'state': state, 'entries': rows, 'gaps': [], 'skipped': 0, 'missing_roots': list(missing)}
    persistence.validate(inventory)
    return inventory


def _view(inventory, config=CONF):
    return startup_inventory.ipsec_conf_view(inventory, config)


def _by_name(view):
    return {c['connection']: c for c in view['commands']}


def test_loaded_connections_show_the_local_end_command_firewall_and_ignored_rows():
    view = _view(_inventory([_row(CONF, MAIN), _row(SITE, SITE_TEXT)]))
    rows = _by_name(view)
    assert set(rows) == {'site', 'fw', 'both', 'remote'}  # auto=ignore is not loaded
    assert rows['site']['command'] == '/usr/local/bin/up.sh two words ; logger $PLUTO_VERB'
    assert rows['site']['side'] == 'left' and rows['site']['runs'] and rows['site']['uid'] == 0 and rows['site']['line'] == 10
    assert rows['site']['shell_metacharacters'] == ['$', ';']
    assert rows['fw']['command'] == sic.FIREWALL_COMMAND and rows['fw']['source'] == 'leftfirewall' and rows['fw']['runs']
    assert rows['both']['connection_ignored'] and rows['both']['ignored_reason'] == 'firewall_and_updown' and not rows['both']['runs']
    # Without observed local addresses a specific left end stays unresolved, but both ends' commands are shown.
    assert rows['remote']['side'] is None and not rows['remote']['runs']
    assert rows['remote']['ends']['right']['command'] == '/usr/local/sbin/right.sh'
    assert rows['remote']['ends']['right']['file'] == SITE
    gaps = {g['code']: g for g in view['gaps']}
    assert gaps['ipsec_implementation_not_observed']['blocking']
    assert not gaps['charon_uid_assumed']['blocking'] and not gaps['local_addresses_not_observed']['blocking']
    assert any(g['code'] == 'local_end_unresolved' and g['connection'] == 'remote' for g in view['gaps'])
    assert view['files'] == [CONF, SITE] and view['root_commands'] == [0, 1]
    assert view['origin'] == 'not_assessed' and view['authorizes_response'] is False and view['complete'] is False
    assert SECRET not in repr(view)


def test_view_matches_the_contract_on_the_raw_text():
    view = _view(_inventory([_row(CONF, MAIN), _row(SITE, SITE_TEXT)]))
    raw = sic.evaluate(files={CONF: MAIN, SITE: SITE_TEXT}, directories={'/etc/ipsec.d': ['site.conf']}, config_path=CONF)
    assert [(c['connection'], c['command'], c['runs'], c['side'], c['file'], c['line']) for c in view['commands']] == \
           [(c['connection'], c['command'], c['runs'], c['side'], c['file'], c['line']) for c in raw['commands']]


def test_rpm_layout_reads_ipsec_d_beside_ipsec_conf_without_the_libreswan_gap():
    view = _view(_inventory([_row(RPM_CONF, MAIN), _row(RPM_SITE, SITE_TEXT)], scope=('/etc/strongswan',)), RPM_CONF)
    assert set(_by_name(view)) == {'site', 'fw', 'both', 'remote'} and view['files'] == [RPM_CONF, RPM_SITE]
    assert 'ipsec_implementation_not_observed' not in {g['code'] for g in view['gaps']}


@pytest.mark.parametrize('site', [
    _row(SITE, report=False),                       # older agent: not reported
    {**_row(SITE, SITE_TEXT), 'ipsec_conf': {'parsed': False, 'statements': [], 'truncated': False, 'dropped': 0}},
    _row(SITE, kind='symlink'),
])
def test_unreported_unparsed_and_symlinked_includes_are_blocking_gaps(site):
    view = _view(_inventory([_row(CONF, MAIN), site]))
    assert 'remote' not in _by_name(view)
    assert any(g['code'] == 'file_not_observed' and g['file'] == SITE and g['blocking'] for g in view['gaps'])


def test_direct_include_below_a_recorded_ancestor_link_stays_unobserved():
    # A direct include under /etc/ipsec.d/sub, recorded as a symlink: a retained parsed row below the link is
    # contradictory path evidence, so the include stays a blocking gap whether or not that row is present.
    sub = '/etc/ipsec.d/sub'
    nested = f'{sub}/site.conf'
    main = MAIN.replace('include ipsec.d/*.conf', f'include {nested}')
    for rows in ([_row(CONF, main), _row(sub, kind='symlink')],
                 [_row(CONF, main), _row(sub, kind='symlink'), _row(nested, SITE_TEXT)]):
        view = _view(_inventory(rows))
        assert 'remote' not in _by_name(view)
        assert nested not in view['files']
        assert any(g['code'] == 'file_not_observed' and g['file'] == nested and g['blocking'] for g in view['gaps'])
        assert view['config_complete'] is False


def test_truncated_and_over_limit_rebuilt_files_are_not_evaluated(monkeypatch):
    truncated = _row(SITE, SITE_TEXT)
    truncated['ipsec_conf']['truncated'] = True
    view = _view(_inventory([_row(CONF, MAIN), truncated]))
    assert {'code': 'statements_truncated', 'file': SITE, 'blocking': True} in view['gaps']
    assert any(g['code'] == 'file_not_observed' and g['file'] == SITE for g in view['gaps'])
    real = startup_inventory.ipsec_conf_text
    monkeypatch.setattr(startup_inventory, 'ipsec_conf_text', lambda report: None if report['statements'][0]['op'] == 'conn' and report['statements'][0]['args'] == ['remote'] else real(report))
    view = _view(_inventory([_row(CONF, MAIN), _row(SITE, SITE_TEXT)]))
    assert any(g['code'] == 'rebuilt_text_too_large' and g['file'] == SITE and g['blocking'] for g in view['gaps'])
    assert 'remote' not in _by_name(view)


def test_absent_includes_need_a_complete_collection():
    # A complete collection with an empty ipsec.d: the include matches nothing, no gap.
    view = _view(_inventory([_row(CONF, MAIN)]))
    assert not any(g['code'] in ('directory_not_observed', 'file_not_observed') for g in view['gaps'])
    # A missing ipsec.d root is absent.
    view = _view(_inventory([_row(CONF, MAIN)], missing=('/etc/ipsec.d',)))
    assert not any(g['code'] == 'directory_not_observed' for g in view['gaps'])
    # An incomplete collection or ipsec.d outside the scope leaves the listing unobserved.
    for inventory in (_inventory([_row(CONF, MAIN)], state='incomplete'), _inventory([_row(CONF, MAIN)], scope=('/etc/ipsec.conf',))):
        assert any(g['code'] == 'directory_not_observed' and g['blocking'] for g in _view(inventory)['gaps'])


def test_rejected_configuration_loads_nothing_and_is_reported():
    view = _view(_inventory([_row(CONF, 'conn a\n\talso=gone\n\tleftupdown=/bin/x\n\tauto=add\n')]))
    assert view['commands'] == [] and view['config_rejected']['code'] == 'also_missing'
    assert any(g['code'] == 'config_rejected' and g['blocking'] for g in view['gaps'])


def test_startup_rows_attach_the_view_state_counts_search_and_catalog():
    inventory = _inventory([_row(CONF, MAIN), _row(SITE, SITE_TEXT), _row('/etc/ipsec.d/old.conf', 'conn x\n', report=False),
                            _row('/etc/ipsec.d/private/key.pem', 'k')])
    rows = {}
    for entry in inventory['entries']:
        state = startup_inventory.ipsec_conf_state(entry)
        rows[entry['path']] = state
    assert rows == {CONF: 'parsed', SITE: 'parsed', '/etc/ipsec.d/old.conf': 'not_reported', '/etc/ipsec.d/private/key.pem': None}
    assert 'right.sh' in startup_inventory.ipsec_conf_text_search(inventory['entries'][1])
    labels = {r['id']: r['label'] for r in startup_inventory.catalog_rows(inventory)}
    assert labels['ipsec_conf'].endswith('· 1 parsed file')
    assert labels['ipsec_d'].endswith('· 1 parsed file · not reported by this agent version')


@pytest.mark.parametrize('seed', range(6))
def test_seeded_differential_view_matches_raw_text(seed):
    rng = random.Random(seed)
    for _ in range(60):
        lines = []
        for n in range(rng.randint(1, 4)):
            lines.append(f'conn c{n}')
            for key, values in (('auto', ['add', 'route', 'start', 'ignore', 'bogus']), ('leftfirewall', ['yes', 'no', 'YES']),
                                ('left', ['%any', '192.0.2.1', '%defaultroute']), ('leftupdown', ['/bin/up', '"a b" ; c', '']),
                                ('rightupdown', ['/bin/r']), ('also', [f'c{max(n - 1, 0)}', 'missing'])):
                if rng.random() < 0.5:
                    lines.append(f'\t{key}={rng.choice(values)}')
        text = '\n'.join(lines) + '\n'
        view = _view(_inventory([_row(CONF, text)]))
        raw = sic.evaluate(files={CONF: text}, directories={}, config_path=CONF)
        assert [(c['connection'], c['command'], c['runs'], c['side'], c['connection_ignored']) for c in view['commands']] == \
               [(c['connection'], c['command'], c['runs'], c['side'], c['connection_ignored']) for c in raw['commands']]
        assert (view['config_rejected'] or {}).get('code') == (raw['config_rejected'] or {}).get('code')
