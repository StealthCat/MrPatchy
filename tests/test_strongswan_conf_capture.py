"""Agents capture strongswan.conf so Startup Files can say whether charon loads the updown plugin (#1624 increment 5)."""
import copy
import random
import time

import pytest

from app import persistence, startup_inventory
from app import strongswan_updown as su
from target import agent

CONF = '/etc/swanctl/swanctl.conf'
SITE = '/etc/swanctl/conf.d/site.conf'
SS_CONF = '/etc/strongswan.conf'
SS_D = '/etc/strongswan.d'
RPM_CONF = '/etc/strongswan/swanctl/swanctl.conf'
RPM_SS_CONF = '/etc/strongswan/strongswan.conf'
SECRET = 'S3cr3tRadiusValue'
# Ubuntu 24.04 strongswan-starter/charon-systemd 5.9.13 ship this strongswan.conf and per-plugin drop-ins.
STOCK_CONF = ('# strongswan.conf - strongSwan configuration file\n'
              'charon {\n\tload_modular = yes\n\tplugins {\n\t\tinclude strongswan.d/charon/*.conf\n\t}\n}\n'
              'include strongswan.d/*.conf\n')
UPDOWN = 'updown {\n    # Whether to load the plugin.\n    load = {load}\n}\n'
RADIUS = f'eap-radius {{\n    load = yes\n    secret = {SECRET}\n}}\n'
CHARON = 'charon {\n    user = strongswan\n}\n'
SWANCTL = 'include conf.d/*.conf\n'
SITE_TEXT = 'connections { site { children { net { updown = /usr/local/sbin/fw-up.sh } } } }\n'


def _row(path, text, kind='regular'):
    row = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1, 'sha256': 'a' * 64}
    if kind == 'regular' and persistence.swanctl_reads(path):
        row['strongswan'] = agent.reduce_strongswan(path, text.encode())
    return row


def _debian(texts, missing=('/etc/strongswan',)):
    return {'scope': ['/etc/swanctl', '/etc/strongswan', SS_CONF, SS_D], 'state': 'collected',
            'entries': [_row(p, t) for p, t in texts.items()], 'gaps': [], 'skipped': 0, 'missing_roots': list(missing)}


def _stock(load='yes', **extra):
    texts = {CONF: SWANCTL, SITE: SITE_TEXT, SS_CONF: STOCK_CONF, SS_D + '/charon.conf': CHARON,
             SS_D + '/charon/updown.conf': UPDOWN.replace('{load}', load), SS_D + '/charon/eap-radius.conf': RADIUS}
    texts.update(extra)
    return texts


def _view(inventory, config=CONF):
    persistence.validate(inventory)
    return startup_inventory.strongswan_view(inventory, config)


def test_agent_captures_stock_strongswan_conf_and_keeps_only_load_values(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    etc = tmp_path / 'etc'
    (etc / 'swanctl' / 'conf.d').mkdir(parents=True)
    (etc / 'strongswan.d' / 'charon').mkdir(parents=True)
    (etc / 'swanctl' / 'swanctl.conf').write_text(SWANCTL)
    (etc / 'swanctl' / 'conf.d' / 'site.conf').write_text(SITE_TEXT.replace('/usr/local/sbin/fw-up.sh', f'/usr/bin/touch {marker}'))
    (etc / 'strongswan.conf').write_text(STOCK_CONF)
    (etc / 'strongswan.d' / 'charon.conf').write_text(CHARON)
    (etc / 'strongswan.d' / 'charon' / 'updown.conf').write_text(UPDOWN.replace('{load}', 'yes'))
    (etc / 'strongswan.d' / 'charon' / 'eap-radius.conf').write_text(RADIUS)
    (etc / 'strongswan.d' / 'README').write_text(f'load = {SECRET}\n')
    roots = (str(etc / 'swanctl'), str(etc / 'strongswan.d'), str(etc / 'strongswan'))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', roots)
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(etc / 'strongswan.conf'),))
    monkeypatch.setattr(agent, 'SWANCTL_DIRS', (str(etc / 'swanctl'),))
    monkeypatch.setattr(agent, 'STRONGSWAN_CONF_FILES', (str(etc / 'strongswan.conf'),))
    monkeypatch.setattr(agent, 'STRONGSWAN_CONF_DIRS', (str(etc / 'strongswan.d'),))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert not marker.exists() and SECRET not in repr(result)
    rows = {r['path']: r for r in result['entries']}
    radius = rows[str(etc / 'strongswan.d' / 'charon' / 'eap-radius.conf')]['strongswan']
    assert [(s['key'], s['value']) for s in radius['statements'] if s['op'] == 'set'] == [('load', 'yes'), ('secret', None)]
    assert radius['dropped'] == 1
    # Only *.conf files are reduced; the README is hashed only.
    assert 'strongswan' not in rows[str(etc / 'strongswan.d' / 'README')]
    inventory = eval(repr(result).replace(str(etc), '/etc'))  # noqa: S307 - repr of plain literals produced above
    inventory['scope'] = ['/etc/swanctl', '/etc/strongswan', SS_CONF, SS_D]
    view = _view(inventory)
    assert view['updown_plugin']['state'] == 'loaded' and view['updown_plugin']['reason'] == 'plugin_load_true'
    assert view['updown_plugin']['mode'] == 'modular'
    assert view['updown_plugin']['plugin_load'] == {'setting': 'charon.plugins.updown.load', 'value': 'yes',
                                                    'file': SS_D + '/charon/updown.conf', 'line': 3}
    assert view['config_complete'] and [c['plugin_loaded'] for c in view['commands']] == [True]
    assert view['root_commands'] == [0] and not any(g['blocking'] for g in view['gaps'])
    assert 'strongswan_conf_not_reported' not in {g['code'] for g in view['gaps']}


def test_disabled_updown_plugin_means_no_command_runs():
    view = _view(_debian(_stock(load='no')))
    assert view['updown_plugin']['state'] == 'not_loaded' and view['updown_plugin']['reason'] == 'plugin_load_false'
    assert [(c['command'], c['runs'], c['plugin_loaded']) for c in view['commands']] == [('/usr/local/sbin/fw-up.sh', False, False)]
    assert view['root_commands'] == [] and view['config_complete']
    assert {'code': 'updown_plugin_not_loaded', 'reason': 'plugin_load_false'} in view['notes']


def test_absent_strongswan_conf_means_charon_does_not_start():
    texts = _stock()
    del texts[SS_CONF]
    view = _view(_debian(texts, missing=('/etc/strongswan', SS_CONF)))
    assert view['updown_plugin']['state'] == 'not_loaded' and view['updown_plugin']['reason'] == 'strongswan_conf_absent'
    assert view['root_commands'] == []


def test_missing_drop_in_directory_includes_nothing():
    texts = {CONF: SWANCTL, SITE: SITE_TEXT, SS_CONF: STOCK_CONF}
    view = _view(_debian(texts, missing=('/etc/strongswan', SS_D)))
    # Modular loading with no plugins.updown.load: native charon does not load the plugin.
    assert view['updown_plugin']['state'] == 'not_loaded' and view['updown_plugin']['reason'] == 'plugin_load_unset'
    assert view['config_complete']


def test_unobserved_drop_in_keeps_the_plugin_unknown_and_blocking():
    inventory = _debian(_stock())
    bad = next(e for e in inventory['entries'] if e['path'] == SS_D + '/charon/updown.conf')
    bad['strongswan'] = agent.reduce_strongswan(bad['path'], b'updown { load = yes }\x00')
    view = _view(inventory)
    assert view['updown_plugin']['state'] == 'unknown' and not view['config_complete']
    assert any(g['code'] == 'file_not_observed' and g['file'] == SS_D + '/charon/updown.conf' and g['blocking'] for g in view['gaps'])
    # The command is still listed: it runs if the plugin loads.
    assert [(c['runs'], c['plugin_loaded']) for c in view['commands']] == [(True, None)]


def test_redacted_deciding_load_value_keeps_the_plugin_unknown_and_blocking():
    # Review of fd5a223: a reduced statement whose value the agent redacted is not the original text, so a
    # decision reached from it must not read as complete.
    inventory = _debian(_stock(load='no'))
    drop = next(e for e in inventory['entries'] if e['path'] == SS_D + '/charon/updown.conf')
    statement = next(s for s in drop['strongswan']['statements'] if s['op'] == 'set' and s['key'] == 'load')
    statement['redacted'] = True
    view = _view(inventory)
    assert view['updown_plugin']['state'] == 'unknown' and not view['config_complete']
    gap = next(g for g in view['gaps'] if g['code'] == 'strongswan_conf_value_redacted')
    assert gap['blocking'] and gap['file'] == SS_D + '/charon/updown.conf' and gap['line'] == 3 and gap['setting'] == 'load'
    assert [(c['runs'], c['plugin_loaded']) for c in view['commands']] == [(True, None)]


def test_agent_redacted_load_value_does_not_decide_not_loaded():
    # Without redaction tracking, 'no --password [REDACTED]' is not a boolean and reads as not loaded, complete.
    inventory = _debian(_stock(load='no --password hunter2'))
    drop = next(e for e in inventory['entries'] if e['path'] == SS_D + '/charon/updown.conf')
    assert any(s.get('redacted') for s in drop['strongswan']['statements']) and 'hunter2' not in repr(inventory)
    view = _view(inventory)
    assert view['updown_plugin']['state'] == 'unknown' and not view['config_complete'] and view['root_commands'] == [0]
    assert any(g['code'] == 'strongswan_conf_value_redacted' and g['blocking'] for g in view['gaps'])


def test_redacted_value_that_does_not_decide_keeps_the_decision():
    radius = RADIUS.replace('load = yes', 'load = yes --token abc')
    view = _view(_debian(_stock(**{SS_D + '/charon/eap-radius.conf': radius})))
    assert view['updown_plugin']['state'] == 'loaded' and view['config_complete']
    assert 'strongswan_conf_value_redacted' not in {g['code'] for g in view['gaps']}


def test_incomplete_collection_keeps_the_plugin_unknown():
    inventory = _debian(_stock())
    inventory['state'] = 'incomplete'
    inventory['gaps'] = ['/etc/strongswan.d/x: PermissionError']
    inventory['skipped'] = 1
    view = _view(inventory)
    assert view['updown_plugin']['state'] == 'unknown' and not view['config_complete']


def test_rpm_layout_reads_strongswan_conf_beside_swanctl():
    texts = {RPM_CONF: SWANCTL, '/etc/strongswan/swanctl/conf.d/site.conf': SITE_TEXT,
             RPM_SS_CONF: STOCK_CONF, '/etc/strongswan/strongswan.d/charon/updown.conf': UPDOWN.replace('{load}', '0')}
    inventory = _debian(texts, missing=('/etc/swanctl', SS_CONF, SS_D))
    view = _view(inventory, RPM_CONF)
    assert view['updown_plugin']['config_path'] == RPM_SS_CONF
    assert view['updown_plugin']['state'] == 'not_loaded' and view['updown_plugin']['reason'] == 'plugin_load_false'
    assert view['root_commands'] == []


def test_older_rpm_agent_strongswan_conf_without_statements_is_not_assessed():
    texts = {RPM_CONF: SWANCTL, '/etc/strongswan/swanctl/conf.d/site.conf': SITE_TEXT, RPM_SS_CONF: STOCK_CONF}
    inventory = _debian(texts, missing=('/etc/swanctl',))
    inventory['scope'] = ['/etc/swanctl', '/etc/strongswan']
    old = next(e for e in inventory['entries'] if e['path'] == RPM_SS_CONF)
    del old['strongswan']
    assert startup_inventory.strongswan_state(old) == 'not_reported'
    view = _view(inventory, RPM_CONF)
    assert view['updown_plugin'] == {'state': 'not_assessed'}
    gap = next(g for g in view['gaps'] if g['code'] == 'strongswan_conf_not_reported')
    assert gap['blocking'] is False and gap['file'] == RPM_SS_CONF
    assert [c['plugin_loaded'] for c in view['commands']] == [None] and view['root_commands'] == [0]


def test_validator_keeps_values_only_for_the_file_family():
    conf = agent.reduce_strongswan(SS_CONF, b'charon { load_modular = yes\n plugins { updown { load = 1 } } }\n')
    assert persistence.validate_swanctl(conf, SS_CONF)
    swanctl = agent.reduce_strongswan(SITE, SITE_TEXT.encode())
    assert persistence.validate_swanctl(swanctl, SITE)
    # A strongswan.conf report may not retain updown text, and a swanctl report may not retain load values.
    leak = copy.deepcopy(conf)
    leak['statements'].append({'line': 3, 'op': 'set', 'key': 'updown', 'value': '/bin/x', 'redacted': False})
    with pytest.raises(ValueError):
        persistence.validate_swanctl(leak, SS_CONF)
    with pytest.raises(ValueError):
        persistence.validate_swanctl(conf, SITE)
    # Only *.conf drop-ins and the two strongswan.conf paths are read.
    for path in (SS_D + '/README', '/etc/strongswan.conf.bak', '/etc/strongswan.d.old/x.conf'):
        assert not persistence.swanctl_reads(path) and not agent.swanctl_reads(path)
    for path in (SS_CONF, RPM_SS_CONF, SS_D + '/charon/updown.conf', '/etc/strongswan/strongswan.d/a.conf'):
        assert persistence.strongswan_conf_reads(path) and agent.strongswan_conf_reads(path)


@pytest.mark.parametrize('stored', [[SS_CONF], [SS_D], [SS_D + '/charon/updown.conf', SS_CONF]])
def test_stored_custom_paths_are_promoted_and_covered_once(stored):
    builtin = agent.validate_custom_paths([])
    assert SS_CONF in builtin and SS_D in builtin
    assert agent.validate_custom_paths(stored) == builtin


def test_earlier_baseline_lists_the_new_paths_as_newly_covered():
    before = {'scope': ['/etc/cron.d', '/etc/swanctl', '/etc/strongswan'], 'state': 'collected', 'entries': [],
              'gaps': [], 'skipped': 0, 'missing_roots': ['/etc/swanctl', '/etc/strongswan']}
    after = copy.deepcopy(before)
    after['scope'] += [SS_CONF, SS_D]
    after['entries'] = [_row(SS_CONF, STOCK_CONF)]
    after['missing_roots'].append(SS_D)
    result = persistence.compare(before, after)
    assert result['state'] == 'compared' and result['changes'] == [] and set(result['newly_in_scope']) == {SS_CONF, SS_D}
    assert 'strongswan' not in persistence.metadata(after['entries'][0])


def test_catalog_counts_parsed_strongswan_conf_files():
    rows = {r['id']: r for r in startup_inventory.catalog_rows(_debian(_stock()))}
    assert rows['strongswan_conf']['label'].endswith('· 1 parsed file')
    assert rows['strongswan_conf_d']['label'].endswith('· 3 parsed files')


_KEYS = ['load_modular = yes', 'load_modular = no', 'load_modular = 1', 'load = updown', 'load = aes sha1 updown!',
         'load = aes', 'load = ""']
_PLUGIN = ['load = yes', 'load = no', 'load = 0', 'load = 7', 'load = maybe', 'load = 99999999999', '']


def test_seeded_differential_rebuilt_text_decides_like_raw_text():
    rng = random.Random(1624)
    for _ in range(600):
        lines = rng.sample(_KEYS, rng.randint(0, 3))
        plugin = rng.choice(_PLUGIN)
        section = rng.choice(['charon', 'charon-systemd'])
        body = '\n'.join(lines) + f'\nplugins {{\n  updown {{\n    {plugin}\n  }}\n  include strongswan.d/charon/*.conf\n}}\n'
        conf = f'{section} {{\n{body}}}\n' + ('include strongswan.d/*.conf\n' if rng.random() < 0.5 else '')
        drop = UPDOWN.replace('{load}', rng.choice(['yes', 'no', '2'])) if rng.random() < 0.5 else None
        texts = {CONF: SWANCTL, SITE: SITE_TEXT, SS_CONF: conf}
        raw_files = dict(texts)
        directories = {SS_D: [], SS_D + '/charon': [], '/etc/swanctl/conf.d': ['site.conf']}
        if drop is not None:
            texts[SS_D + '/charon/updown.conf'] = drop
            raw_files[SS_D + '/charon/updown.conf'] = drop
            directories = {SS_D: ['charon'], SS_D + '/charon': ['updown.conf'], '/etc/swanctl/conf.d': ['site.conf']}
        raw = su.evaluate(files=raw_files, directories=directories, config_path=CONF, strongswan_conf_path=SS_CONF)
        view = _view(_debian(texts))
        for key in ('state', 'reason', 'mode'):
            assert view['updown_plugin'].get(key) == raw['updown_plugin'].get(key), (conf, drop)
        assert [c['runs'] for c in view['commands']] == [c['runs'] for c in raw['commands']], (conf, drop)
        assert view['config_complete'] == raw['complete'], (conf, drop)
