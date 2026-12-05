"""Whether the charon that strongSwan starter launches loads the updown plugin, for legacy ipsec.conf rows (#1624 increment 10)."""
from __future__ import annotations

import pytest

from app import persistence, startup_inventory
from app import strongswan_updown as su
from target import agent

CONF = '/etc/ipsec.conf'
RPM_CONF = '/etc/strongswan/ipsec.conf'
SS_CONF = '/etc/strongswan.conf'
SS_D = '/etc/strongswan.d'
RPM_SS_CONF = '/etc/strongswan/strongswan.conf'
IPSEC = 'conn site\n\tleft=%defaultroute\n\tright=198.51.100.7\n\tleftupdown=/usr/local/bin/up.sh\n\tauto=start\n'
# Ubuntu 24.04 strongswan-starter 5.9.13 ships this strongswan.conf and per-plugin drop-ins.
STOCK_CONF = ('charon {\n\tload_modular = yes\n\tplugins {\n\t\tinclude strongswan.d/charon/*.conf\n\t}\n}\n'
              'include strongswan.d/*.conf\n')
UPDOWN = 'updown {\n    load = {load}\n}\n'
# charon-systemd reads its own section first and falls back to charon; starter's charon reads only charon.
SPLIT = ('charon {\n\tload_modular = yes\n\tplugins {\n\t\tupdown {\n\t\t\tload = no\n\t\t}\n\t}\n}\n'
         'charon-systemd {\n\tplugins {\n\t\tupdown {\n\t\t\tload = yes\n\t\t}\n\t}\n}\n')
DEBIAN_SCOPE = (CONF, '/etc/ipsec.d', SS_CONF, SS_D, '/etc/swanctl', '/etc/strongswan')


def _row(path, text):
    row = {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1, 'sha256': 'a' * 64}
    if persistence.ipsec_conf_reads(path):
        row['ipsec_conf'] = agent.parse_ipsec_conf(text.encode())
    elif persistence.swanctl_reads(path):
        row['strongswan'] = agent.reduce_strongswan(path, text.encode())
    return row


def _inventory(texts, scope=DEBIAN_SCOPE, missing=('/etc/ipsec.d', '/etc/swanctl', '/etc/strongswan')):
    inventory = {'scope': list(scope), 'state': 'collected', 'entries': [_row(p, t) for p, t in texts.items()],
                 'gaps': [], 'skipped': 0, 'missing_roots': list(missing)}
    persistence.validate(inventory)
    return inventory


def _stock(load):
    return {CONF: IPSEC, SS_CONF: STOCK_CONF, SS_D + '/charon/updown.conf': UPDOWN.replace('{load}', load)}


def _view(inventory, config=CONF):
    return startup_inventory.ipsec_conf_view(inventory, config)


def _codes(items):
    return {i['code'] for i in items}


def test_loaded_plugin_confirms_rows_and_drops_the_not_assessed_note():
    view = _view(_inventory(_stock('yes')))
    plugin = view['updown_plugin']
    assert (plugin['state'], plugin['reason'], plugin['mode']) == ('loaded', 'plugin_load_true', 'modular')
    assert plugin['plugin_load'] == {'setting': 'charon.plugins.updown.load', 'value': 'yes', 'file': SS_D + '/charon/updown.conf', 'line': 2}
    assert [(c['command'], c['runs'], c['plugin_loaded']) for c in view['commands']] == [('/usr/local/bin/up.sh', True, True)]
    assert view['root_commands'] == [0] and view['config_complete'] is True
    assert 'updown_plugin_load_not_assessed' not in _codes(view['notes'])
    assert not {'strongswan_conf_not_reported'} & _codes(view['gaps'])
    assert view['authorizes_response'] is False and view['origin'] == 'not_assessed'


def test_disabled_plugin_means_no_ipsec_conf_command_runs():
    view = _view(_inventory(_stock('no')))
    assert (view['updown_plugin']['state'], view['updown_plugin']['reason']) == ('not_loaded', 'plugin_load_false')
    assert [(c['runs'], c['plugin_loaded']) for c in view['commands']] == [(False, False)]
    assert view['root_commands'] == []
    assert {'code': 'updown_plugin_not_loaded', 'reason': 'plugin_load_false'} in view['notes']


def test_starter_charon_ignores_charon_systemd_settings_that_swanctl_daemon_reads():
    texts = {CONF: IPSEC, SS_CONF: SPLIT}
    ipsec = _view(_inventory(texts))
    assert (ipsec['updown_plugin']['state'], ipsec['updown_plugin']['plugin_load']['setting']) == ('not_loaded', 'charon.plugins.updown.load')
    assert [c['runs'] for c in ipsec['commands']] == [False]
    swanctl = su.updown_plugin_decision(files={SS_CONF: SPLIT}, strongswan_conf_path=SS_CONF)
    assert swanctl['updown_plugin']['state'] == 'loaded'
    assert swanctl['updown_plugin']['plugin_load']['setting'] == 'charon-systemd.plugins.updown.load'
    charon = su.updown_plugin_decision(files={SS_CONF: SPLIT}, strongswan_conf_path=SS_CONF, daemon='charon')
    assert charon['updown_plugin']['state'] == 'not_loaded' and charon['authorizes_response'] is False


def test_charon_systemd_only_modular_flag_does_not_switch_starter_charon_to_modular():
    text = 'charon-systemd {\n\tload_modular = yes\n}\n'
    charon = su.updown_plugin_decision(files={SS_CONF: text}, strongswan_conf_path=SS_CONF, daemon='charon')['updown_plugin']
    systemd = su.updown_plugin_decision(files={SS_CONF: text}, strongswan_conf_path=SS_CONF)['updown_plugin']
    assert (charon['state'], charon['mode'], charon['reason']) == ('loaded', 'static', 'built_in_plugin_list')
    assert (systemd['state'], systemd['mode'], systemd['reason']) == ('not_loaded', 'modular', 'plugin_load_unset')


def test_unknown_daemon_is_rejected():
    with pytest.raises(ValueError):
        su.updown_plugin_decision(files={}, strongswan_conf_path=SS_CONF, daemon='pluto')


def test_older_agent_scope_leaves_the_plugin_not_assessed_and_rows_unchanged():
    view = _view(_inventory({CONF: IPSEC}, scope=(CONF, '/etc/ipsec.d'), missing=('/etc/ipsec.d',)))
    assert view['updown_plugin'] == {'state': 'not_assessed'}
    assert [(c['runs'], c['plugin_loaded']) for c in view['commands']] == [(True, None)]
    gap = next(g for g in view['gaps'] if g['code'] == 'strongswan_conf_not_reported')
    assert gap['blocking'] is False and gap['file'] == SS_CONF
    assert 'updown_plugin_load_not_assessed' in _codes(view['notes'])


def test_unobserved_include_leaves_the_plugin_unknown_without_overriding_rows():
    # strongswan.d is out of scope for completeness (an incomplete collection), so the include cannot be listed.
    inventory = _inventory(_stock('no'), missing=('/etc/ipsec.d', '/etc/swanctl', '/etc/strongswan'))
    inventory['state'] = 'partial'
    view = _view(inventory)
    assert view['updown_plugin']['state'] == 'unknown'
    assert [(c['runs'], c['plugin_loaded']) for c in view['commands']] == [(True, None)]
    assert any(g['blocking'] and g['code'] == 'directory_not_observed' for g in view['gaps'])
    assert view['config_complete'] is False


def test_absent_strongswan_conf_means_charon_does_not_start():
    view = _view(_inventory({CONF: IPSEC}, missing=('/etc/ipsec.d', '/etc/swanctl', '/etc/strongswan', SS_CONF, SS_D)))
    assert (view['updown_plugin']['state'], view['updown_plugin']['reason']) == ('not_loaded', 'strongswan_conf_absent')
    assert [c['runs'] for c in view['commands']] == [False] and view['root_commands'] == []


def test_redacted_deciding_value_is_a_blocking_gap():
    inventory = _inventory(_stock('no'))
    for entry in inventory['entries']:
        if entry['path'] == SS_D + '/charon/updown.conf':
            for item in entry['strongswan']['statements']:
                if item['op'] == 'set' and item['key'] == 'load':
                    item['redacted'] = True
    view = _view(inventory)
    assert view['updown_plugin']['state'] == 'unknown'
    assert [(c['runs'], c['plugin_loaded']) for c in view['commands']] == [(True, None)]
    gap = next(g for g in view['gaps'] if g['code'] == 'strongswan_conf_value_redacted')
    assert gap['blocking'] and gap['file'] == SS_D + '/charon/updown.conf'


def test_rpm_family_ipsec_conf_reads_rpm_strongswan_conf():
    texts = {RPM_CONF: IPSEC, RPM_SS_CONF: 'charon {\n\tload_modular = yes\n\tplugins {\n\t\tupdown {\n\t\t\tload = no\n\t\t}\n\t}\n}\n'}
    view = _view(_inventory(texts, scope=('/etc/strongswan',), missing=()), RPM_CONF)
    assert view['updown_plugin']['config_path'] == RPM_SS_CONF
    assert view['updown_plugin']['state'] == 'not_loaded'
    assert [c['runs'] for c in view['commands']] == [False]
