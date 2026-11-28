"""Whether charon-systemd loads the updown plugin, from strongswan.conf (#1624 increment 4).

Every case replays a native run of Ubuntu 24.04 charon-systemd 5.9.13-2ubuntu4.24.04.5 with
the packaged /etc/strongswan.conf and /etc/strongswan.d tree plus the text shown, reading the
daemon's ``loaded plugins:`` log line (``charon-systemd.filelog.stderr``)."""
from __future__ import annotations

import pytest

from app import strongswan_updown as su

SWANCTL = '/etc/swanctl/swanctl.conf'
SC = '/etc/strongswan.conf'
PACKAGED = ('charon {\n\tload_modular = yes\n\tplugins {\n\t\tinclude strongswan.d/charon/*.conf\n\t}\n}\n\n'
            'include strongswan.d/*.conf\n')
UPDOWN_CONF = 'updown {\n    # dns_handler = no\n    load = yes\n}\n'
CHILD = ('connections {\n site {\n  children {\n   net {\n    updown = /usr/local/sbin/up.sh\n   }\n  }\n'
         ' }\n}\n')
LIST = 'random nonce openssl kernel-netlink socket-default vici'


def evaluate(extra: str = '', *, updown_conf: bool = True, packaged: str = PACKAGED, **files):
    captured = {SWANCTL: CHILD, SC: packaged + extra,
                '/etc/strongswan.d/charon-systemd.conf': 'charon-systemd {\n journal {\n }\n}\n',
                '/etc/strongswan.d/swanctl.conf': 'swanctl {\n}\n', **files}
    names = ['updown.conf'] if updown_conf else []
    if updown_conf:
        captured['/etc/strongswan.d/charon/updown.conf'] = UPDOWN_CONF
    directories = {'/etc/strongswan.d': ['charon', 'charon-systemd.conf', 'swanctl.conf'],
                   '/etc/strongswan.d/charon': names}
    return su.evaluate(files=captured, directories=directories, strongswan_conf_path=SC)


def loaded(result) -> bool | None:
    state = result['updown_plugin']['state']
    runs = [row['runs'] for row in result['commands']]
    if state == 'loaded':
        assert runs == [True]
    elif state == 'not_loaded':
        assert runs == [False] and result['commands'][0]['plugin_loaded'] is False
    return {'loaded': True, 'not_loaded': False}.get(state)


def test_packaged_configuration_loads_updown_through_the_section_scoped_include():
    result = evaluate()
    assert result['complete'] and loaded(result) is True
    plugin = result['updown_plugin']
    assert plugin['mode'] == 'modular' and plugin['reason'] == 'plugin_load_true'
    assert plugin['plugin_load'] == {'setting': 'charon.plugins.updown.load', 'value': 'yes',
                                     'file': '/etc/strongswan.d/charon/updown.conf', 'line': 3}
    assert plugin['files'] == [SC, '/etc/strongswan.d/charon/updown.conf', '/etc/strongswan.d/charon-systemd.conf',
                               '/etc/strongswan.d/swanctl.conf']


# Native: values after the packaged updown.conf, which a later section merge overrides.
@pytest.mark.parametrize('value,expected', [
    ('no', False), ('false', False), ('0', False), ('off', False), ('disabled', False), ('NO', False),
    ('yes', True), ('true', True), ('1', True), ('2', True), ('enabled', True), ('YES', True), ('Enabled', True),
    ('on', False), ('garbage', False), ('""', False), ('-1', True), ('0x1', True), ('0x0', False), ('010', True),
    ('00', False), ('2x', False), ('+1', True), ('1.5', False), ('" 1"', True), ('"yes "', False), ('"1 "', False),
])
def test_modular_plugin_load_values_match_native(value, expected):
    assert loaded(evaluate(f'charon {{ plugins {{ updown {{ load = {value} }} }} }}\n')) is expected


def test_integer_beyond_c_int_is_a_blocking_gap():
    # Native 99999999999999999999 did not load; values outside a C int are not modelled.
    result = evaluate('charon { plugins { updown { load = 99999999999999999999 } } }\n')
    assert result['updown_plugin']['state'] == 'unknown' and not result['complete']
    assert [g['code'] for g in result['gaps']] == ['plugin_load_value_out_of_range']
    assert result['commands'][0]['runs'] and result['commands'][0]['plugin_loaded'] is None


def test_missing_load_key_means_not_loaded_when_modular():
    assert loaded(evaluate(updown_conf=False)) is False
    result = evaluate('charon { plugins { updown { dns_handler = no } } }\n', updown_conf=False)
    assert loaded(result) is False and result['updown_plugin']['reason'] == 'plugin_load_unset'
    assert {'code': 'updown_plugin_not_loaded', 'reason': 'plugin_load_unset'} in result['notes']


def test_charon_systemd_namespace_wins_key_by_key():
    assert loaded(evaluate('charon-systemd { plugins { updown { load = no } } }\n')) is False
    result = evaluate('charon-systemd { plugins { updown { load = yes } } }\ncharon { plugins { updown { load = no } } }\n')
    assert loaded(result) is True and result['updown_plugin']['plugin_load']['setting'] == 'charon-systemd.plugins.updown.load'
    # A charon-systemd section without the key falls back to charon's key.
    assert loaded(evaluate('charon-systemd { plugins { updown { dns_handler = yes } } }\n'
                           'charon { plugins { updown { load = no } } }\n')) is False
    # charon-systemd.load_modular = yes beats charon.load_modular = no.
    assert loaded(evaluate('charon-systemd { load_modular = yes }\ncharon { load_modular = no }\n', updown_conf=False)) is False


@pytest.mark.parametrize('value', ['no', '0', 'garbage', 'on'])
def test_load_modular_other_than_true_uses_the_built_in_list(value):
    result = evaluate(f'charon {{ load_modular = {value} }}\n', updown_conf=False)
    assert loaded(result) is True and result['updown_plugin']['mode'] == 'static'
    assert result['updown_plugin']['reason'] == 'built_in_plugin_list'


def test_unset_load_modular_uses_the_built_in_list():
    result = evaluate(packaged=PACKAGED.replace('\tload_modular = yes\n', ''), updown_conf=False)
    assert loaded(result) is True and result['updown_plugin']['mode'] == 'static'


@pytest.mark.parametrize('value,expected', [
    ('no', False), ('false', False), ('disabled', False), ('0', False),
    ('00', True), ('0x0', True), ('2x', True), ('""', True), ('-1', True), ('on', True), ('garbage', True), ('yes', True),
])
def test_static_loading_drops_updown_only_for_a_false_word(value, expected):
    result = evaluate(f'charon {{ load_modular = no\n plugins {{ updown {{ load = {value} }} }} }}\n', updown_conf=False)
    assert loaded(result) is expected


def test_modular_loading_ignores_the_load_list():
    assert loaded(evaluate(f'charon {{ load = {LIST} }}\n')) is True


def test_static_load_list_decides_membership():
    assert loaded(evaluate(f'charon {{ load_modular = no\n load = {LIST} }}\n')) is False
    assert loaded(evaluate(f'charon {{ load_modular = no\n load = {LIST} updown }}\n', updown_conf=False)) is True
    assert loaded(evaluate(f'charon {{ load_modular = no\n load = {LIST} updown! }}\n')) is True
    assert loaded(evaluate(f'charon {{ load_modular = no\n load = {LIST} xupdown }}\n')) is False
    assert loaded(evaluate(f'charon {{ load_modular = no\n load = "{LIST} UPDOWN" }}\n')) is False
    assert loaded(evaluate(f'charon {{ load_modular = no\n load = {LIST} updown\n plugins {{ updown {{ load = no }} }} }}\n')) is False
    result = evaluate(f'charon {{ load_modular = no }}\ncharon-systemd {{ load = {LIST} }}\n')
    assert loaded(result) is False and result['updown_plugin']['reason'] == 'not_in_load_list'
    assert result['updown_plugin']['load_list']['setting'] == 'charon-systemd.load'
    assert loaded(evaluate(f'charon {{ load_modular = no\n load = {LIST} }}\ncharon-systemd {{ load = {LIST} updown }}\n')) is True


def test_comma_is_part_of_a_plugin_name():
    names = LIST.replace(' ', ',') + ',updown'
    assert loaded(evaluate(f'charon {{ load_modular = no\n load = {names} }}\n')) is False
    assert loaded(evaluate(f'charon {{ load_modular = no\n load = {LIST.replace(" vici", "")} vici,updown }}\n')) is False


def test_absent_strongswan_conf_means_charon_does_not_start():
    # Native: "abort initialization due to invalid configuration".
    result = su.evaluate(files={SWANCTL: CHILD, SC: None}, strongswan_conf_path=SC)
    assert loaded(result) is False and result['updown_plugin']['reason'] == 'strongswan_conf_absent'
    assert result['complete']


def test_unobserved_or_unparsed_strongswan_conf_is_unknown_and_blocking():
    result = su.evaluate(files={SWANCTL: CHILD}, strongswan_conf_path=SC)
    assert result['updown_plugin']['state'] == 'unknown' and not result['complete']
    assert {'code': 'file_not_observed', 'blocking': True, 'file': SC} in result['gaps']
    result = su.evaluate(files={SWANCTL: CHILD, SC: 'charon {\n'}, strongswan_conf_path=SC)
    assert result['updown_plugin']['state'] == 'unknown' and not result['complete']
    result = su.evaluate(files={SWANCTL: CHILD, SC: PACKAGED}, directories={}, strongswan_conf_path=SC)
    assert result['updown_plugin']['state'] == 'unknown'
    assert {g['code'] for g in result['gaps']} == {'directory_not_observed'}
    assert result['commands'][0]['runs'] and result['commands'][0]['plugin_loaded'] is None


def test_without_strongswan_conf_path_plugin_load_stays_not_assessed():
    result = su.evaluate(files={SWANCTL: CHILD})
    assert result['updown_plugin'] == {'state': 'not_assessed'}
    assert {'code': 'updown_plugin_load_not_assessed'} in result['notes']
    assert result['commands'][0]['runs'] and result['commands'][0]['plugin_loaded'] is None


def test_plugin_state_changes_the_command_fingerprint():
    assert evaluate()['command_sha256'] != evaluate('charon { plugins { updown { load = no } } }\n')['command_sha256']
    assert evaluate()['command_sha256'] == su.evaluate(files={SWANCTL: CHILD})['command_sha256']
    assert evaluate('charon { plugins { updown { load = no } } }\n')['root_commands'] == []
    assert evaluate()['authorizes_response'] is False


def test_strongswan_conf_gap_counts_even_when_swanctl_reported_the_same_gap():
    # Both readers exceed MAX_FILES; the deduplicated gap must still leave the plugin unknown.
    names = [f'{i:04}.conf' for i in range(su.MAX_FILES + 5)]
    files = {SWANCTL: CHILD + 'include /etc/many/*.conf\n', SC: 'include /etc/many/*.conf\n'}
    files.update({f'/etc/many/{name}': '' for name in names})
    result = su.evaluate(files=files, directories={'/etc/many': names}, strongswan_conf_path=SC)
    assert [g['code'] for g in result['gaps']] == ['too_many_files']
    assert result['updown_plugin']['state'] == 'unknown' and not result['complete']
    assert result['commands'][0]['plugin_loaded'] is None
