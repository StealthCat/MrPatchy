"""Tests for the syslog-ng.service unit evidence contract (#1570 increment 10).

The unit fixture is the ``syslog-ng.service`` shipped by Ubuntu 24.04
``syslog-ng-core 4.3.1-2build5``, byte for byte (the same fixture as the
increment 9 tests). Equivalence is checked through ``systemd_units.resolve``,
the resolver Startup Files uses: the original and reduced texts must give the
same effective unit, settings, gaps and masking state.
"""
import random

import pytest

from app import syslog_ng_unit as su
from app import systemd_units

VENDOR = '/usr/lib/systemd/system/syslog-ng.service'
DROPIN_DIR = '/etc/systemd/system/syslog-ng.service.d'
ROOTS = [root for root, _ in systemd_units.SEARCH_PATHS]

UBUNTU_UNIT = """[Unit]
Description=System Logger Daemon
Documentation=man:syslog-ng(8)
Wants=network.target network-online.target
After=network.target network-online.target

[Service]
Type=notify
ExecStart=/usr/sbin/syslog-ng -F $SYSLOGNG_OPTS
ExecReload=/bin/kill -HUP $MAINPID
EnvironmentFile=-/etc/default/syslog-ng
EnvironmentFile=-/etc/sysconfig/syslog-ng
StandardOutput=journal
StandardError=journal
Restart=on-failure

[Install]
WantedBy=multi-user.target
"""

DROPINS = [
    '[Service]\nExecStart=\nExecStart=/usr/sbin/syslog-ng -F --user nobody\n',
    '[Service]\nEnvironment=SYSLOGNG_OPTS=--no-caps OTHER=secret-token\n',
    '[Service]\nEnvironment="SYSLOGNG_OPTS=-f /etc/x.conf" "API_KEY=hunter2"\n',
    '[Service]\nEnvironment=\nEnvironment=OTHER=1\nUser=syslog\nGroup=adm\n',
    '[Service]\nEnvironmentFile=\nEnvironmentFile=/etc/default/other\nDynamicUser=yes\n',
    '# only a comment\n',
    '[Unit]\nDescription=override\n',
    '[Service]\nExecStart=/usr/sbin/syslog-ng \\\n  -F \\\n  --no-caps\n',
    '[Service]\nType=oneshot\nRootDirectory=/srv/chroot\n',
    'stray line before a section\n[Service]\nUser=nobody\n',
    '[Service]\nExecStart=/bin/true ' + 'a' * 5000 + '\nUser=x\n',
    '[Service]\nUser=nobody \\\n',
    '[Install]\nUser=not-a-service-setting\n[Service]\nGroup=wheel\n',
    '',
    '   \n\n',
    '[Service]\nPassword=letmein\nExecStartPre=/usr/bin/curl -H "token: abc"\n',
    '[Service]\nEnvironment=FOO=SYSLOGNG_OPTS\nEnvironment=SYSLOGNG_OPTS\n',
    '[Service]\nEnvironment=SYSLOGNG_OPTS=$OTHER\nEnvironment=SYSLOGNG_OPTS=a SYSLOGNG_OPTS=b\n',
]


def _resolve(texts):
    obs = [{'path': VENDOR, 'kind': 'file', 'text': texts[0]}]
    obs += [{'path': f'{DROPIN_DIR}/{i:02d}-test.conf', 'kind': 'file', 'text': t} for i, t in enumerate(texts[1:])]
    result = systemd_units.resolve(obs, ROOTS)
    unit = next(u for u in result['units'] if u['name'] == su.UNIT_NAME)
    return result, unit


def _syslog_opts(entries):
    """What the increment 9 evaluation reads from merged Environment= lines (last SYSLOGNG_OPTS wins)."""
    value, gap = None, False
    for entry in entries or []:
        if su.VARIABLE not in entry.replace('"', '').replace("'", ''):
            continue
        if any(ch in entry for ch in '\'"\\%$'):
            return None, True
        for word in entry.split():
            key, eq, assigned = word.partition('=')
            if eq and key == su.VARIABLE:
                value = assigned
    return value, gap


def _signature(texts):
    result, unit = _resolve(texts)
    service = unit.get('config', {}).get('Service', {})
    kept = {k: service.get(k) for k in su.KEPT_SERVICE_KEYS}
    expanded = {k: v for k, v in (unit.get('expanded') or {}).get('Service', {}).items() if k in su.KEPT_SERVICE_KEYS}
    gaps = sorted((g['code'], g['detail']) for g in result['gaps'])
    return (unit.get('state'), unit.get('fragment'), [d['path'] for d in unit.get('dropins', [])],
            bool(unit.get('incomplete')), kept, expanded, _syslog_opts(service.get('Environment')), gaps)


def _reduced(texts):
    return [su.reduce_unit_text(t) for t in texts]


def test_packaged_unit_keeps_only_what_is_read():
    reduced = su.reduce_unit_text(UBUNTU_UNIT)
    assert reduced == ('[Unit]\n[Service]\nType=notify\nExecStart=/usr/sbin/syslog-ng -F $SYSLOGNG_OPTS\n'
                       'EnvironmentFile=-/etc/default/syslog-ng\nEnvironmentFile=-/etc/sysconfig/syslog-ng\n[Install]\n'
                       'WantedBy=multi-user.target\n')
    assert _signature([reduced]) == _signature([UBUNTU_UNIT])


@pytest.mark.parametrize('dropin', DROPINS)
def test_each_dropin_resolves_the_same_after_reduction(dropin):
    texts = [UBUNTU_UNIT, dropin]
    assert _signature(_reduced(texts)) == _signature(texts)


def test_masking_is_preserved():
    for empty in ('', ' \n\t\n'):
        assert su.reduce_unit_text(empty) == ''
        assert _signature([su.reduce_unit_text(empty)])[0] == 'masked' == _signature([empty])[0]
    for text in ('# comment only\n', '[Foo]\n', 'Description=x\n', '[Unit]\nDescription=x\n'):
        reduced = su.reduce_unit_text(text)
        assert reduced.strip() != ''
        assert _signature([reduced])[0] == _signature([text])[0] != 'masked'


def test_other_values_are_dropped():
    joined = ''.join(_reduced([UBUNTU_UNIT] + DROPINS))
    for secret in ('secret-token', 'hunter2', 'API_KEY', 'letmein', 'token: abc', 'OTHER=', 'System Logger',
                   'curl', 'ExecReload', 'Restart=', 'stray line', 'a' * 100):
        assert secret not in joined, secret
    assert 'Environment=SYSLOGNG_OPTS=--no-caps\n' in joined
    assert 'Environment=' + su.WITHHELD_ENVIRONMENT + '\n' in joined


def test_quoted_environment_keeps_the_quoting_gap():
    texts = [UBUNTU_UNIT, DROPINS[2]]
    assert _signature(_reduced(texts))[6] == (None, True) == _signature(texts)[6]


def test_reduction_is_a_fixed_point():
    for text in [UBUNTU_UNIT] + DROPINS:
        reduced = su.reduce_unit_text(text)
        assert su.reduce_unit_text(reduced) == reduced
        assert su.is_reduced(reduced)
    assert not su.is_reduced(UBUNTU_UNIT)
    assert not su.is_reduced(None)


def test_oversized_text_is_not_reduced():
    assert su.reduce_unit_text('[Service]\n' + 'x' * su.MAX_TEXT) is None
    assert not su.is_reduced('#' * (su.MAX_TEXT + 1))
    with pytest.raises(TypeError):
        su.reduce_unit_text(b'[Service]\n')


def test_random_unit_texts_resolve_the_same():
    rng = random.Random(1570)
    pieces = ['[Service]', '[Unit]', '[Install]', '[Other]', '', '# c', '; c', 'ExecStart=', 'ExecStart=/usr/sbin/syslog-ng -F',
              'ExecStart=/bin/sh -c "x"', 'EnvironmentFile=-/etc/default/syslog-ng', 'EnvironmentFile=', 'Environment=',
              'Environment=SYSLOGNG_OPTS=-q', 'Environment=A=1 SYSLOGNG_OPTS=--x', "Environment='SYSLOGNG_OPTS=1'",
              'Environment=B=2', 'User=nobody', 'User=', 'Group=adm', 'Type=oneshot', 'Type=notify', 'DynamicUser=yes',
              'RootDirectory=/r', 'Description=d', 'junk', '=x', 'Group=a \\', 'ExecStart=/x ' + 'y' * 4100, ' User = spaced ']
    for _ in range(400):
        texts = ['\n'.join(rng.choice(pieces) for _ in range(rng.randint(0, 8))) for _ in range(rng.randint(1, 4))]
        reduced = _reduced(texts)
        assert _signature(reduced) == _signature(texts), texts
        assert all(su.reduce_unit_text(r) == r for r in reduced)


def test_observation_paths_cover_every_search_directory():
    paths = su.observation_paths()
    assert paths['units'] == [f'{root}/syslog-ng.service' for root in ROOTS]
    expected_dirs = [f'{root}/{d}' for root in ROOTS for d in ('syslog-ng.service.d', 'syslog-.service.d', 'service.d')]
    assert paths['dropin_dirs'] == expected_dirs
    assert '/lib/systemd/system/syslog-ng.service' in paths['units']
    assert '/etc/systemd/system.control/syslog-ng.service.d' in paths['dropin_dirs']


def test_observation_paths_add_alias_dropins():
    paths = su.observation_paths(['syslog.service'])
    assert '/etc/systemd/system/syslog.service' in paths['units']
    assert '/etc/systemd/system/syslog.service.d' in paths['dropin_dirs']
    assert paths['dropin_dirs'].count('/etc/systemd/system/service.d') == 1
    for bad in ('syslog.socket', 'syslog@x.service', '../x.service', 'x'):
        with pytest.raises(ValueError):
            su.observation_paths([bad])


def test_observed_dropin_dirs_are_the_ones_resolve_applies():
    """Drop-ins placed in every listed directory are applied, and nothing outside them is needed."""
    paths = su.observation_paths()
    obs = [{'path': VENDOR, 'kind': 'file', 'text': UBUNTU_UNIT}]
    obs += [{'path': f'{d}/50-x.conf', 'kind': 'file', 'text': '[Service]\nUser=u\n'} for d in paths['dropin_dirs']]
    result = systemd_units.resolve(obs, ROOTS)
    unit = next(u for u in result['units'] if u['name'] == su.UNIT_NAME)
    applied = {posixpath_dirname(d['path']) for d in unit['dropins']} | {
        posixpath_dirname(s['path']) for d in unit['dropins'] for s in d.get('shadowed', [])}
    assert len(unit['dropins']) == 1  # one file name: the highest-precedence copy wins
    assert unit['dropins'][0]['path'] == '/etc/systemd/system.control/syslog-ng.service.d/50-x.conf'
    assert applied <= set(paths['dropin_dirs'])


def posixpath_dirname(path):
    return path.rsplit('/', 1)[0]


def test_command_line_evaluation_is_the_same_when_available():
    """Through the increment 9 evaluation (#2293) once it is on the base branch."""
    from app import syslog_ng_service as ss
    if not hasattr(ss, 'evaluate_unit'):
        pytest.skip('syslog_ng_service.evaluate_unit is not on this base yet (#2293)')
    reports = {path: None for path in ss.OPTION_FILES}
    for dropin in DROPINS:
        texts = [UBUNTU_UNIT, dropin]
        original = ss.evaluate_unit(_resolve(texts)[0], reports)
        reduced = ss.evaluate_unit(_resolve(_reduced(texts))[0], reports)
        assert reduced == original, dropin
