"""#1375 increment 6: agents reduce autofs.conf and the environment file to the master-map selection inputs."""
import random
import time

import pytest

from app import autofs_program_maps as apm
from app import persistence
from target import agent

from test_autofs_master_selection import STOCK_CONF, STOCK_ENV

CONF = '/etc/autofs.conf'
DEFAULTS = '/etc/default/autofs'
SYSCONFIG = '/etc/sysconfig/autofs'


def outcome(result):
    """Everything select_master_map decides, including each gap's code and line."""
    return (result['complete'], result['master_map_name'], result['effective_name'], result['source'],
            result['candidates'], [(g['code'], g.get('path'), g.get('line'), g.get('values')) for g in result['gaps']])


def reduced(text, environment):
    report = agent.reduce_autofs_config(text.encode('utf-8'), environment)
    assert report['error'] is None
    persistence.validate_autofs_config(report, DEFAULTS if environment else CONF)
    assert len(report['text']) <= len(text.encode('utf-8'))  # never more characters than the bounded bytes
    assert report['text'].count('\n') == text.count('\n')
    return report['text']


def assert_equivalent(conf, env, env_path=DEFAULTS):
    full = apm.select_master_map(conf if conf is None else {'text': conf}, env if env is None else {'text': env}, env_path)
    small = apm.select_master_map(None if conf is None else {'text': reduced(conf, False)},
                                  None if env is None else {'text': reduced(env, True)}, env_path)
    assert outcome(small) == outcome(full)
    return full


def test_stock_ubuntu_files_reduce_to_the_same_selection():
    result = assert_equivalent(STOCK_CONF, STOCK_ENV)
    assert result['complete'] and result['master_map_name'] == '/etc/auto.master'
    text = reduced(STOCK_CONF, False)
    # Only the section headers and the setting survive; comments and other settings become empty lines.
    assert [line for line in text.split('\n') if line] == ['[ autofs ]', 'master_map_name=/etc/auto.master', '[ amd ]']
    assert 'timeout' not in text and 'dismount_interval' not in text
    assert [line for line in reduced(STOCK_ENV, True).split('\n') if line] == []


CASES = [
    ('master_map_name = "/etc/auto.custom"\n', ''),
    ('[ autofs ]\nmaster_map_name = a\nmaster_map_name = b\n', ''),
    ('[ amd ]\nmaster_map_name = /etc/amd.master\n', ''),
    ('[ autofs\nmaster_map_name = /x\n', ''),
    ('  master_map_name = /x\n', ''),
    ('master_map_name = /x # trailing\n', ''),
    ('master_map_name = \n', ''),
    ('master_map_name = /x\r\n', ''),
    ('MASTER_Map_Name=/x\n', ''),
    ('foo = master_map_name\n', ''),
    ('#master_map_name = /comment\n' + 'x' * 300 + '\n', ''),
    ('', 'MASTER_MAP_NAME="/etc/auto.env"\n'),
    ('master_map_name = /etc/auto.env\n', 'MASTER_MAP_NAME=/etc/auto.env\n'),
    ('', 'OPTIONS="-d --timeout 60 /etc/auto.other"\n'),
    ('', 'OPTIONS=""\nexport OPTIONS\n'),
    ('', 'OPTIONS=\'\'\n'),
    ('', 'OPTIONS="" MASTER_MAP_NAME=/x\n'),
    ('', 'LDAP_SECRET=hunter2\nMASTER_MAP_NAME=$X\n'),
    ('master_map_name = /é/auto\n', ''),
    ('é' * 130 + '\n', ''),
]


@pytest.mark.parametrize('conf,env', CASES)
def test_reduced_files_give_the_same_selection_and_gaps(conf, env):
    assert_equivalent(conf, env)
    assert_equivalent(conf, env, SYSCONFIG)


def test_seeded_random_files_give_the_same_selection():
    pieces = ['[ autofs ]', '[ amd ]', '[ /net ]', '[autofs', '[ AUTOFS ]', 'master_map_name = /etc/auto.master',
              'master_map_name=/etc/auto.alt', 'Master_Map_Name = "/q"', ' master_map_name = /x', 'master_map_name =',
              'master_map_name = /x #c', 'master_map_name = \'/s\'', '#master_map_name = /c', 'timeout = 300',
              'MASTER_MAP_NAME=/etc/auto.master', 'MASTER_MAP_NAME="/etc/auto.alt"', 'OPTIONS=""', 'OPTIONS="-d"',
              'OPTIONS=', 'export OPTIONS', 'SECRET=value', '', '   ', '\t#', 'x' * 254, 'y' * 255, 'é' * 127,
              'master_map_name = /é', 'master_map_name = /x\r', '[ autofs ]\r', 'master_map_name = $HOME',
              'OPTIONS = \'\' ', 'MASTER_MAP_NAMEX=/z']
    rng = random.Random(1375)
    for _ in range(1500):
        conf = '\n'.join(rng.choice(pieces) for _ in range(rng.randint(0, 8)))
        env = '\n'.join(rng.choice(pieces) for _ in range(rng.randint(0, 8)))
        assert_equivalent(conf, env)


def test_no_other_value_leaves_the_host():
    env = 'LDAP_SECRET=hunter2\n# password=letmein\nOPTIONS="-d -p secretpath"\nMASTER_MAP_NAME=/etc/auto.env\n'
    text = reduced(env, True)
    for secret in ('hunter2', 'letmein', 'secretpath', '-d', 'LDAP_SECRET'):
        assert secret not in text
    assert text.split('\n') == ['', '', 'OPTIONS', 'MASTER_MAP_NAME=/etc/auto.env', '']


@pytest.mark.parametrize('data,error', [
    (b'x' * (agent.AUTOFS_CONFIG_TEXT_LIMIT + 1), 'over_limit'),
    (b'master_map_name = /x\x00\n', 'binary'),
    (b'master_map_name = /\xff\n', 'not_utf8'),
])
def test_unreadable_text_is_an_error_without_text(data, error):
    report = agent.reduce_autofs_config(data, False)
    assert report == {'text': None, 'error': error}
    assert persistence.validate_autofs_config(report, CONF) == 0


@pytest.mark.parametrize('path,report', [
    ('/etc/auto.master', {'text': '', 'error': None}),
    ('/etc/default/nfs', {'text': '', 'error': None}),
    (CONF, {'text': 'timeout=300', 'error': None}),
    (CONF, {'text': '# comment', 'error': None}),
    (CONF, {'text': 'OPTIONS', 'error': None}),
    (CONF, {'text': 'MASTER_MAP_NAME', 'error': None}),
    (DEFAULTS, {'text': 'master_map_name', 'error': None}),
    (DEFAULTS, {'text': 'OPTIONS=-d', 'error': None}),
    (CONF, {'text': 'master_map_name=/x y', 'error': None}),
    (CONF, {'text': 'master_map_name="/x"', 'error': None}),
    (CONF, {'text': '#' * 254, 'error': None}),
    (CONF, {'text': 'a\x00', 'error': None}),
    (CONF, {'text': '\ud800', 'error': None}),
    (CONF, {'text': '\n' * 65537, 'error': None}),
    (CONF, {'text': None, 'error': 'unknown'}),
    (CONF, {'text': '', 'error': 'binary'}),
    (CONF, {'text': ''}),
    (CONF, {'text': '', 'error': None, 'extra': 1}),
    (CONF, ['text']),
])
def test_controller_rejects_anything_but_the_reduced_forms(path, report):
    with pytest.raises(ValueError):
        persistence.validate_autofs_config(report, path)


def test_agent_reduces_the_hashed_files_without_reading_the_named_map(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    program = tmp_path / 'run-me'
    program.write_text('#!/bin/sh\ntouch %s\n' % marker)
    program.chmod(0o700)
    master = tmp_path / 'opt-master'
    master.write_text('/net %s\n' % program)
    conf = tmp_path / 'autofs.conf'
    conf.write_text('[ autofs ]\nmaster_map_name = %s\ntimeout = 300\n[ amd ]\nsearch_path = /etc/amd\n' % master)
    defaults = tmp_path / 'default-autofs'
    defaults.write_text('MASTER_MAP_NAME="%s"\nOPTIONS="-d"\nLDAP_SECRET=SECRETVALUE\n' % master)
    opened = []
    real_open = agent.os.open

    def tracking_open(path, *args, **kwargs):
        opened.append(str(path))
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(agent.os, 'open', tracking_open)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf), str(defaults)))
    monkeypatch.setattr(agent, 'AUTOFS_CONF', str(conf))
    monkeypatch.setattr(agent, 'AUTOFS_ENVIRONMENT_FILES', (str(defaults),))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    rows = {r['path']: r for r in result['entries']}
    assert rows[str(conf)]['autofs_config'] == {
        'text': '[ autofs ]\nmaster_map_name=%s\n\n[ amd ]\n\n' % master, 'error': None}
    assert rows[str(defaults)]['autofs_config'] == {
        'text': 'MASTER_MAP_NAME=%s\nOPTIONS\n\n' % master, 'error': None}
    assert not marker.exists()
    assert str(master) not in opened and str(program) not in opened
    text = repr(result)
    for secret in ('SECRETVALUE', 'timeout', 'search_path', '-d'):
        assert secret not in text
    # The reduced rows validate at their real paths and are excluded from metadata comparisons.
    for path, real in ((str(conf), CONF), (str(defaults), DEFAULTS)):
        persistence.validate_autofs_config(rows[path]['autofs_config'], real)
        assert 'autofs_config' not in persistence.metadata(rows[path])


def test_job_parsing_disabled_reports_metadata_only(tmp_path, monkeypatch):
    conf = tmp_path / 'autofs.conf'
    conf.write_text('master_map_name = /etc/auto.master\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf),))
    monkeypatch.setattr(agent, 'AUTOFS_CONF', str(conf))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=False)
    assert 'autofs_config' not in result['entries'][0]


def test_persistence_validate_checks_the_row_at_its_real_path():
    row = {'path': CONF, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1,
           'sha256': 'a' * 64, 'autofs_config': {'text': 'master_map_name=/etc/auto.master', 'error': None}}
    inventory = {'scope': [CONF], 'state': 'collected', 'entries': [row], 'gaps': [], 'skipped': 0, 'missing_roots': []}
    persistence.validate(inventory)
    row['autofs_config'] = {'text': 'timeout=300', 'error': None}
    with pytest.raises(ValueError):
        persistence.validate(inventory)
    row['autofs_config'] = {'text': '', 'error': None}
    row['kind'], row['target'] = 'symlink', '/x'
    del row['sha256']
    with pytest.raises(ValueError):
        persistence.validate(inventory)
