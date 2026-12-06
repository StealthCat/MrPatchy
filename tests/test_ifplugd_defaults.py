"""Reduced /etc/default/ifplugd evaluated in Startup Files (#1377 increment 5).

The agent reduces the defaults file, line for line, to the assignments app/ifplugd_init and
app/ifplugd_hotplug read. The reduced text must give the contracts the same result as the full text,
while every other value (comments, unrelated variables, values of presence-only variables) is withheld.
"""
import random
import time

import pytest

from app import ifplugd_hotplug, ifplugd_init, persistence, startup_inventory
from target import agent

DEFAULTS = '/etc/default/ifplugd'
SECRET = 'S3cr3tV4lue'
STOCK = ('# This file may be changed either manually or by running dpkg-reconfigure.\n'
         '#\n# N.B.: dpkg-reconfigure deletes everything from this file except for\n'
         '# the assignments to variables INTERFACES, HOTPLUG_INTERFACES, ARGS and\n# SUSPEND_ACTION.\n\n'
         'INTERFACES="auto"\nHOTPLUG_INTERFACES="all"\nARGS="-q -f -u0 -d10 -w -I"\nSUSPEND_ACTION="stop"\n')
ENTRIES = [{'name': n, 'device': True, 'type_state': 'regular', 'type_text': '1\n'}
           for n in ('eth0', 'eth-x', 'wlan0', 'lo', 'enp1s0')]
NAMES = [e['name'] for e in ENTRIES]


def reduce(text):
    report = agent.reduce_ifplugd_defaults(text.encode('utf-8') if isinstance(text, str) else text)
    persistence.validate_ifplugd_defaults(report, DEFAULTS)
    return report


def outcomes(text):
    config = {'state': 'regular', 'text': text}
    return (ifplugd_init.resolve({'config': config, 'interfaces': ENTRIES}),
            ifplugd_hotplug.resolve({'config': config, 'daemon_executable': True, 'interfaces': NAMES}))


CASES = [
    STOCK,
    '',
    'INTERFACES="eth0 wlan0"\nARGS_eth0="-r /usr/local/bin/hook"\nARGS="-q"\n',
    "INTERFACES=eth0\nARGS='-r /tmp/a b'\"c\"d\n",
    "ARGS=\"it's\"\nINTERFACES=all\nARGS_eth_x='-q  -w'\n",
    'INTERFACES="eth*"\nHOTPLUG_INTERFACES="wlan? eth0"\n',
    'IFPLUGD=/tmp/evil\nDAEMON=/tmp/evil2\nINTERFACES=auto\n',
    f'PATH=/tmp:{SECRET}\nIFS=x\nINTERFACE=eth0\nACTION=add\nHOTPLUG_INTERFACES=all\n',
    'INTERFACES=$(touch /tmp/x)\nARGS=`id`\n. /etc/other\nexport ARGS\n',
    'ARGS="-q \\\\ -w"\nINTERFACES="eth0"\n',
    'ARGS=-n\nARGS_eth0=-n\nINTERFACES=eth0\n',
    '  INTERFACES=eth0 # trailing comment\n\tARGS=-q\n',
    'INTERFACES=eth0 wlan0\n',
    'ARGS="unterminated\nINTERFACES=eth0\n',
    "ARGS=''\nARGS_eth0=\"\"\nINTERFACES=eth0\n",
    'INTERFACES=eth0\r\nARGS=-q\r\n',
    f'API_KEY={SECRET}\nSUSPEND_ACTION="{SECRET}"\nINTERFACES=eth0\n',
]


@pytest.mark.parametrize('text', CASES)
def test_reduced_text_gives_the_contracts_the_same_result(text):
    report = reduce(text)
    assert report['error'] is None
    assert outcomes(report['text']) == outcomes(text)
    assert len(report['text'].split('\n')) == len(text.split('\n'))


def test_seeded_random_defaults_give_the_same_result():
    pieces = ['INTERFACES=', 'HOTPLUG_INTERFACES=', 'ARGS=', 'ARGS_eth0=', 'ARGS_wlan0=', 'ARGS_eth_x=', 'IFPLUGD=',
              'DAEMON=', 'PATH=', 'IFS=', 'OTHER=', '# ', ' ', '\t', '"', "'", 'eth0', 'wlan0', 'all', 'auto', '-q',
              '-r', '/x', '*', '?', '[', '\\', '$', '`', 'it', ' # c', '=', 'é', '-n', ';']
    rng = random.Random(1377)
    for _ in range(3000):
        lines = [''.join(rng.choice(pieces) for _ in range(rng.randint(1, 6))) for _ in range(rng.randint(1, 5))]
        text = '\n'.join(lines)
        report = reduce(text)
        assert outcomes(report['text']) == outcomes(text), text


def test_withheld_values_and_comments_never_leave_the_host():
    text = f'# admin note {SECRET}\nAPI_KEY={SECRET}\nPATH=/opt/{SECRET}\nSUSPEND_ACTION={SECRET}\n' + STOCK
    report = reduce(text)
    assert SECRET not in repr(report)
    lines = report['text'].split('\n')
    assert lines[:4] == ['', '', 'PATH=', '']
    assert 'INTERFACES=auto' in lines and "ARGS='-q -f -u0 -d10 -w -I'" in lines


@pytest.mark.parametrize('value', ['a b', "it's", '"q"', '$HOME', '`id`', '\\', '-r /x', 'é ü', '', "'", "''"])
def test_canonical_quoting_parses_back_exactly(value):
    quoted = agent.ifplugd_quote(value)
    assert ifplugd_init._value(quoted) == (value, '')


@pytest.mark.parametrize('data,error', [(b'A=1\n' * 20000, 'over_limit'), (b'ARGS=-q\x00', 'binary'),
                                        (b'ARGS=\xff', 'not_utf8'), (b'\n' * 5000, 'over_limit')])
def test_refused_files_send_no_text(data, error):
    assert reduce(data) == {'text': None, 'error': error}


@pytest.mark.parametrize('report', [
    {'text': '# comment', 'error': None},
    {'text': 'API_KEY=x', 'error': None},
    {'text': 'PATH=/tmp', 'error': None},
    {'text': 'ARGS=a b', 'error': None},
    {'text': 'ARGS="$x"', 'error': None},
    {'text': 'ARGS', 'error': None},
    {'text': '!!', 'error': None},
    {'text': 'ARGS=x\x00', 'error': None},
    {'text': '\n' * 4096, 'error': None},
    {'text': 'x', 'error': 'binary'},
    {'text': None, 'error': 'other'},
    {'text': None, 'error': None},
    {'text': '', 'error': None, 'extra': 1},
    ['ARGS=x'],
])
def test_validator_rejects_anything_but_the_reduced_forms(report):
    with pytest.raises(ValueError):
        persistence.validate_ifplugd_defaults(report, DEFAULTS)


def test_validator_is_bound_to_the_defaults_path():
    with pytest.raises(ValueError):
        persistence.validate_ifplugd_defaults({'text': '', 'error': None}, '/etc/default/other')


def _row(report=None, kind='regular'):
    row = {'path': DEFAULTS, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 1}
    row.update({'sha256': 'b' * 64} if kind == 'regular' else {'target': '/elsewhere'})
    if report is not None:
        row['ifplugd_defaults'] = report
    return row


def test_inventory_validation_and_baseline_metadata():
    report = reduce(STOCK)
    inventory = {'scope': [DEFAULTS], 'state': 'collected', 'entries': [_row(report)], 'gaps': [], 'skipped': 0,
                 'missing_roots': []}
    persistence.validate(inventory)
    assert 'ifplugd_defaults' not in persistence.metadata(_row(report))
    with pytest.raises(ValueError):
        persistence.validate({**inventory, 'entries': [{**_row(kind='symlink'), 'ifplugd_defaults': report}]})
    other = {**_row(report), 'path': '/etc/default/other'}
    with pytest.raises(ValueError):
        persistence.validate({**inventory, 'scope': ['/etc/default'], 'entries': [other]})


def test_state_and_view_for_reduced_refused_and_older_agents():
    assert startup_inventory.ifplugd_defaults_state(_row()) == 'not_reported'
    assert startup_inventory.ifplugd_defaults_state(_row(reduce(b'\x00'))) == 'binary'
    assert startup_inventory.ifplugd_defaults_state(_row(kind='symlink')) is None
    assert startup_inventory.ifplugd_defaults_state({**_row(), 'path': '/etc/default/x'}) is None
    row = _row(reduce(STOCK))
    assert startup_inventory.ifplugd_defaults_state(row) == 'reduced'
    view = startup_inventory.ifplugd_defaults_view(row)
    assert view['variables'] == {'ARGS': '-q -f -u0 -d10 -w -I', 'HOTPLUG_INTERFACES': 'all', 'INTERFACES': 'auto'}
    assert view['boot']['interfaces_mode'] == 'auto' and view['boot']['complete'] is False
    assert {g['code'] for g in view['boot']['gaps']} == {'interfaces_unobserved'}
    assert {g['code'] for g in view['hotplug']['gaps']} == {'interfaces_unobserved', 'daemon_executable_unobserved'}
    assert view['interfaces_observed'] is False and view['origin'] == 'not_assessed'
    assert view['authorizes_response'] is False and view['config_sourced_as_root'] is True


def test_view_reports_overrides_and_non_simple_lines_as_gaps():
    row = _row(reduce(f'IFPLUGD=/tmp/evil\nPATH=/tmp/{SECRET}\n. /etc/x\nINTERFACES="eth0"\nARGS_eth0="-r /hook"\n'))
    view = startup_inventory.ifplugd_defaults_view(row)
    codes = {(g['code'], g.get('line'), g.get('variable'), g.get('daemon')) for g in view['boot']['gaps']}
    assert ('daemon_overridden', None, None, '/tmp/evil') in codes
    assert ('config_changes_shell_environment', None, 'PATH', None) in codes
    assert ('config_not_simple_assignment', '3', None, None) in codes
    assert view['variables'] == {'ARGS_eth0': '-r /hook', 'IFPLUGD': '/tmp/evil', 'INTERFACES': 'eth0'}
    assert SECRET not in repr(view)


def test_agent_reduces_only_the_defaults_file_without_sourcing_it(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    root = tmp_path / 'default'
    root.mkdir()
    defaults = root / 'ifplugd'
    defaults.write_text(f'INTERFACES="$(touch {marker})"\nAPI_KEY={SECRET}\n' + STOCK)
    (root / 'other').write_text('ARGS=-q\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'IFPLUGD_DEFAULTS', str(defaults))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert not marker.exists() and SECRET not in repr(result)
    rows = {r['path']: r for r in result['entries']}
    assert 'ifplugd_defaults' not in rows[str(root / 'other')]
    report = rows[str(defaults)]['ifplugd_defaults']
    assert report['error'] is None and report['text'].split('\n')[:2] == ['!', '']
    persistence.validate_ifplugd_defaults(report, DEFAULTS)
    off = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=False)
    assert all('ifplugd_defaults' not in r for r in off['entries'])


def test_gap_text_states_what_is_and_is_not_evaluated():
    gap = next(g for g in startup_inventory.GAPS if g.startswith('ifplugd:'))
    assert 'other values are withheld' in gap and '/sys/class/net is not yet observed' in gap


def test_startup_files_api_reports_the_evaluated_defaults(admin):
    from tests.test_dhcpd_scope import store
    row = _row(reduce(f'API_KEY={SECRET}\nINTERFACES="eth0"\nARGS="-q"\n'))
    inventory = {'scope': [DEFAULTS], 'state': 'collected', 'entries': [row], 'gaps': [], 'skipped': 0,
                 'missing_roots': []}
    store(inventory, inventory)
    body = admin.get('/api/hosts/one/security/startup-inventory').json()
    item = next(r for r in body['items'] if r['path'] == DEFAULTS)
    assert item['ifplugd_defaults_state'] == 'reduced'
    assert item['ifplugd_defaults']['variables'] == {'ARGS': '-q', 'INTERFACES': 'eth0'}
    assert item['ifplugd_defaults']['authorizes_response'] is False
    assert SECRET not in repr(body)
