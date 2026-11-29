"""Agent-reduced CUPS files evaluate exactly like the full files (#1532 increment 3).

Agents cannot import the controller. They reduce the hashed bytes of /etc/cups/printers.conf and
cups-files.conf with their own copy of the app/cups_backends line rules, keep only the directives the contract
reads, and send DeviceURI values as argv[0] without the user:password@ part. The controller validates the rows,
rebuilds text at the same line numbers and runs the contract on it. These tests compare that path with the
contract run on the full original text, over the contract's native fixture and a seeded random grammar.
"""
import copy
import json
import random

import pytest

from app import cups_backends as cb
from app import persistence, startup_inventory as si
from target import agent
from tests.test_cups_backends import NATIVE_META, NATIVE_PRINTERS

PRINTERS = '/etc/cups/printers.conf'
FILES = '/etc/cups/cups-files.conf'
SECRET = 'hunter2-not-real'
ACCOUNTS = {'passwd': {'lp': 7, 'nobody': 65534, 'svc': 990}, 'group': {'lp': 7, 'svc': 990, 'nobody': 65534}}


def _report(text, path=PRINTERS):
    report = agent.parse_cups_conf(text.encode('utf-8') if isinstance(text, str) else text, persistence.CUPS_FILES[path])
    persistence.validate_cups(report, path)
    return report


def _passwd(table):
    return ''.join(f'{k}:x:{v}:\n' for k, v in table.items())


def _comparable(result, credentials=None, kept=None):
    # Dropped directives are not sent, so only syntax notes on kept lines are reproduced. Notes never block.
    notes = [n for n in result['notes'] if kept is None or n.get('line') in kept]
    rows = []
    for row in result['backends']:
        row = dict(row)
        if credentials is not None:
            row['uri_has_credentials'] = row['device_uri_line'] in credentials
        rows.append(row)
    return {'backends': rows, 'gaps': result['gaps'], 'notes': notes, 'complete': result['complete'],
            'server_bin': result['server_bin'], 'user': result['user'], 'group': result['group'],
            'program_sha256': result['program_sha256']}


def _same(printers, files=None, file_meta=None):
    file_meta = file_meta if file_meta is not None else NATIVE_META
    kwargs = dict(file_meta=file_meta, passwd_text=_passwd(ACCOUNTS['passwd']), group_text=_passwd(ACCOUNTS['group']))
    full = cb.evaluate(printers_conf=printers, cups_files_conf=files, **kwargs)
    reduced_printers = _report(printers)
    reduced_files = None if files is None else si.cups_text(_report(files, FILES), FILES)
    reduced = cb.evaluate(printers_conf=si.cups_text(reduced_printers, PRINTERS), cups_files_conf=reduced_files, **kwargs)
    kept = {i['line'] for i in reduced_printers['lines']}
    if reduced_printers['inexact']:
        # The view turns every inexact line into a blocking gap instead of showing a guessed argv[0].
        return full, reduced_printers
    assert _comparable(reduced, set(reduced_printers['credentials_removed'])) == _comparable(full, kept=kept)
    return full, reduced_printers


def test_native_fixture_matches_and_drops_credentials():
    full, report = _same(NATIVE_PRINTERS)
    assert {r['printer']: r['run_user'] for r in full['backends'] if r['runs_backend']}['rootq'] == 'root'
    # Line 18 keeps an escaped '#' and line 33 an unknown query option (x=1): both could carry a credential,
    # so agents withhold them and the view reports them as inexact gaps.
    assert report['credentials_removed'] == [3] and report['inexact'] == [18, 33]
    text = json.dumps(report)
    assert 'secret' not in text and 'bob:pw' not in text and 'alice' not in text and 'notcomment' not in text
    assert report['dropped'] == 6  # the Accepting lines; comment-only lines are not directives
    # With those two values in a form agents send, the reduced text evaluates exactly like the full text.
    sendable = NATIVE_PRINTERS.replace('probeox:/x\\#notcomment', 'probeox:/x').replace('?x=1', '?waitjob=false')
    assert sendable.count('\n') == NATIVE_PRINTERS.count('\n') and sendable != NATIVE_PRINTERS
    _, report = _same(sendable)
    assert report['credentials_removed'] == [3, 33] and report['inexact'] == []
    assert 'bob:pw' not in json.dumps(report)


def test_cups_files_settings_match():
    files = 'User svc\nGroup 990\nServerBin /usr/lib/cups # comment\nLogLevel debug\nServerRoot /etc/cups\n'
    meta = dict(NATIVE_META, **{'/usr/lib/cups': {'mode': 0o040755, 'uid': 0}})
    full, _ = _same(NATIVE_PRINTERS, files, meta)
    assert 'server_root_relocated' in [g['code'] for g in full['gaps']]


@pytest.mark.parametrize('line,marker', [('DeviceURI ipp://a:b@c@host/q', 'c@host'),
                                         ('DeviceURI xx' + 'x' * 1100 + ':/q', 'xxxxxxxxxx'),
                                         ('DeviceURI ipp://' + 'u' * 1100 + ':' + SECRET + '@host/q', 'uuuuuuuuuu')])
def test_inexact_uris_are_withheld(line, marker):
    text = f'<Printer q>\n{line}\n</Printer>\n<Printer other>\nDeviceURI lpd://h/o\n</Printer>\n'
    report = _report(text)
    assert report['inexact'] == [2] and report['credentials_removed'] == []
    # The source line stays, without any URI text, and no backend metadata is looked up from it.
    assert {'line': 2, 'directive': 'DeviceURI', 'value': None} in report['lines']
    sent = json.dumps(report)
    assert marker not in sent and SECRET not in sent and 'ipp' not in sent
    assert not any(p.endswith('/backend/ipp') or 'xxxx' in p for p in report['observed'])
    entry = {'path': PRINTERS, 'kind': 'regular', 'uid': 0, 'gid': 7, 'mode': 0o640, 'size': 1, 'mtime_ns': 1,
             'sha256': 'a' * 64, 'cups': report}
    view = si.cups_view(_inventory(entry))
    assert {'code': 'agent_value_inexact', 'path': PRINTERS, 'line': 2, 'blocking': True} in view['gaps']
    assert not view['complete']
    # No speculative backend row (such as the section's default file:///dev/null) for the withheld queue;
    # the other queue is still shown.
    assert [r['printer'] for r in view['backends']] == ['other']
    assert marker not in json.dumps(view) and 'ipp' not in json.dumps(view)
    assert marker not in si.cups_text_search(entry) and 'ipp' not in si.cups_text_search(entry)


@pytest.mark.parametrize('uri', ['smb://WORKGRP/bob:' + SECRET + '@srv/share',
                                 'smb://srv/share?user=bob&password=' + SECRET,
                                 'ipp://host/printers/q%40x:' + SECRET + '@y',
                                 'ipp://host/q?waitjob=false+password=' + SECRET,
                                 'ipp://host/q?Passwd=' + SECRET,
                                 'ipp://host/q\\#' + SECRET,
                                 'smb://alice:pw@WORKGRP/bob:' + SECRET + '@srv/share'])
def test_uris_that_can_still_carry_credentials_are_withheld(uri):
    # Coordinator review of f4a9f96: smbspool takes credentials after the last '@' anywhere in the URI, and a
    # query or fragment can carry one too. Agents withhold such values before serialization.
    report = _report(f'<Printer q>\nDeviceURI {uri}\n</Printer>\n')
    assert report['inexact'] == [2] and report['credentials_removed'] == []
    assert {'line': 2, 'directive': 'DeviceURI', 'value': None} in report['lines']
    assert SECRET not in json.dumps(report) and 'bob' not in json.dumps(report)
    # Older or modified agents that send the value anyway are rejected.
    bad = copy.deepcopy(report)
    bad['lines'][1]['value'] = agent.cups_device_argv0(uri.replace('\\#', '#'))
    bad['inexact'] = []
    with pytest.raises(ValueError):
        persistence.validate_cups(bad, PRINTERS)


@pytest.mark.parametrize('uri', ['usb://HP/LaserJet%20Pro?serial=ABC123', 'usb://Epson/ET-2750?serial=X&interface=1',
                                 'ipp://host:631/printers/q?waitjob=false&waitprinter=false', 'socket://10.0.0.5:9100?waiteof=false',
                                 'dnssd://Office._ipp._tcp.local/?uuid=1234', 'hp:/net/Officejet?ip=10.0.0.9',
                                 'lpd://host/queue?format=l+banner=on'])
def test_known_backend_options_are_still_sent(uri):
    assert agent.CUPS_URI_QUERY_KEYS == persistence.CUPS_URI_QUERY_KEYS
    report = _report(f'<Printer q>\nDeviceURI {uri}\n</Printer>\n')
    assert report['inexact'] == [] and {'line': 2, 'directive': 'DeviceURI', 'value': uri} in report['lines']


def test_validator_requires_inexact_uris_withheld():
    report = _report('<Printer q>\nDeviceURI ipp://a:b@c@host/q\n</Printer>\n')
    bad = copy.deepcopy(report)
    bad['lines'][1]['value'] = 'ipp://c@host/q'
    with pytest.raises(ValueError):
        persistence.validate_cups(bad, PRINTERS)
    bad = copy.deepcopy(report)
    bad['credentials_removed'] = [2]
    with pytest.raises(ValueError):
        persistence.validate_cups(bad, PRINTERS)


def test_long_lines_nul_and_invalid_utf8():
    report = _report('<Printer q>\nInfo ' + 'y' * 5000 + '\nDeviceURI ipp://h/q\n</Printer>\n')
    assert report['long_lines'] == [2]
    assert 'y' * 100 not in json.dumps(report)
    for data, error in ((b'<Printer q>\x00\n', 'nul_byte'), (b'\xff\n', 'invalid_utf8')):
        bad = agent.parse_cups_conf(data, 'printers')
        persistence.validate_cups(bad, PRINTERS)
        assert bad['error'] == error and not bad['parsed'] and not bad['lines']


def test_validator_rejects_values_agents_never_keep():
    report = _report('<Printer q>\nDeviceURI ipp://h/q\n</Printer>\n')
    for mutate in (lambda r: r['lines'].append({'line': 9, 'directive': 'Info', 'value': SECRET}),
                   lambda r: r['lines'].__setitem__(1, {'line': 2, 'directive': 'DeviceURI', 'value': ' ipp://h/q'}),
                   lambda r: r['observed'].__setitem__('/usr/lib/cups/backend/..', None),
                   lambda r: r['accounts']['passwd'].__setitem__('a:b', 1),
                   lambda r: r['inexact'].append(1),
                   lambda r: r.__setitem__('extra', 1)):
        bad = copy.deepcopy(report)
        mutate(bad)
        with pytest.raises(ValueError):
            persistence.validate_cups(bad, PRINTERS)
    with pytest.raises(ValueError):
        persistence.validate_cups(report, '/etc/cups/cupsd.conf')


def test_unusual_schemes_never_produce_invalid_metadata_paths():
    report = _report('<Printer a>\nDeviceURI ..:/x\n</Printer>\n<Printer b>\nDeviceURI .:/x\n</Printer>\n')
    assert all(persistence.path_ok(p) for p in report['observed'])


WORDS = ['<Printer', '<DefaultPrinter', '</Printer>', '</DefaultPrinter>', 'DeviceURI', 'deviceuri', 'State',
         'Info', 'Accepting', 'NextPrinterID', '<Class', '</Class>']
VALUES = ['q1', 'q2', 'ipp://h/x', 'probe://u:p@h/x', 'probeuser:/a', 'file:///dev/null', 'Idle', 'Stopped',
          'nosuchbackend:/x', 'x\\#y', 'a#b', 'q1>', 'q2 >', '', 'probe://a@b@h/x', 'p/q:/x', ':/x']


def _random_line(rng):
    choice = rng.random()
    if choice < 0.1:
        return rng.choice(['', '   ', '# c', ' \t# x'])
    word = rng.choice(WORDS) if choice < 0.5 else rng.choice(['DeviceURI', 'State', 'Info'])
    value = rng.choice(VALUES)
    sep = rng.choice([' ', '\t', '  '])
    tail = rng.choice(['', ' ', ' # trailing', '\t'])
    return f'{rng.choice(["", " ", "  "])}{word}{sep}{value}{tail}'


def _random_printers(rng):
    lines = []
    for index in range(rng.randint(0, 6)):
        if rng.random() < 0.85:
            lines.append(f'<{rng.choice(["Printer", "DefaultPrinter"])} q{rng.randint(0, 4)}>')
        lines += [_random_line(rng) for _ in range(rng.randint(0, 5))]
        if rng.random() < 0.9:
            lines.append(rng.choice(['</Printer>', '</DefaultPrinter>']))
    return rng.choice(['\n', '\r\n', '\r']).join(lines) + rng.choice(['', '\n'])


def test_random_grammar_matches_full_text():
    rng = random.Random(1532)
    compared = backends = 0
    for _ in range(1500):
        full, report = _same(_random_printers(rng))
        compared += not report['inexact']
        backends += sum(r['runs_backend'] for r in full['backends'])
    assert compared > 1000 and backends > 200


def _inventory(*rows, state='collected'):
    return {'state': state, 'scope': ['/etc/cups'], 'entries': list(rows), 'gaps': [], 'missing_roots': [], 'skipped': 0}


def _entry(path, text):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 7, 'mode': 0o640, 'size': len(text), 'mtime_ns': 1,
            'sha256': 'a' * 64, 'cups': _report(text, path)}


def test_view_reports_backends_and_accounts():
    printers = '<Printer office>\nDeviceURI probe://alice:secret@host/q\nState Idle\n</Printer>\n'
    entry = _entry(PRINTERS, printers)
    entry['cups']['observed'] = {'/usr/lib/cups/backend': {'mode': 0o040755, 'uid': 0},
                                 '/usr/lib/cups/backend/probe': {'mode': 0o100700, 'uid': 0}}
    entry['cups']['accounts'] = copy.deepcopy(ACCOUNTS)
    files = _entry(FILES, 'User lp\nGroup lp\n')
    files['cups']['accounts'] = copy.deepcopy(ACCOUNTS)
    inventory = _inventory(entry, files)
    persistence.validate(inventory)
    view = si.cups_view(inventory)
    assert view['complete'], view['gaps']
    row = view['backends'][0]
    assert (row['executable'], row['argv0'], row['run_user'], row['run_group'], row['uri_has_credentials']) == \
        ('/usr/lib/cups/backend/probe', 'probe://host/q', 'root', 'lp', True)
    assert view['root_backends'] == ['office'] and view['authorizes_response'] is False
    assert 'secret' not in json.dumps(view)


def test_view_gaps_for_missing_and_older_agents():
    printers = _entry(PRINTERS, '<Printer office>\nDeviceURI ipp://h/q\n</Printer>\n')
    view = si.cups_view(_inventory(printers))
    assert {'code': 'file_absent', 'path': FILES, 'blocking': True} in view['gaps'] and not view['complete']
    older = {k: v for k, v in printers.items() if k != 'cups'}
    assert si.cups_state(older) == 'not_reported'
    view = si.cups_view(_inventory(older, {k: v for k, v in _entry(FILES, 'User lp\n').items()}))
    assert view['state'] == 'unevaluated' and not view['complete']
    assert persistence.metadata(printers) == older
