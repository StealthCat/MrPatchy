"""Withheld CUPS DeviceURIs still show their queue's backend (#1532 increment 4).

Agents withhold a DeviceURI that could still carry a credential (an '@' left after the user:password part, a
fragment, an unknown query option, or an oversized or ambiguous value). Before this increment, that queue lost its
backend row entirely. The backend program, its file check and its run-as account depend only on the scheme cupsd
reads (sscanf "%254[^:]"), so agents now send '<scheme>:' for such a line when the scheme is a plain URI scheme and
its backend exists under the packaged /usr/lib/cups/backend. argv[0] stays withheld.
"""
import copy
import json

import pytest

from app import cups_backends as cb
from app import persistence, startup_inventory as si
from target import agent

PRINTERS = '/etc/cups/printers.conf'
FILES = '/etc/cups/cups-files.conf'
SECRET = 'hunter2-not-real'
ACCOUNTS = {'passwd': {'lp': 7, 'nobody': 65534}, 'group': {'lp': 7, 'nobody': 65534}}
META = {'/usr/lib/cups': {'mode': 0o040755, 'uid': 0},
        '/usr/lib/cups/backend': {'mode': 0o040755, 'uid': 0},
        '/usr/lib/cups/backend/ipp': {'mode': 0o100700, 'uid': 0},
        '/usr/lib/cups/backend/smb': {'mode': 0o100755, 'uid': 0},
        '/usr/lib/cups/backend/lpd': {'mode': 0o100700, 'uid': 0}}
WITHHELD = ['smb://WORKGRP/bob:' + SECRET + '@srv/share',
            'smb://srv/share?user=bob&password=' + SECRET,
            'ipp://host/printers/q%40x:' + SECRET + '@y',
            'ipp://host/q?Passwd=' + SECRET,
            'ipp://host/q\\#' + SECRET,
            'ipp://a:' + SECRET + '@c@host/q',
            'ipp://' + 'u' * 1100 + ':' + SECRET + '@host/q']


@pytest.fixture(autouse=True)
def backends(monkeypatch):
    """Simulate the packaged backends on the collecting host, independent of the test machine."""
    present = dict(META)
    monkeypatch.setattr(agent, '_cups_stat', lambda path: present.get(path))
    return present


def _report(text, path=PRINTERS):
    report = agent.parse_cups_conf(text.encode('utf-8'), persistence.CUPS_FILES[path])
    persistence.validate_cups(report, path)
    return report


def _entry(path, report):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 7, 'mode': 0o640, 'size': 1, 'mtime_ns': 1,
            'sha256': 'a' * 64, 'cups': report}


def _view(printers_text):
    printers = _report(printers_text)
    printers['accounts'] = copy.deepcopy(ACCOUNTS)
    files = _report('User lp\nGroup lp\n', FILES)
    files['accounts'] = copy.deepcopy(ACCOUNTS)
    inventory = {'state': 'collected', 'scope': ['/etc/cups'], 'entries': [_entry(PRINTERS, printers), _entry(FILES, files)],
                 'gaps': [], 'missing_roots': [], 'skipped': 0}
    persistence.validate(inventory)
    return printers, si.cups_view(inventory)


@pytest.mark.parametrize('uri', WITHHELD)
def test_withheld_uri_sends_only_the_scheme(uri):
    scheme = uri.split(':', 1)[0]
    report = _report(f'<Printer q>\nDeviceURI {uri}\n</Printer>\n')
    assert report['inexact'] == [2] and report['credentials_removed'] == []
    assert {'line': 2, 'directive': 'DeviceURI', 'value': scheme + ':'} in report['lines']
    sent = json.dumps(report)
    assert SECRET not in sent and 'bob' not in sent and 'host' not in sent and 'uuuu' not in sent
    assert '/usr/lib/cups/backend/' + scheme in report['observed']


@pytest.mark.parametrize('uri', WITHHELD)
def test_view_shows_backend_and_account_from_the_scheme(uri):
    report, view = _view(f'<Printer q>\nDeviceURI {uri}\n</Printer>\n<Printer other>\nDeviceURI lpd://h/o\n</Printer>\n')
    rows = {r['printer']: r for r in view['backends']}
    assert set(rows) == {'q', 'other'}
    row = rows['q']
    assert row['argv0'] is None and row['argv0_withheld'] is True and rows['other']['argv0_withheld'] is False
    # The backend, file check and run-as account equal the contract over the full original text.
    full = cb.evaluate(printers_conf=f'<Printer q>\nDeviceURI {uri.replace(chr(92) + "#", "#")}\n</Printer>\n',
                       cups_files_conf='User lp\nGroup lp\n', file_meta=META,
                       passwd_text='lp:x:7:\nnobody:x:65534:\n', group_text='lp:x:7:\nnobody:x:65534:\n', cupsd_uid=0)
    expected = full['backends'][0]
    for key in ('executable', 'file_check', 'runs_backend', 'runs_as_root', 'run_user', 'run_uid', 'run_group', 'run_gid', 'state'):
        assert row[key] == expected[key], key
    assert {'code': 'device_uri_withheld', 'path': PRINTERS, 'line': 2, 'blocking': False} in view['gaps']
    assert 'agent_value_inexact' not in [g['code'] for g in view['gaps']]
    assert view['complete'], view['gaps']
    assert SECRET not in json.dumps(view)


@pytest.mark.parametrize('uri', ['probe://h/q?x=1', 'x_y://h/q?x=1', 'file:///dev/null?x=1', 'FILE:/tmp/x?y=1',
                                 '1ipp://h/q?x=1', 'a' * 65 + '://h/q?x=1', 'ipp/x://h/q?x=1', ':ipp://h/q?x=1'])
def test_scheme_without_packaged_backend_stays_withheld(uri, backends):
    # A scheme with no packaged backend, or one that is not a plain URI scheme, might itself be private text
    # (DeviceURI bob:secret@host makes "bob" the scheme), so the whole value stays on the host as before.
    for name in ('x_y', 'file', 'FILE', '1ipp', 'a' * 65, 'ipp/x', ''):
        backends['/usr/lib/cups/backend/' + name] = {'mode': 0o100700, 'uid': 0}
    report, view = _view(f'<Printer q>\nDeviceURI {uri}\n</Printer>\n')
    assert report['inexact'] == [2] and {'line': 2, 'directive': 'DeviceURI', 'value': None} in report['lines']
    assert {'code': 'agent_value_inexact', 'path': PRINTERS, 'line': 2, 'blocking': True} in view['gaps']
    assert view['backends'] == [] and not view['complete']


def test_username_scheme_is_not_sent_without_a_backend():
    report = _report(f'<Printer q>\nDeviceURI bob:{SECRET}@host?x=1\n</Printer>\n')
    assert {'line': 2, 'directive': 'DeviceURI', 'value': None} in report['lines']
    assert 'bob' not in json.dumps(report) and SECRET not in json.dumps(report)


@pytest.mark.parametrize('value', ['ipp:x', 'ipp://host/q', 'file:', 'File:', '1ipp:', 'x_y:', 'a' * 65 + ':', 'ipp: '])
def test_validator_rejects_other_values_on_withheld_lines(value):
    report = _report('<Printer q>\nDeviceURI ipp://host/q?Passwd=x\n</Printer>\n')
    assert report['lines'][1]['value'] == 'ipp:'
    bad = copy.deepcopy(report)
    bad['lines'][1]['value'] = value
    with pytest.raises(ValueError):
        persistence.validate_cups(bad, PRINTERS)


def test_older_agents_without_the_scheme_keep_the_blocking_gap():
    report = _report('<Printer q>\nDeviceURI ipp://host/q?Passwd=x\n</Printer>\n')
    report['lines'][1]['value'] = None
    persistence.validate_cups(report, PRINTERS)
    files = _report('User lp\n', FILES)
    view = si.cups_view({'state': 'collected', 'scope': ['/etc/cups'], 'entries': [_entry(PRINTERS, report), _entry(FILES, files)],
                         'gaps': [], 'missing_roots': [], 'skipped': 0})
    assert view['backends'] == [] and not view['complete']
    assert {'code': 'agent_value_inexact', 'path': PRINTERS, 'line': 2, 'blocking': True} in view['gaps']


def test_mixed_queues_keep_each_outcome(backends):
    del backends['/usr/lib/cups/backend/smb']
    _, view = _view('<Printer a>\nDeviceURI ipp://h/q?Passwd=x\n</Printer>\n'
                    '<Printer b>\nDeviceURI smb://W/u:p@s/q\n</Printer>\n'
                    '<Printer c>\nDeviceURI lpd://h/q\n</Printer>\n')
    assert [(r['printer'], r['argv0']) for r in view['backends']] == [('a', None), ('c', 'lpd://h/q')]
    codes = {(g['code'], g.get('line'), g['blocking']) for g in view['gaps']}
    assert ('device_uri_withheld', 2, False) in codes and ('agent_value_inexact', 5, True) in codes
    assert not view['complete'] and view['root_backends'] == ['a', 'c']
    assert 'u:p' not in json.dumps(view)
