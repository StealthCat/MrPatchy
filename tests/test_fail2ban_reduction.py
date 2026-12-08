"""fail2ban jail-family reduction and Startup Files evaluation (#1263 increment 3)."""
import copy
import time

import pytest

from app import fail2ban_jails as fj, persistence, startup_inventory
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

B = '/etc/fail2ban'
JAIL_CONF = """[INCLUDES]
before = paths-debian.conf

[DEFAULT]
enabled = false
banaction = iptables-multiport
destemail = root@localhost
sender = root@localhost
mta = sendmail
port = 0:65535
protocol = tcp
chain = INPUT
ignoreip = 127.0.0.1/8 ; inline comment
action_ = %(banaction)s[port="%(port)s", protocol="%(protocol)s", chain="%(chain)s"]
action_mw = %(action_)s
            %(mta)s-whois[sender="%(sender)s", dest="%(destemail)s", protocol="%(protocol)s"]
action = %(action_)s
unrelated_note = never needed

[sshd]
port = ssh
logpath = %(sshd_log)s
filter = sshd

[recidive]
filter = sshd
"""
PATHS = '[DEFAULT]\nsshd_log = /var/log/auth.log\nsyslog_mail = /var/log/mail.log\n'
LOCAL = """[DEFAULT]
sender_password = hunter2-not-real
action = %(action_mw)s

[sshd]
enabled = true

[custom]
enabled = true
filter = sshd
action = notify[token="%(api_token)s"]
api_token = abc-not-real
"""
DEFS = {B + '/filter.d/sshd.conf': '[Definition]\nfailregex = x\n',
        B + '/action.d/iptables-multiport.conf': '[Definition]\nactionban = echo\n',
        B + '/action.d/sendmail-whois.conf': '[Definition]\nactionban = mail\n',
        B + '/action.d/notify.conf': '[Definition]\nactionban = curl\n'}
JAILS = {B + '/jail.conf': JAIL_CONF, B + '/paths-debian.conf': PATHS, B + '/jail.local': LOCAL,
         B + '/jail.d/defaults-debian.conf': '[recidive]\nenabled = false\n'}


def reduce(files):
    reports = {p: agent.parse_fail2ban_ini(t.encode()) for p, t in files.items() if agent.fail2ban_reads(p)}
    agent.fail2ban_finalize(list(reports.values()))
    return reports


def entry(path, report=None, kind='regular'):
    row = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1}
    row.update({'sha256': 'a' * 64} if kind == 'regular' else {'target': '/elsewhere'})
    if report is not None:
        row['fail2ban'] = report
    return row


def inventory(entries, gaps=(), missing=()):
    return {'scope': [B], 'state': 'incomplete' if gaps else 'collected', 'entries': entries, 'gaps': list(gaps),
            'skipped': len(gaps), 'missing_roots': list(missing)}


def stock_inventory():
    reports = reduce(JAILS)
    rows = [entry(p, reports.get(p)) for p in sorted({**JAILS, **DEFS})]
    return inventory(rows)


def codes(view):
    return {g['code'] for g in view['gaps'] if g['blocking']}


def strip(result):
    return {k: result[k] for k in ('loaded_files', 'jails', 'reader_ok')}


# -- agent reduction ---------------------------------------------------------------------------------------


def test_only_jail_family_files_are_reduced():
    assert agent.fail2ban_reads(B + '/jail.local') and agent.fail2ban_reads(B + '/jail.d/x.conf')
    assert agent.fail2ban_reads(B + '/paths-debian.conf') and agent.fail2ban_reads(B + '/fail2ban.local')
    for path in (B + '/action.d/x.conf', B + '/filter.d/sshd.conf', B + '/jail.conf.dpkg-old', B + '/jail.d/x.py',
                 B + '/jail.d/sub/x.conf', '/etc/fail2ban.bak/jail.local', B):
        assert not agent.fail2ban_reads(path) and not persistence.fail2ban_reads(path)


def test_reduction_keeps_read_keys_and_their_interpolation_closure_across_files():
    reports = reduce(JAILS)
    conf = dict((n, dict(k)) for n, k in reports[B + '/jail.conf']['sections'])
    # action_mw is only reachable from jail.local's action, mta/sender/destemail only from action_mw.
    assert set(conf['DEFAULT']) == {'enabled', 'banaction', 'destemail', 'sender', 'mta', 'port', 'protocol', 'chain',
                                    'ignoreip', 'action_', 'action_mw', 'action'}
    assert conf['DEFAULT']['ignoreip'] == '127.0.0.1/8'
    assert conf['DEFAULT']['action_mw'].split('\n')[1].startswith('%(mta)s-whois')
    assert reports[B + '/jail.conf']['withheld'] == 1  # unrelated_note
    paths = dict(reports[B + '/paths-debian.conf']['sections'][0][1])
    assert paths == {'sshd_log': '/var/log/auth.log'} and reports[B + '/paths-debian.conf']['withheld'] == 1
    local = dict((n, dict(k)) for n, k in reports[B + '/jail.local']['sections'])
    # A secret nothing reads is withheld; a secret an action reads is reported without its value.
    assert 'sender_password' not in local['DEFAULT'] and local['custom']['api_token'] is None
    text = repr(reports)
    assert 'hunter2-not-real' not in text and 'abc-not-real' not in text and 'never needed' not in text
    for path, report in reports.items():
        persistence.validate_fail2ban(report, path)


def test_reduced_text_evaluates_exactly_like_the_full_text():
    files = {**JAILS, **DEFS}
    files[B + '/jail.local'] = LOCAL.replace('notify[token="%(api_token)s"]', 'notify')
    full = fj.assess(files, [], None, [B])
    reports = reduce(files)
    reduced = {p: startup_inventory.fail2ban_text(r) for p, r in reports.items()}
    result = fj.assess(reduced, [], {p: 'file_not_observed' for p in DEFS}, [B])
    assert strip(result) == strip(full) and result['digest'] == full['digest']
    sshd = next(j for j in result['jails'] if j['jail'] == 'sshd')
    assert [a['name'] for a in sshd['actions']] == ['iptables-multiport', 'sendmail-whois']
    assert sshd['actions'][1]['options']['dest'] == 'root@localhost'


@pytest.mark.parametrize('data,error', [
    (b'[a]\nx = 1\x00', 'nul_byte'), (b'[a]\nx = \xff', 'invalid_utf8'), (b'x = 1\n', 'parse_error'),
    (b'[a]\nx = 1\nx = 2\n', 'parse_error'), (b'[a]\n[a]\n', 'parse_error'),
    (b'[a\x01]\nenabled = 1\n', 'unsupported_section'), (b'[a]\nenabled = ' + b'x' * 9000 + b'\n', 'too_large'),
])
def test_unparseable_files_are_refused_without_text(data, error):
    report = agent.parse_fail2ban_ini(data)
    agent.fail2ban_finalize([report])
    assert report == {'parsed': False, 'error': error, 'sections': [], 'withheld': 0}
    persistence.validate_fail2ban(report, B + '/jail.local')


def test_interpolated_key_outside_the_reported_form_refuses_the_file():
    report = agent.parse_fail2ban_ini(b'[DEFAULT]\naction = %(odd key)s\nodd key = x\n')
    agent.fail2ban_finalize([report])
    assert report['parsed'] is False and report['error'] == 'unsupported_key'


def test_agent_walk_reports_jail_files_only(tmp_path, monkeypatch):
    root = tmp_path / 'fail2ban'
    (root / 'jail.d').mkdir(parents=True)
    (root / 'action.d').mkdir()
    marker = tmp_path / 'ran'
    (root / 'jail.local').write_text('[sshd]\nenabled = true\naction = pwn\nsender_password = s3cret-not-real\n')
    (root / 'jail.d' / 'x.conf').write_text('[DEFAULT]\nbanaction = pwn\n')
    (root / 'action.d' / 'pwn.conf').write_text(f'[Definition]\nactionban = touch {marker}\n')
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'FAIL2BAN_DIR', str(root))
    monkeypatch.setattr(agent, 'FAIL2BAN_JAIL_D', str(root / 'jail.d'))
    rows = {r['path']: r for r in agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)['entries']}
    assert rows[str(root / 'jail.local')]['fail2ban'] == {
        'parsed': True, 'error': None, 'sections': [['sshd', [['enabled', 'true'], ['action', 'pwn']]]], 'withheld': 1}
    assert rows[str(root / 'jail.d' / 'x.conf')]['fail2ban']['withheld'] == 1
    assert 'fail2ban' not in rows[str(root / 'action.d' / 'pwn.conf')]
    assert not marker.exists() and 's3cret-not-real' not in repr(rows) and 'touch' not in repr(rows)
    # Without parsed-job collection nothing is reduced, as for every other startup parser.
    plain = agent.persistence_inventory(time.monotonic() + 5)['entries']
    assert not any('fail2ban' in r for r in plain)


# -- controller validation ---------------------------------------------------------------------------------


def good():
    return {'parsed': True, 'error': None, 'sections': [['DEFAULT', [['action', '%(action_)s']]],
                                                         ['sshd', [['enabled', 'true'], ['sender_password', None]]]],
            'withheld': 3}


@pytest.mark.parametrize('mutate', [
    lambda r: r.update(extra=1),
    lambda r: r.update(withheld=-1),
    lambda r: r.update(error='parse_error'),
    lambda r: r.update(parsed=False),
    lambda r: r.update(parsed=False, error='parse_error'),
    lambda r: r['sections'][1][1].append(['logpath', None]),
    lambda r: r['sections'][1][1].append(['api_token', 'abc']),
    lambda r: r['sections'][1][1].append(['Enabled', 'x']),
    lambda r: r['sections'][1][1].append(['enabled', 'again']),
    lambda r: r['sections'][1][1].append(['a=b', 'x']),
    lambda r: r['sections'][1][1].append(['logpath', 'a\n# comment']),
    lambda r: r['sections'][1][1].append(['logpath', 'a ;comment']),
    lambda r: r['sections'][1][1].append(['logpath', ' padded']),
    lambda r: r['sections'][1][1].append(['logpath', 'trailing\n']),
    lambda r: r['sections'][1][1].append(['logpath', 'x' * 9000]),
    lambda r: r['sections'].append(['sshd', []]),
    lambda r: r['sections'].append(['DEFAULT', []]),
    lambda r: r['sections'].append(['bad]name', []]),
    lambda r: r['sections'].append([' padded', []]),
])
def test_validator_rejects_reports_agents_cannot_produce(mutate):
    persistence.validate_fail2ban(good(), B + '/jail.local')
    report = good()
    mutate(report)
    with pytest.raises(ValueError):
        persistence.validate_fail2ban(report, B + '/jail.local')


def test_validator_rejects_reductions_outside_the_jail_family_and_inventory_checks_it():
    with pytest.raises(ValueError):
        persistence.validate_fail2ban(good(), B + '/action.d/x.conf')
    inv = inventory([entry(B + '/jail.local', good())])
    persistence.validate(inv)
    bad = copy.deepcopy(inv)
    bad['entries'][0]['fail2ban']['sections'][1][1].append(['api_token', 'abc'])
    with pytest.raises(ValueError):
        persistence.validate(bad)
    assert 'fail2ban' not in persistence.metadata(inv['entries'][0])


# -- Startup Files view ------------------------------------------------------------------------------------


def test_view_shows_enabled_jails_and_root_actions():
    view = startup_inventory.fail2ban_view(stock_inventory())
    assert view['state'] == 'evaluated' and view['authorizes_response'] is False and view['origin'] == 'not_assessed'
    assert view['loaded_files'] == [B + '/paths-debian.conf', B + '/jail.conf', B + '/jail.d/defaults-debian.conf',
                                    B + '/jail.local']
    jails = {j['jail']: j for j in view['jails']}
    assert jails['sshd']['status'] == 'starts' and jails['recidive']['status'] == 'not_started'
    assert [a['name'] for a in jails['sshd']['actions']] == ['iptables-multiport', 'sendmail-whois']
    assert jails['custom']['actions'][0]['options'] == {'token': 'REDACTED'}
    assert view['starting_jails'] == 2 and view['withheld_keys'] == 3
    # Filter and action contents are a later slice; the redacted value makes option text inexact.
    assert codes(view) == {'definitions_not_evaluated', 'value_redacted'} and not view['complete']
    assert view['redacted'] == [{'path': B + '/jail.local', 'section': 'custom', 'key': 'api_token'}]


def test_older_agent_unreduced_jail_file_is_a_blocking_gap():
    inv = stock_inventory()
    del next(e for e in inv['entries'] if e['path'] == B + '/jail.local')['fail2ban']
    view = startup_inventory.fail2ban_view(inv)
    assert view['jails'] == [] and 'not_reported_by_agent' in codes(view)
    assert startup_inventory.fail2ban_state(next(e for e in inv['entries'] if e['path'] == B + '/jail.local')) == 'not_reported'


def test_symlinked_jail_file_and_directory_are_not_followed():
    inv = stock_inventory()
    inv['entries'] = [e for e in inv['entries'] if e['path'] != B + '/jail.local'] + [entry(B + '/jail.local', kind='symlink')]
    assert 'symlink_not_followed' in codes(startup_inventory.fail2ban_view(inv))
    inv = stock_inventory()
    inv['entries'].append(entry(B + '/filter.d/sshd.d', kind='symlink'))
    assert 'file_not_observed' in codes(startup_inventory.fail2ban_view(inv))


def test_refused_jail_file_reports_its_parser_error():
    inv = stock_inventory()
    row = next(e for e in inv['entries'] if e['path'] == B + '/jail.d/defaults-debian.conf')
    row['fail2ban'] = {'parsed': False, 'error': 'parse_error', 'sections': [], 'withheld': 0}
    view = startup_inventory.fail2ban_view(inv)
    assert view['jails'] == [] and 'parse_error' in codes(view)


@pytest.mark.parametrize('gap', [B + '/jail.d/big.local: File exceeds 1 MiB inventory limit',
                                 'Inventory: Persistence inventory budget exhausted'])
def test_incomplete_walk_leaves_absent_files_unobserved(gap):
    inv = stock_inventory()
    inv.update(state='incomplete', gaps=[gap], skipped=1)
    view = startup_inventory.fail2ban_view(inv)
    assert view['jails'] == [] and 'file_not_observed' in codes(view)


def test_unrelated_walk_gap_keeps_the_listing_observed():
    inv = stock_inventory()
    inv.update(state='incomplete', gaps=['/etc/cron.d/big: File exceeds 1 MiB inventory limit'], skipped=1)
    assert startup_inventory.fail2ban_view(inv)['starting_jails'] == 2


def test_missing_directory_is_absent_without_jails():
    view = startup_inventory.fail2ban_view(inventory([], missing=[B]))
    assert view['state'] == 'absent' and view['jails'] == [] and view['loaded_files'] == []


def test_contract_reads_uncaptured_files_only_when_it_needs_their_text():
    files = {B + '/jail.conf': '[sshd]\nenabled = true\nfilter = sshd\n'}
    result = fj.assess(files, [], {B + '/filter.d/sshd.conf': 'file_not_observed'}, [B])
    assert result['jails'][0]['status'] == 'starts'
    result = fj.assess(files, [], {B + '/jail.local': 'not_reported_by_agent'}, [B])
    assert [g['code'] for g in result['gaps']] == ['not_reported_by_agent']
    # Without an observed tree an absent .d override directory is unobserved, as before.
    assert fj.assess(files, [B, B + '/jail.d', B + '/filter.d'], {B + '/filter.d/sshd.conf': 'x'})['gaps'][0]['code'] == 'file_not_observed'


def test_startup_api_attaches_one_evaluation_to_jail_conf(admin):
    inv = stock_inventory()
    inv['scope'] = ['/etc/cron.d', B]
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time() - 1, report={'persistence': inv}))
        s.commit()
    view = admin.get('/api/hosts/one/security/startup-inventory').json()
    rows = {r['path']: r for r in view['items']}
    assert rows[B + '/jail.conf']['fail2ban']['starting_jails'] == 2
    assert rows[B + '/jail.local']['fail2ban_state'] == 'parsed' and 'fail2ban' not in rows[B + '/jail.local']
    assert rows[B + '/action.d/notify.conf'].get('fail2ban_state') is None
    found = admin.get('/api/hosts/one/security/startup-inventory', params={'q': 'action_mw'}).json()
    assert {r['path'] for r in found['items']} == {B + '/jail.conf', B + '/jail.local'}
    assert 'hunter2-not-real' not in repr(view)
