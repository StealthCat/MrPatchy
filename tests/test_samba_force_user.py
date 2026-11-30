"""force user accounts reported by agents (#1580 increment 7).

Format 3 agents look up each ``force user`` value in an /etc/samba file through NSS, in the order smbd's
``Get_Pwnam_internals`` (source3/lib/username.c, Samba 4.19, ``username level = 0``) tries: lowercase, then as
given, then uppercase. They report the uid of each name that resolves. The controller resolves a force user
only from those uids, so the Startup Files view can say whether preexec/postexec, ``dfree command`` and
``magic script`` run as root or as the forced account. Unresolved names stay a blocking gap.
"""
import copy
import pwd
from types import SimpleNamespace

import pytest

from app import persistence, startup_inventory as si
from target import agent

CONF = '/etc/samba/smb.conf'


@pytest.fixture
def accounts(monkeypatch):
    """A fake NSS passwd database; records every name agents look up."""
    table = {'root': 0, 'bob': 1001, 'Carol': 1002, 'DAVE': 1003, 'toor': 0}
    calls = []

    def getpwnam(name):
        calls.append(name)
        if name not in table:
            raise KeyError(name)
        return SimpleNamespace(pw_name=name, pw_uid=table[name])

    monkeypatch.setattr(pwd, 'getpwnam', getpwnam)
    return SimpleNamespace(table=table, calls=calls)


def _report(text, path=CONF):
    report = agent.parse_smb_conf(text.encode('utf-8'))
    persistence.validate_samba(report, path)
    return report


def _entry(path, report):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'mtime_ns': 0,
            'sha256': '0' * 64, 'samba': report}


def _view(*entries):
    inventory = {'state': 'collected', 'entries': list(entries), 'missing_roots': [], 'scope': ['/etc/samba'],
                 'gaps': [], 'skipped': 0}
    persistence.validate(inventory)
    return si.samba_view(inventory)


def _accounts(view):
    return {(c['share'], c['parameter']): (c['account'], c['forced_user']) for c in view['commands']}


def test_agent_looks_up_names_in_smbd_order(accounts):
    accounts.table['Bob'] = 2000  # lowercase is tried first, so 'Bob' resolves to bob's uid
    report = _report('[a]\nforce user = Bob\n[b]\nforce user = carol\n[c]\nforce user = Carol\n[d]\nforce user = dave\n'
                     '[e]\nforce user = nobody-here\n[f]\nForce  User = Bob\n')
    assert report['format'] == 3
    assert report['accounts'] == {'Bob': 1001, 'Carol': 1002, 'dave': 1003}
    # Each distinct value once: lowercase, as given (when different), uppercase (when different).
    assert accounts.calls == ['bob', 'carol', 'CAROL', 'carol', 'Carol', 'dave', 'DAVE',
                              'nobody-here', 'NOBODY-HERE']


@pytest.mark.parametrize('value', ['%U', 'a%Sb', 'dom:bob', 'bøb', 'x' * 257])
def test_agent_does_not_look_up_macros_colons_non_ascii_or_long_names(accounts, value):
    accounts.table[value] = 5
    accounts.table[value.lower()] = 5
    report = _report(f'[a]\nforce user = {value}\n')
    assert report['accounts'] == {} and accounts.calls == []


def test_agent_bounds_lookups_and_reports_nothing_for_unparsed_files(accounts):
    text = ''.join(f'[s{i}]\nforce user = u{i}\n' for i in range(40))
    for i in range(40):
        accounts.table[f'u{i}'] = 3000 + i
    report = _report(text)
    assert len(report['accounts']) == agent.SAMBA_ACCOUNTS == persistence.SAMBA_ACCOUNTS
    assert len(accounts.calls) == agent.SAMBA_ACCOUNTS
    assert agent.parse_smb_conf(b'[s]\nforce user = bob\x00\n')['accounts'] == {}
    # admin users and other parameters are never looked up.
    accounts.calls.clear()
    assert _report('[s]\nadmin users = bob\npath = /srv\n')['accounts'] == {} and accounts.calls == []


def _valid():
    return {'parsed': True, 'error': None, 'dropped': 0, 'truncated': False, 'format': 3,
            'lines': [{'line': 1, 'op': 'section', 'name': 's'},
                      {'line': 2, 'op': 'set', 'name': 'force user', 'value': 'bob', 'redacted': False}],
            'accounts': {'bob': 1001}}


@pytest.mark.parametrize('mutate', [
    lambda r: r['accounts'].update({'alice': 1}),          # not a force user value in this file
    lambda r: r['accounts'].update({'bob': -1}),
    lambda r: r['accounts'].update({'bob': 2 ** 32}),
    lambda r: r['accounts'].update({'bob': True}),
    lambda r: r['accounts'].update({'bob': '1001'}),
    lambda r: r.update(accounts=[]),
    lambda r: r.pop('accounts'),                            # format 3 always reports accounts
    lambda r: r.update(format=2),                          # format 2 never does
    lambda r: r.pop('format'),
    lambda r: r.update(format=4),
    lambda r: (r['lines'][1].update(value='%U'), r.update(accounts={'%U': 0})),
    lambda r: (r['lines'][1].update(value='a:b'), r.update(accounts={'a:b': 0})),
    lambda r: (r['lines'][1].update(name='admin users'), None),
    lambda r: r.update(accounts={f'u{i}': i for i in range(33)}),
    lambda r: r.update(parsed=False, error='nul_byte', lines=[]),
])
def test_validation_rejects_accounts_agents_do_not_produce(mutate):
    persistence.validate_samba(_valid(), CONF)
    report = copy.deepcopy(_valid())
    mutate(report)
    with pytest.raises(ValueError):
        persistence.validate_samba(report, CONF)


def test_validation_accepts_earlier_formats_without_accounts():
    for fmt in (None, 2):
        report = _valid()
        report.pop('accounts')
        if fmt is None:
            report.pop('format')
        else:
            report['format'] = fmt
        persistence.validate_samba(report, CONF)


def test_view_resolves_force_user_from_agent_accounts(accounts):
    view = _view(_entry(CONF, _report(
        '[global]\ninclude = /etc/samba/shares.conf\n[data]\nforce user = bob\npreexec = /bin/log %u\n'
        'dfree command = /bin/df\n[admin]\nforce user = toor\npostexec = /bin/done\n'
        '[gone]\nforce user = nobody-here\npreexec = /bin/x\n')),
        _entry('/etc/samba/shares.conf', _report('[inc]\nforce user = Carol\nmagic script = run.sh\n', '/etc/samba/shares.conf')))
    got = _accounts(view)
    assert got[('data', 'preexec')] == ('forced_user', 'bob')
    assert got[('data', 'dfree command')] == ('forced_user', 'bob')
    assert got[('admin', 'postexec')] == ('root', 'toor')  # a name resolving to uid 0 runs as root
    assert got[('inc', 'magic script')] == ('forced_user', 'Carol')  # resolved from the include's own report
    assert got[('gone', 'preexec')] == ('not_assessed', 'nobody-here')
    codes = [g['code'] for g in view['gaps']]
    assert 'passwd_not_collected' not in codes
    assert [g['code'] for g in view['gaps'] if g['blocking']] == ['unresolved_force_user']
    assert view['complete'] is False and view['authorizes_response'] is False and view['origin'] == 'not_assessed'


def test_view_is_complete_when_every_force_user_resolves(accounts):
    view = _view(_entry(CONF, _report('[data]\nforce user = bob\npreexec = /bin/log %u\n')))
    assert _accounts(view)[('data', 'preexec')] == ('forced_user', 'bob')
    assert view['complete'] is True and not view['gaps'][:-1] and view['gaps'][-1]['code'] == 'service_options_not_evaluated'


def test_older_agents_keep_force_user_unresolved(accounts):
    report = _report('[data]\nforce user = bob\npreexec = /bin/log %u\n')
    report['format'] = 2
    report.pop('accounts')
    view = _view(_entry(CONF, report))
    assert _accounts(view)[('data', 'preexec')] == ('not_assessed', 'bob')
    gaps = {g['code']: g['blocking'] for g in view['gaps']}
    assert gaps['unresolved_force_user'] is True and gaps['passwd_not_collected'] is False
    assert view['complete'] is False


def _hand(lines, accounts):
    """A validated format 3 report built directly (agents report only names their own file sets)."""
    report = {'parsed': True, 'error': None, 'dropped': 0, 'truncated': False, 'format': 3,
              'lines': [{'line': n, 'op': 'section', 'name': v[1:-1]} if v.startswith('[') else
                        {'line': n, 'op': 'set', 'name': v.split('=', 1)[0], 'value': v.split('=', 1)[1], 'redacted': False}
                        for n, v in enumerate(lines, 1)],
              'accounts': accounts}
    return report


@pytest.mark.parametrize('order', [0, 1])
def test_view_binds_uids_to_the_file_that_sets_force_user(order):
    """Review of 5f93d78: another file's lookup of the same name must not decide the account, in either order."""
    main = _entry(CONF, _hand(['[data]', 'force user=svc', 'preexec=/bin/log'], {'svc': 1200}))
    other = _entry('/etc/samba/other.conf', _hand(['[unused]', 'force user=svc'], {'svc': 0}))
    view = _view(*([main, other] if order == 0 else [other, main]))
    assert _accounts(view)[('data', 'preexec')] == ('forced_user', 'svc')


def test_view_does_not_resolve_from_a_lookup_in_another_file():
    main = _entry(CONF, _hand(['[data]', 'force user=svc', 'preexec=/bin/log'], {}))
    other = _entry('/etc/samba/other.conf', _hand(['[unused]', 'force user=svc'], {'svc': 0}))
    view = _view(main, other)
    assert _accounts(view)[('data', 'preexec')] == ('not_assessed', 'svc')
    assert any(g['code'] == 'unresolved_force_user' and g['blocking'] for g in view['gaps'])


def test_view_does_not_resolve_a_differently_cased_value_from_another_lookup():
    """The legacy passwd fallback tried name.lower(); per-directive observations only match the exact value."""
    main = _entry(CONF, _hand(['[data]', 'force user=SVC', 'preexec=/bin/log'], {}))
    other = _entry('/etc/samba/other.conf', _hand(['[unused]', 'force user=svc'], {'svc': 0}))
    view = _view(main, other)
    assert _accounts(view)[('data', 'preexec')] == ('not_assessed', 'SVC')
    assert view['complete'] is False


def test_contract_passwd_fallback_still_resolves_for_callers_with_passwd_text():
    from app import samba_commands
    result = samba_commands.analyze('[data]\nforce user = SVC\npreexec = /bin/log\n', {}, passwd_text='svc:x:0:0::/:/bin/sh\n')
    assert [c['account'] for c in result['commands'] if c['parameter'] == 'preexec'] == ['root']
