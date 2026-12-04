"""collectd Exec account resolution from agent NSS lookups (#1551 increment 4).

collectd's exec plugin resolves each ``user[:group]`` with getpwnam_r/getgrnam_r when it starts a program,
refuses root and unknown users, and ignores an unknown group. Agents now look up only the names the kept
Exec/NotificationExec lines of a parsed file name, and the controller validates that no other passwd/group
entry was sent before it hands the lookups to app/collectd_exec. Older agents keep the blocking gap.
"""
import collections
import copy
import inspect
import threading
import time
from unittest import mock

import pytest

from app import collectd_exec as ce, persistence, startup_inventory as si
from target import agent

DEB = ce.DEFAULT_CONFIG
Pw = collections.namedtuple('Pw', 'pw_uid pw_gid')
Gr = collections.namedtuple('Gr', 'gr_gid')
USERS = {'collectd-run': Pw(998, 997), 'root': Pw(0, 0), 'svc': Pw(1001, 1001)}
GROUPS = {'root': Gr(0), 'adm': Gr(4), 'svc': Gr(1001)}
CONF = ('LoadPlugin exec\n<Plugin exec>\n'
        ' Exec "collectd-run:root" "/usr/local/bin/probe" "--x"\n'
        ' Exec "collectd-run:missing" "/usr/local/bin/a"\n'
        ' NotificationExec "root" "/usr/local/bin/notify"\n'
        ' Exec "ghost" "/usr/local/bin/ghost"\n'
        ' Exec "svc:" "/usr/local/bin/svc"\n'
        ' Exec "collectd-run:adm" "/usr/local/bin/adm"\n'
        '</Plugin>\n')


def lookups(users=USERS, groups=GROUPS):
    calls = []

    def getpwnam(name):
        calls.append(('passwd', name))
        if name in users:
            return users[name]
        raise KeyError(name)

    def getgrnam(name):
        calls.append(('group', name))
        if name in groups:
            return groups[name]
        raise KeyError(name)
    return calls, mock.patch('pwd.getpwnam', getpwnam), mock.patch('grp.getgrnam', getgrnam)


def parse(text, users=USERS, groups=GROUPS):
    calls, pw, gr = lookups(users, groups)
    with pw, gr:
        result = agent.parse_collectd(text.encode('utf-8'))
    return result, calls


def inventory(reports):
    entries = [{'path': p, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 1, 'sha256': '0' * 64,
                'collectd': r} for p, r in reports.items()]
    for e in entries:
        persistence.validate_collectd(e['collectd'], e['path'])
    return {'state': 'collected', 'entries': entries, 'missing_roots': []}


def view(reports):
    return si.collectd_view(inventory(reports), DEB)


def test_agent_looks_up_only_the_exec_account_names():
    text = CONF + 'LoadPlugin network\n<Plugin network>\n Username "netuser"\n</Plugin>\n'
    result, calls = parse(text)
    assert sorted({name for _, name in calls if _ == 'passwd'}) == ['collectd-run', 'ghost', 'root', 'svc']
    assert sorted({name for _, name in calls if _ == 'group'}) == ['adm', 'missing', 'root']
    assert result['accounts'] == {'passwd': {'collectd-run': [998, 997], 'root': [0, 0], 'svc': [1001, 1001]},
                                  'group': {'root': 0, 'adm': 4}, 'complete': True}
    assert 'netuser' not in repr(result)
    persistence.validate_collectd(result, DEB)


def test_programs_show_uid_gid_refusal_and_root_group():
    result, _ = parse(CONF)
    tab = view({DEB: result})
    rows = {p['executable'].rsplit('/', 1)[1]: p for p in tab['programs']}
    assert (rows['probe']['uid'], rows['probe']['effective_gid'], rows['probe']['runs_with_root_group'],
            rows['probe']['supplementary_gids'], rows['probe']['starts']) == (998, 0, True, [997, 0], True)
    assert (rows['a']['group_status'], rows['a']['effective_gid'], rows['a']['starts']) == ('unknown_group_ignored', 997, True)
    assert (rows['notify']['refused'], rows['notify']['starts']) == ('root_user', False)
    assert (rows['ghost']['refused'], rows['ghost']['starts']) == ('unknown_user', False)
    assert (rows['svc']['group_status'], rows['svc']['effective_gid']) == ('primary', 1001)
    assert (rows['adm']['effective_gid'], rows['adm']['runs_with_root_group']) == (4, False)
    assert tab['accounts_resolved'] is True and tab['root_group_programs'] == 1
    assert not any(g['code'] in ('passwd_group_not_captured', 'passwd_not_supplied', 'group_not_supplied') for g in tab['gaps'])
    assert 'NSS lookups' in tab['run_as']
    assert tab['authorizes_response'] is False and tab['complete'] is False


def test_view_matches_the_contract_run_with_the_same_databases():
    result, _ = parse(CONF)
    tab = view({DEB: result})
    passwd = ''.join(f'{n}:x:{e.pw_uid}:{e.pw_gid}:Real Name:/home/{n}:/bin/sh\n' for n, e in USERS.items())
    group = ''.join(f'{n}:x:{e.gr_gid}:member\n' for n, e in GROUPS.items())
    expected = ce.evaluate(files={DEB: CONF}, directories={'/etc/collectd': ['collectd.conf'], '/etc/collectd.d': []},
                           passwd_text=passwd, group_text=group)
    keys = ('uid', 'gid', 'effective_gid', 'supplementary_gids', 'refused', 'group_status', 'runs_with_root_group', 'starts')
    assert [{k: p[k] for k in keys} for p in tab['programs']] == [{k: p[k] for k in keys} for p in expected['programs']]


def test_older_agent_keeps_the_blocking_gap():
    result, _ = parse(CONF)
    del result['accounts']
    tab = view({DEB: result})
    assert tab['accounts_resolved'] is False
    assert all(p['starts'] is None and p['uid'] is None for p in tab['programs'])
    gap = [g for g in tab['gaps'] if g['code'] == 'passwd_group_not_captured']
    assert gap and gap[0]['blocking'] and gap[0]['path'] == DEB


def test_one_older_file_leaves_every_account_unresolved():
    new, _ = parse(CONF)
    old, _ = parse('<Plugin exec>\n Exec "svc" "/opt/x"\n</Plugin>\n')
    del old['accounts']
    tab = view({DEB: new, '/etc/collectd/collectd.conf.d/x.conf': old})
    assert tab['accounts_resolved'] is False
    assert any(g['code'] == 'passwd_group_not_captured' and g['path'].endswith('x.conf') for g in tab['gaps'])


def test_conflicting_lookups_are_not_guessed():
    a, _ = parse(CONF)
    b, _ = parse('<Plugin exec>\n Exec "svc" "/opt/x"\n</Plugin>\n', users={'svc': Pw(2000, 2000)})
    tab = view({DEB: a, '/etc/collectd/collectd.conf.d/x.conf': b})
    assert tab['accounts_resolved'] is False
    assert any(g['code'] == 'account_lookup_conflict' and g['blocking'] for g in tab['gaps'])
    assert all(p['uid'] is None for p in tab['programs'])


def test_group_name_with_a_colon_is_not_written_into_group_text():
    text = 'LoadPlugin exec\n<Plugin exec>\n Exec "svc:a:b" "/opt/x"\n</Plugin>\n'
    result, _ = parse(text, groups={'a:b': Gr(0)})
    assert result['accounts']['group'] == {'a:b': 0} and result['accounts']['complete'] is True
    tab = view({DEB: result})
    assert tab['accounts_resolved'] is False
    assert any(g['code'] == 'account_name_unrepresentable' for g in tab['gaps'])


def test_too_many_names_truncates_without_lookups():
    lines = ''.join(f' Exec "u{i}" "/opt/p"\n' for i in range(agent.COLLECTD_ACCOUNTS + 1))
    result, calls = parse('LoadPlugin exec\n<Plugin exec>\n' + lines + '</Plugin>\n')
    assert result['truncated'] is True and calls == []
    assert result['accounts'] == {'passwd': {}, 'group': {}, 'complete': True}
    persistence.validate_collectd(result, DEB)
    assert any(g['code'] == 'items_truncated' for g in view({DEB: result})['gaps'])


def test_unparsed_and_rejected_files_carry_no_lookups():
    for data in (b'\x00', b'\xff', b'Exec\n'):
        calls, pw, gr = lookups()
        with pw, gr:
            result = agent.parse_collectd(data)
        assert calls == [] and result['accounts'] == {'passwd': {}, 'group': {}, 'complete': True}
        persistence.validate_collectd(result, DEB)
        bad = copy.deepcopy(result)
        bad['accounts']['passwd']['root'] = [0, 0]
        with pytest.raises(ValueError):
            persistence.validate_collectd(bad, DEB)


@pytest.mark.parametrize('mutate', [
    lambda a: a['passwd'].__setitem__('netuser', [5, 5]),        # not named by an Exec line
    lambda a: a['group'].__setitem__('ghost', 5),                # a user name is not a group name here
    lambda a: a['group'].__setitem__('collectd-run', 5),         # no Exec line names this group
    lambda a: a['passwd'].__setitem__('svc', [1001]),
    lambda a: a['passwd'].__setitem__('svc', [True, 1]),
    lambda a: a['passwd'].__setitem__('svc', [-1, 1]),
    lambda a: a['passwd'].__setitem__('svc', [2 ** 32 - 1, 1]),
    lambda a: a['passwd'].__setitem__('svc', (1, 1)),
    lambda a: a['group'].__setitem__('adm', '4'),
    lambda a: a.__setitem__('shadow', {}),
    lambda a: a.pop('group'),
    lambda a: a.pop('complete'),
    lambda a: a.__setitem__('complete', 1),
    lambda a: a.__setitem__('complete', False),                   # an incomplete lookup reports no names
])
def test_validator_rejects_reports_agents_never_produce(mutate):
    result, _ = parse(CONF)
    persistence.validate_collectd(result, DEB)
    bad = copy.deepcopy(result)
    mutate(bad['accounts'])
    with pytest.raises(ValueError):
        persistence.validate_collectd(bad, DEB)


def test_truncated_report_carries_no_lookups():
    result, _ = parse(CONF)
    bad = copy.deepcopy(result)
    bad['truncated'] = True
    with pytest.raises(ValueError):
        persistence.validate_collectd(bad, DEB)


def test_accounts_stay_out_of_comparison_metadata():
    result, _ = parse(CONF)
    row = {'path': DEB, 'kind': 'regular', 'collectd': result}
    assert 'collectd' not in persistence.metadata(row)


class Clock:
    """A monotonic clock that each NSS lookup advances, like a slow LDAP/SSSD backend."""

    def __init__(self, step):
        self.now, self.step = 1000.0, step

    def __call__(self):
        return self.now


def test_slow_nss_stops_at_the_inventory_deadline_and_reports_incomplete():
    # Review of e181801: ten Exec users with a two-second lookup each must not run past a 15 s inventory budget.
    clock = Clock(2.0)
    calls = []

    def getpwnam(name):
        calls.append(name)
        clock.now += clock.step
        return Pw(2000 + len(calls), 2000)
    text = 'LoadPlugin exec\n<Plugin exec>\n' + ''.join(f' Exec "u{i}" "/opt/p{i}"\n' for i in range(10)) + '</Plugin>\n'
    with mock.patch('pwd.getpwnam', getpwnam), mock.patch.object(agent.time, 'monotonic', clock), \
            mock.patch.object(agent.threading, 'Thread', InlineThread):
        result = agent.parse_collectd(text.encode(), clock.now + 15)
    assert len(calls) == 8  # the lookup that starts at 14 s ends at 16 s; the ninth never starts
    assert result['accounts'] == {'passwd': {}, 'group': {}, 'complete': False}
    persistence.validate_collectd(result, DEB)
    tab = view({DEB: result})
    assert tab['accounts_resolved'] is False and all(p['uid'] is None and p['starts'] is None for p in tab['programs'])
    assert any(g['code'] == 'account_lookup_incomplete' and g['blocking'] for g in tab['gaps'])


class InlineThread:
    """Runs the lookup worker synchronously so the fake clock decides when the queue stops."""

    def __init__(self, target, name=None, daemon=None):
        self.target = target

    def start(self):
        self.target()

    def join(self, timeout=None):
        pass


def test_a_hung_nss_lookup_does_not_hold_the_capture_past_the_deadline():
    release = threading.Event()

    def getpwnam(name):
        release.wait(10)
        return Pw(1, 1)
    try:
        with mock.patch('pwd.getpwnam', getpwnam):
            started = time.monotonic()
            result = agent.parse_collectd(CONF.encode(), started + 0.3)
            elapsed = time.monotonic() - started
    finally:
        release.set()
    assert elapsed < 2
    assert result['accounts'] == {'passwd': {}, 'group': {}, 'complete': False}
    persistence.validate_collectd(result, DEB)


def test_lookups_within_the_deadline_are_complete():
    calls, pw, gr = lookups()
    with pw, gr:
        result = agent.parse_collectd(CONF.encode(), time.monotonic() + 30)
    assert result['accounts']['complete'] is True and result['accounts']['passwd']['svc'] == [1001, 1001]


def test_inventory_capture_passes_its_deadline_to_the_lookups():
    source = inspect.getsource(agent.persistence_inventory)
    assert 'parse_collectd(bytes(content),deadline)' in source
