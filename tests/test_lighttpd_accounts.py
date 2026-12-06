"""lighttpd server.username/server.groupname resolution from agent NSS lookups (#1603 increment 5).

Agents look up only the literal names a file assigns to server.username/server.groupname, report uid/gid only,
and the controller rejects any other name. Startup Files then shows the account lighttpd drops to, or a
specific blocking gap when the account cannot be resolved."""
from __future__ import annotations

import copy
import grp
import pwd
import threading
import time

import pytest

from app import persistence, startup_inventory
from target import agent

CONF = '/etc/lighttpd/lighttpd.conf'
FCGI = '/etc/lighttpd/conf.d/fastcgi.conf'
BACKEND = 'fastcgi.server = ( ".php" => (( "bin-path" => "/usr/bin/php-cgi" )) )\n'
USERS = {'www-data': (33, 33), 'lighttpd': (990, 985), 'root': (0, 0)}
GROUPS = {'www-data': 33, 'lighttpd': 985, 'web': 1200}


@pytest.fixture
def nss(monkeypatch):
    calls = []

    def getpwnam(name):
        calls.append(('passwd', name))
        if name not in USERS:
            raise KeyError(name)
        return pwd.struct_passwd((name, 'x', *USERS[name], '', '/', '/bin/false'))

    def getgrnam(name):
        calls.append(('group', name))
        if name not in GROUPS:
            raise KeyError(name)
        return grp.struct_group((name, 'x', GROUPS[name], []))
    monkeypatch.setattr(pwd, 'getpwnam', getpwnam)
    monkeypatch.setattr(grp, 'getgrnam', getgrnam)
    return calls


def _row(path, text, deadline=None):
    row = {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1, 'sha256': 'a' * 64}
    row['lighttpd'] = agent.parse_lighttpd(text.encode(), deadline)
    return row


def _inventory(texts):
    return {'scope': ['/etc/lighttpd'], 'state': 'collected', 'entries': [_row(p, t) for p, t in texts.items()],
            'gaps': [], 'skipped': 0, 'missing_roots': []}


def _view(texts, mutate=None):
    inventory = _inventory(texts)
    if mutate:
        mutate(inventory)
    persistence.validate(inventory)
    return startup_inventory.lighttpd_view(inventory)


def _blocking(view):
    return {g['code'] for g in view['gaps'] if g['blocking']}


# Agent: which names are looked up.

def test_agent_looks_up_only_literal_account_assignments(nss):
    text = ('server.username = "lighttpd"\nserver.groupname := "web"\nserver.tag = "www-data"\n'
            'var.u = "root"\nserver.username = var.u + "x"\nserver.groupname = "a" + "b"\n'
            'accesslog.filename = "|/usr/bin/logger root"\n' + BACKEND)
    report = agent.parse_lighttpd(text.encode())
    assert sorted(nss) == [('group', 'web'), ('passwd', 'lighttpd')]
    assert report['accounts'] == {'passwd': {'lighttpd': [990, 985]}, 'group': {'web': 1200}, 'complete': True}
    assert persistence.lighttpd_account_names(report['tokens']) == (['lighttpd'], ['web'])


def test_a_name_without_an_entry_is_left_out_and_no_other_field_leaves_the_host(nss):
    report = agent.parse_lighttpd(b'server.username = "nobody-here"\nserver.groupname = "lighttpd"\n')
    assert report['accounts'] == {'passwd': {}, 'group': {'lighttpd': 985}, 'complete': True}
    assert agent.parse_lighttpd(b'server.port = 80\n')['accounts'] == {'passwd': {}, 'group': {}, 'complete': True}


@pytest.mark.parametrize('text', ['server.username = "a:b"\n', 'server.username = ""\n',
                                  'server.username = "' + 'u' * 257 + '"\n', 'server.username = "tab\there"\n'])
def test_names_passwd_text_cannot_hold_are_not_looked_up(nss, text):
    report = agent.parse_lighttpd(text.encode())
    assert nss == [] and report['accounts'] == {'passwd': {}, 'group': {}, 'complete': True}


def test_redacted_or_too_many_account_values_report_incomplete_lookups(nss, monkeypatch):
    monkeypatch.setattr(agent, 'redact_cron_command', lambda value: ('[redacted]', True) if value == 'svc' else (value, False))
    redacted = agent.parse_lighttpd(b'server.username = "svc"\n')
    assert redacted['redacted'] and redacted['accounts'] == {'passwd': {}, 'group': {}, 'complete': False}
    many = ''.join(f'server.username = "u{i}"\n' for i in range(agent.LIGHTTPD_ACCOUNTS + 1))
    assert agent.parse_lighttpd(many.encode())['accounts']['complete'] is False
    assert nss == []


def test_unparsed_lexing_gap_and_truncated_files_carry_no_lookups(nss, monkeypatch):
    assert 'accounts' not in agent.parse_lighttpd(b'server.username = "x\x00"\n')
    assert 'accounts' not in agent.parse_lighttpd(b'server.username = "www-data\n')
    monkeypatch.setattr(agent, 'LIGHTTPD_TOKEN_LIMIT', 3)
    assert 'accounts' not in agent.parse_lighttpd(b'server.username = "www-data"\nserver.port = 80\n')
    assert nss == []


def test_slow_nss_past_the_deadline_reports_nothing(monkeypatch):
    release = threading.Event()

    def slow(name):
        release.wait(5)
        return pwd.struct_passwd((name, 'x', 33, 33, '', '/', '/bin/false'))
    monkeypatch.setattr(pwd, 'getpwnam', slow)
    started = time.monotonic()
    report = agent.parse_lighttpd(b'server.username = "www-data"\n', time.monotonic() + 0.2)
    release.set()
    assert time.monotonic() - started < 2
    assert report['accounts'] == {'passwd': {}, 'group': {}, 'complete': False}


# Controller validation.

@pytest.mark.parametrize('mutate', [
    lambda a: a['passwd'].update({'root': [0, 0]}),
    lambda a: a['group'].update({'root': 0}),
    lambda a: a.update(complete=False),
    lambda a: a['passwd'].update({'lighttpd': [990]}),
    lambda a: a['passwd'].update({'lighttpd': [-1, 0]}),
    lambda a: a['passwd'].update({'lighttpd': [2**32 - 1, 0]}),
    lambda a: a['passwd'].update({'lighttpd': [True, 0]}),
    lambda a: a['group'].update({'web': '1200'}),
    lambda a: a.update(extra=1),
    lambda a: a.update(complete=1),
])
def test_validation_rejects_names_and_values_the_file_did_not_assign(nss, mutate):
    inventory = _inventory({CONF: 'server.username = "lighttpd"\nserver.groupname = "web"\n'})
    persistence.validate(copy.deepcopy(inventory))
    mutate(inventory['entries'][0]['lighttpd']['accounts'])
    with pytest.raises(ValueError):
        persistence.validate(inventory)


def test_validation_rejects_names_built_from_expressions_or_lookups_on_unevaluated_reports(nss):
    built = _inventory({CONF: 'var.u = "lighttpd"\nserver.username = var.u + ""\nserver.tag = "lighttpd"\n'})
    built['entries'][0]['lighttpd']['accounts']['passwd']['lighttpd'] = [990, 985]
    with pytest.raises(ValueError, match='not assigned'):
        persistence.validate(built)
    lexing = _inventory({CONF: 'server.username = "www-data\n'})
    lexing['entries'][0]['lighttpd']['accounts'] = {'passwd': {}, 'group': {}, 'complete': True}
    with pytest.raises(ValueError, match='without evaluated tokens'):
        persistence.validate(lexing)


def test_older_agent_reports_without_lookups_stay_valid(nss):
    inventory = _inventory({CONF: 'server.username = "www-data"\n' + BACKEND})
    del inventory['entries'][0]['lighttpd']['accounts']
    persistence.validate(inventory)
    view = startup_inventory.lighttpd_view(inventory)
    assert 'account_not_reported' in _blocking(view) and not view['accounts_resolved']
    assert view['commands'][0]['account'] == 'www-data' and view['commands'][0]['uid'] is None
    assert view['root_commands'] == [0]
    assert not {'passwd_not_captured', 'group_not_captured'} & {g['code'] for g in view['gaps']}


# Startup Files view.

def test_resolved_account_shows_uid_and_gid_and_is_not_privileged(nss):
    view = _view({CONF: 'server.username = "lighttpd"\nserver.groupname = "web"\ninclude "conf.d/*.conf"\n',
                  FCGI: BACKEND + 'server.errorlog = "|/usr/bin/logger -t lt"\n'})
    assert view['accounts_resolved'] and _blocking(view) == set()
    assert (view['server_user'], view['server_uid'], view['server_group'], view['server_gid']) == ('lighttpd', 990, 'web', 1200)
    assert [(c['kind'], c['uid'], c['gid'], c['starts']) for c in view['commands']] == [
        ('fastcgi', 990, 1200, True), ('piped_logger', 990, 1200, True)]
    assert view['root_commands'] == [] and view['config_complete']
    assert view['authorizes_response'] is False and view['origin'] == 'not_assessed'


def test_without_groupname_the_users_primary_group_applies(nss):
    view = _view({CONF: 'server.username = "lighttpd"\n' + BACKEND})
    assert (view['server_uid'], view['server_gid'], view['server_group']) == (990, 985, None)


def test_root_server_username_counts_as_privileged(nss):
    view = _view({CONF: 'server.username = "root"\n' + BACKEND})
    assert view['server_uid'] == 0 and view['root_commands'] == [0]


@pytest.mark.parametrize('text,code', [('server.username = "ghost"\n', 'unknown_user'),
                                       ('server.username = "lighttpd"\nserver.groupname = "nogroup-x"\n', 'unknown_group')])
def test_an_account_nss_did_not_find_is_one_lighttpd_rejects(nss, text, code):
    view = _view({CONF: text + BACKEND})
    assert code in _blocking(view) and view['accounts_resolved']
    assert view['config_accepted'] is False and view['commands'][0]['starts'] is False


def test_an_account_built_from_a_variable_is_not_looked_up(nss):
    view = _view({CONF: 'var.who = "lighttpd"\nserver.username = var.who\n' + BACKEND})
    assert view['server_user'] == 'lighttpd' and 'account_not_looked_up' in _blocking(view)
    assert view['server_uid'] is None and view['root_commands'] == [0] and not view['accounts_resolved']


def test_a_later_literal_in_another_file_is_resolved_from_that_files_lookup(nss):
    view = _view({CONF: 'server.username = "www-data"\ninclude "conf.d/*.conf"\n', FCGI: 'server.username := "lighttpd"\n' + BACKEND})
    assert (view['server_user'], view['server_uid']) == ('lighttpd', 990) and view['accounts_resolved']


def test_incomplete_and_conflicting_lookups_leave_specific_gaps(nss):
    texts = {CONF: 'server.username = "lighttpd"\ninclude "conf.d/*.conf"\n', FCGI: 'server.username := "lighttpd"\n' + BACKEND}

    def incomplete(inventory):
        for entry in inventory['entries']:
            entry['lighttpd']['accounts'] = {'passwd': {}, 'group': {}, 'complete': False}
    view = _view(texts, incomplete)
    assert 'account_incomplete' in _blocking(view) and view['commands'][0]['uid'] is None

    def one_incomplete(inventory):
        inventory['entries'][0]['lighttpd']['accounts'] = {'passwd': {}, 'group': {}, 'complete': False}
    assert _view(texts, one_incomplete)['server_uid'] == 990

    def conflict(inventory):
        inventory['entries'][1]['lighttpd']['accounts']['passwd']['lighttpd'] = [991, 985]
    view = _view(texts, conflict)
    assert 'account_lookup_conflict' in _blocking(view) and view['server_uid'] is None


def test_agent_inventory_end_to_end(nss, tmp_path, monkeypatch):
    root = tmp_path / 'lighttpd'
    (root / 'conf.d').mkdir(parents=True)
    (root / 'lighttpd.conf').write_text('server.username = "lighttpd"\nserver.groupname = "lighttpd"\ninclude "conf.d/*.conf"\n')
    (root / 'conf.d' / 'fastcgi.conf').write_text(BACKEND)
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', (str(root),))
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', ())
    monkeypatch.setattr(agent, 'LIGHTTPD_DIR', str(root))
    # Keep the walk off the host's package database (#1603 increment 6 queries dpkg for reduced files).
    monkeypatch.setattr(agent._bridge(), 'rpm_backend', lambda: True)
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    assert sorted(set(nss)) == [('group', 'lighttpd'), ('passwd', 'lighttpd')]
    inventory = eval(repr(result).replace(str(root), '/etc/lighttpd'))  # noqa: S307 - repr of plain literals produced above
    inventory['scope'] = ['/etc/lighttpd']
    persistence.validate(inventory)
    view = startup_inventory.lighttpd_view(inventory)
    assert [(c['command'], c['uid'], c['gid']) for c in view['commands']] == [('/usr/bin/php-cgi', 990, 985)]
    assert view['root_commands'] == [] and _blocking(view) == set()
