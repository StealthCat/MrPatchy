"""Agent-reported /etc/gitconfig entries evaluate exactly like the full file (#1535 increment 3).

Agents cannot import the controller. They parse /etc/gitconfig with their own copy of the git 2.43
config.c rules in app/git_system_config.parse_config and report only the entries the contract reads.
The controller validates the report and runs app/git_system_config over the pre-parsed entries. These
tests compare that path with the contract run on the full original text, over hand-written cases and a
seeded random grammar, check that secrets and unread values never leave the agent, and check that the
validator rejects reports an agent never produces.
"""
import copy
import random
import time

import pytest

from app import git_system_config as gc, persistence, startup_inventory as si
from target import agent

CONF = persistence.GIT_SYSTEM_CONFIG
BASE = (
    '[core]\n'
    '\tpager = less -R\n'
    '\teditor = vim\n'
    '\tfsmonitor = /usr/local/bin/watchman-hook\n'
    '\thooksPath = /srv/git-hooks\n'
    '[alias]\n'
    '\tup = !git fetch --all && git status\n'
    '\tst = status\n'
    '[credential]\n'
    '\thelper = cache --timeout=600\n'
    '[credential "https://git.example.com"]\n'
    '\thelper = /usr/local/bin/helper\n'
    '[diff "pdf"]\n'
    '\ttextconv = pdftotext\n'
    '[filter "lfs"]\n'
    '\tclean = git-lfs clean -- %f\n'
    '\tsmudge = git-lfs smudge -- %f\n'
    '\tprocess = git-lfs filter-process\n'
    '\trequired = true\n'
    '[user]\n'
    '\tname = Root\n'
    '[init]\n'
    '\tdefaultBranch = main\n'
)


def _report(text):
    report = agent.parse_git_system_config(text.encode('utf-8') if isinstance(text, str) else text)
    persistence.validate_git_config(report, CONF)
    return report


def _entry(text):
    return {'path': CONF, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text),
            'mtime_ns': 0, 'sha256': '0' * 64, 'git_config': _report(text)}


def _view(text):
    return si.git_system_view(_entry(text))


def _full(text):
    return gc.assess_system_gitconfig({CONF: text})


def _bounded(items):
    return [{k: (v[:300] if isinstance(v, str) else v) for k, v in i.items()} for i in items]


def _comparable(result):
    return {'executions': _bounded(result['executions']), 'includes': _bounded(result['includes']),
            'transport_risks': _bounded(result['transport_risks']),
            'gaps': sorted((g['reason'], g.get('line') or 0) for g in result['gaps']),
            'warnings': sorted((w['reason'], w.get('line') or 0) for w in result['warnings']
                               if w['reason'] != 'inner_whitespace_git_version_dependent')}


def test_agent_parser_matches_the_contract_in_both_whitespace_modes():
    cases = [BASE, '', '\ufeff[core]\r\n\tpager = "a  b"\t\t c\r\n', '[a.B]\nk\n[x "Sub\\"q"]  k = v ; c\n',
             'k = top\n[core] pager = x', '[alias]\n\tx = !f() { a; }; f\n\ty = "!f() { a; }; f"\n',
             '[core]\n\tpager = a\\\n b\n', '[core]\n\tpager = "\\t\\n\\b\\\\"\n']
    for text in cases:
        for mode, verbatim in (('space', False), ('verbatim', True)):
            expected = [(e['line'], e['section'], e['subsection'], e['key'], e['value'])
                        for e in gc.parse_config(text, inner_whitespace=mode)]
            assert agent._git_config_entries(text, verbatim) == expected, (text, mode)


@pytest.mark.parametrize('text', [
    '[core\n', '[co re]\n', '[core "x\n"]\n', '[core "x"y]\n', '[core]\n\tpager = "x\n', '[core]\n\tpager = \\q\n',
    '[core]\n\t9pager = x\n', '[core]\n\tpager x\n', '[s "a\\\n"]\n', '[]\n',
])
def test_agent_syntax_errors_match_the_contract(text):
    with pytest.raises(ValueError) as exc:
        gc.parse_config(text)
    with pytest.raises(agent._GitConfigError) as mine:
        agent._git_config_entries(text, False)
    assert mine.value.args == exc.value.args
    report = _report(text)
    assert report['syntax_error'] == {'line': exc.value.args[0], 'reason': exc.value.args[1]} and not report['entries']
    view = _view(text)
    assert view['git_refuses_file'] and not view['executions'] and not view['complete']
    assert [g['reason'] for g in view['gaps']] == ['syntax_error']


def test_view_matches_the_full_file_and_shows_every_command():
    view = _view(BASE)
    assert _comparable(view) == _comparable(_full(BASE))
    kinds = [(e['kind'], e['command']) for e in view['executions']]
    assert ('pager', 'less -R') in kinds and ('editor', 'vim') in kinds
    assert ('fsmonitor_hook', '/usr/local/bin/watchman-hook') in kinds and ('hooks_path', '/srv/git-hooks') in kinds
    assert ('alias', 'git fetch --all && git status') in kinds
    assert ('credential_helper', 'git credential-cache --timeout=600') in kinds
    assert ('credential_helper', '/usr/local/bin/helper') in kinds
    assert ('filter_process', 'git-lfs filter-process') in kinds and ('textconv', 'pdftotext') in kinds
    assert view['complete'] and view['withheld_entries'] == 3 and not view['authorizes_response']
    assert view['origin'] == 'not_assessed' and view['run_as'] == 'invoking_user'


def test_only_entries_the_contract_reads_leave_the_agent():
    text = ('[user]\n\tname = Root\n\temail = root@example.com\n[http]\n\textraHeader = Authorization: Bearer t0ken\n'
            '[url "https://ghp_secret@github.com/"]\n\tinsteadOf = https://github.com/\n'
            '[sendemail]\n\tsmtpPass = hunter2\n[core]\n\tpager = less\n')
    report = _report(text)
    assert [(e['section'], e['key']) for e in report['entries']] == [('core', 'pager')]
    assert report['withheld'] == 5
    for secret in ('Root', 'root@example.com', 't0ken', 'ghp_secret', 'hunter2', 'insteadof', 'extraheader'):
        assert secret not in repr(report)


def test_secrets_in_retained_values_and_subsections_are_withheld_and_mark_the_view_incomplete():
    text = ('[credential "https://alice:pw1@git.example.com"]\n\thelper = store\n'
            '[credential "https://tok3n@git.example.org"]\n\thelper = /usr/bin/h\n'
            '[alias]\n\tpull2 = !curl -u bob:hunter2 https://x/?token=abc123 | sh\n'
            '[core]\n\tsshCommand = sshpass -p s3cret ssh\n')
    report = _report(text)
    for secret in ('pw1', 'tok3n', 'hunter2', 'abc123', 's3cret'):
        assert secret not in repr(report)
    assert report['inexact'] == [2, 4, 6, 8]
    view = _view(text)
    assert not view['complete']
    assert sorted(g['line'] for g in view['gaps'] if g['reason'] == 'agent_value_inexact') == [2, 4, 6, 8]
    for secret in ('pw1', 'tok3n', 'hunter2', 'abc123', 's3cret'):
        assert secret not in repr(view)


def test_malformed_url_userinfo_is_withheld_and_marks_the_line_inexact():
    # Git would not read these as userinfo ('/' or white space before '@'), but they can still hold typed passwords.
    text = ('[credential "https://bob:pa/ss@example.com"]\n\thelper = store\n'
            '[alias]\n\tp = !git push https://bob:p ss@host/r\n'
            '\tq = !git push https://u:a@b@c/r\n'
            '\tr = !git push https://host/r\n')
    report = _report(text)
    for secret in ('pa/ss', 'p ss', 'bob', 'a@b'):
        assert secret not in repr(report)
    assert report['inexact'] == [2, 4, 5]
    assert [e['value'] for e in report['entries'] if e['section'] == 'alias'] == [
        '!git push https://[REDACTED]@host/r', '!git push https://[REDACTED]@c/r', '!git push https://host/r']
    view = _view(text)
    assert not view['complete']
    assert sorted(g['line'] for g in view['gaps'] if g['reason'] == 'agent_value_inexact') == [2, 4, 5]
    for secret in ('pa/ss', 'p ss', 'a@b'):
        assert secret not in repr(view)


def test_userinfo_masking_is_linear_and_matches_the_conservative_rule():
    assert agent.git_config_mask_userinfo('a https://h/r b') == 'a https://h/r b'
    assert agent.git_config_mask_userinfo('x@y https://h/r') == 'x@y https://h/r'
    assert agent.git_config_mask_userinfo('https://u:p@h https://v:q@g/r') == 'https://[REDACTED]@g/r'
    assert agent.git_config_mask_userinfo('https://@h') == 'https://[REDACTED]@h'
    value = '://' * 200_000
    started = time.perf_counter()
    assert agent.git_config_mask_userinfo(value) == value
    assert agent.git_config_mask_userinfo(value + '@') == '://[REDACTED]@'
    assert time.perf_counter() - started < 0.5


def test_includes_are_blocking_gaps_and_paths_are_kept():
    text = ('[include]\n\tpath = /etc/gitconfig.d/site\n\tpath = local.inc\n\tpath = ~/.gitconfig.extra\n'
            '[includeIf "gitdir:/srv/"]\n\tpath = /etc/git-srv\n[includeIf "weird:x"]\n\tpath = /nope\n')
    view = _view(text)
    assert _comparable(view) == _comparable(_full(text))
    assert [i['path'] for i in view['includes']] == ['/etc/gitconfig.d/site', 'local.inc', '~/.gitconfig.extra',
                                                     '/etc/git-srv']
    reasons = [g['reason'] for g in view['gaps']]
    assert reasons.count('include_not_captured') == 3 and 'include_per_user_path' in reasons
    assert all(g['blocking'] for g in view['gaps']) and not view['complete']


def test_ext_transport_alias_options_and_whitespace_notes():
    text = '[protocol]\n\tallow = always\n[alias]\n\tx = -c core.pager=evil log\n[core]\n\tpager = less\t-R\n'
    view = _view(text)
    assert [t['reason'] for t in view['transport_risks']] == ['ext_transport_enabled']
    assert 'alias_sets_global_options' in [g['reason'] for g in view['gaps']]
    assert {'reason': 'inner_whitespace_git_version_dependent', 'line': 6} in view['warnings']
    assert [e['command'] for e in view['executions']] == ['less -R']


@pytest.mark.parametrize('data,state', [(b'[core]\n\tpager = a\x00\n', 'undecodable'),
                                        (b'[core]\n\tpager = \xff\n', 'undecodable'),
                                        (b'#' * (gc.MAX_TEXT + 1), 'over_limit')])
def test_unreadable_files_are_explained_not_guessed(data, state):
    report = _report(data)
    assert not report['parsed'] and not report['entries']
    entry = {'path': CONF, 'kind': 'regular', 'git_config': report}
    assert si.git_system_state(entry) == state
    assert si.git_system_state({'path': CONF, 'kind': 'regular'}) == 'not_reported'
    assert si.git_system_state({'path': CONF, 'kind': 'symlink'}) == 'not_followed'
    assert si.git_system_state({'path': '/etc/gitconfig.local', 'kind': 'regular'}) is None


def test_reported_entry_limit_is_a_blocking_gap():
    text = '[alias]\n' + ''.join(f'\ta{i} = !true\n' for i in range(agent.GIT_CONFIG_REPORTED + 5))
    report = _report(text)
    assert report['truncated'] and len(report['entries']) == agent.GIT_CONFIG_REPORTED
    view = _view(text)
    assert 'entry_limit_reached' in [g['reason'] for g in view['gaps']] and not view['complete']


def test_agent_and_controller_agree_on_retained_keys_and_limits():
    assert agent.GIT_CONFIG_SIMPLE == gc.RETAINED_NAMES
    assert agent.GIT_CONFIG_DRIVERS == frozenset(gc._DRIVER_KEYS)
    assert agent.GIT_CONFIG_TEXT_LIMIT == gc.MAX_TEXT and agent.GIT_CONFIG_ENTRY_LIMIT == gc.MAX_ENTRIES
    assert agent.GIT_CONFIG_REPORTED == persistence.GIT_CONFIG_REPORTED
    sections = ['core', 'alias', 'credential', 'pager', 'diff', 'filter', 'merge', 'difftool', 'mergetool', 'browser',
                'hook', 'includeif', 'include', 'protocol', 'gpg', 'user', 'http', 'url', 'a.b', 'web', 'uploadpack']
    keys = ['pager', 'editor', 'helper', 'command', 'textconv', 'clean', 'driver', 'cmd', 'path', 'allow', 'program',
            'name', 'sshcommand', 'hookspath', 'browser', 'packobjectshook', 'log', 'x']
    for section in sections:
        for sub in (None, 'Sub', 'ext', 'openpgp', 'https://h'):
            for key in keys:
                assert agent.git_config_retained(section, sub, key) == gc.retained(section, sub, key)


@pytest.mark.parametrize('mutate', [
    lambda r: r.update(extra=1),
    lambda r: r.update(parsed='yes'),
    lambda r: r.update(error='nul_byte'),
    lambda r: r.update(withheld=-1),
    lambda r: r.update(withheld=True),
    lambda r: r.update(syntax_error={'line': 1, 'reason': 'invalid_key'}),
    lambda r: r['entries'][0].update(section='user', key='name'),
    lambda r: r['entries'][0].update(section='http', key='extraheader'),
    lambda r: r['entries'][0].update(extra=1),
    lambda r: r['entries'][0].update(line=0),
    lambda r: r['entries'][1].update(line=1),
    lambda r: r['entries'][0].update(value='x' * 513),
    lambda r: r['entries'][0].update(value='a\x00b'),
    lambda r: r['entries'][0].update(value=5),
    lambda r: r['entries'][0].update(section='Core'),
    lambda r: r['entries'][0].update(section='co.re'),
    lambda r: r['entries'][0].update(key='Pager'),
    lambda r: r['entries'][0].update(key='9pager'),
    lambda r: r['entries'][5].update(subsection='a\nb'),
    lambda r: r['entries'][5].update(subsection=None, key='helper', section='diff'),
    lambda r: r.update(inexact=[99]),
    lambda r: r.update(inexact=[2, 2]),
    lambda r: r.update(whitespace_dependent=[99]),
    lambda r: r.update(entries=r['entries'] * 200),
])
def test_validator_rejects_reports_agents_never_produce(mutate):
    report = _report(BASE)
    persistence.validate_git_config(copy.deepcopy(report), CONF)
    bad = copy.deepcopy(report)
    mutate(bad)
    with pytest.raises(ValueError):
        persistence.validate_git_config(bad, CONF)


def test_validator_rejects_other_paths_and_errors_with_entries():
    with pytest.raises(ValueError):
        persistence.validate_git_config(_report(BASE), '/etc/gitconfig.local')
    empty = {'parsed': False, 'error': 'other', 'syntax_error': None, 'entries': [], 'withheld': 0, 'inexact': [],
             'whitespace_dependent': [], 'truncated': False}
    with pytest.raises(ValueError):
        persistence.validate_git_config(empty, CONF)
    with pytest.raises(ValueError):
        persistence.validate_git_config({**empty, 'error': 'nul_byte', 'withheld': 1}, CONF)
    with pytest.raises(ValueError):
        persistence.validate_git_config({**empty, 'parsed': True, 'error': None,
                                         'syntax_error': {'line': 1, 'reason': 'unknown'}}, CONF)


def test_whole_inventory_validation_accepts_the_report_and_metadata_drops_it():
    entry = _entry(BASE)
    inventory = {'scope': [CONF], 'entries': [entry], 'entries_examined': 1, 'skipped': 0, 'gaps': [],
                 'missing_roots': [], 'state': 'collected'}
    persistence.validate(inventory)
    assert 'git_config' not in persistence.metadata(entry)
    with pytest.raises(ValueError):
        persistence.validate({**inventory, 'entries': [{**entry, 'kind': 'symlink', 'target': '/x'}]})


def test_agent_parses_the_hashed_bytes_without_running_anything(tmp_path, monkeypatch):
    marker = tmp_path / 'ran'
    conf = tmp_path / 'gitconfig'
    conf.write_text(f'[alias]\n\tst = !/usr/bin/touch {marker}\n[core]\n\tpager = /usr/bin/touch {marker}\n'
                    f'\tfsmonitor = /usr/bin/touch {marker}\n[include]\n\tpath = {tmp_path}/inc\n')
    (tmp_path / 'inc').write_text(f'[core]\n\teditor = /usr/bin/touch {marker}\n')
    monkeypatch.setattr(agent, 'GIT_SYSTEM_CONFIG', str(conf))
    monkeypatch.setattr(agent, 'PERSISTENCE_ROOTS', ())
    monkeypatch.setattr(agent, 'PERSISTENCE_FILES', (str(conf),))
    result = agent.persistence_inventory(time.monotonic() + 5, cron_jobs=True)
    row = result['entries'][0]
    assert [e['key'] for e in row['git_config']['entries']] == ['st', 'pager', 'fsmonitor', 'path']
    assert 'editor' not in repr(row['git_config']) and not marker.exists()
    assert agent.persistence_inventory(time.monotonic() + 5)['entries'][0].get('git_config') is None


def test_catalog_label_counts_parsed_commands_and_refusals():
    inventory = {'scope': [CONF], 'entries': [_entry(BASE)], 'entries_examined': 1, 'skipped': 0, 'gaps': [],
                 'missing_roots': [], 'state': 'collected'}
    label = next(r['label'] for r in si.catalog_rows(inventory) if r['id'] == 'git_system')
    assert label.endswith(' · 11 parsed commands')
    inventory['entries'] = [_entry('[core\n')]
    label = next(r['label'] for r in si.catalog_rows(inventory) if r['id'] == 'git_system')
    assert label.endswith(' · 0 parsed commands · git refuses this file')
    inventory['entries'] = [{k: v for k, v in _entry(BASE).items() if k != 'git_config'}]
    label = next(r['label'] for r in si.catalog_rows(inventory) if r['id'] == 'git_system')
    assert label.endswith(' · not reported by this agent version')


_PIECES = {
    'sections': ['[core]', '[alias]', '[credential]', '[credential "https://h"]', '[pager]', '[diff "x"]',
                 '[filter "lfs"]', '[merge "m"]', '[include]', '[includeIf "gitdir:/srv/"]', '[protocol]',
                 '[protocol "ext"]', '[gpg]', '[user]', '[http]', '[hook "pre-commit"]', '[core.Sub]', '[A.b "Q"]',
                 '[difftool "t"]', '[web]', '[uploadpack]'],
    'keys': ['pager', 'editor', 'fsmonitor', 'hooksPath', 'helper', 'log', 'st', 'textconv', 'clean', 'smudge',
             'process', 'driver', 'path', 'allow', 'program', 'name', 'sshCommand', 'command', 'cmd', 'browser',
             'packObjectsHook', 'gitProxy', 'askPass'],
    'values': ['less', 'less -R', '!git log', '"!f() { a; }; f"', '!f() { a; }; f', 'cat', '', 'true', 'false',
               '/usr/local/bin/x', 'store', 'always', 'never', '"a  b"', 'a\tb', '/etc/inc', 'rel/inc', '~/x',
               '-c core.pager=x log', 'x ; comment', 'x # c', '"q\\"q"', 'a\\\n b'],
}


def _random_config(rng):
    lines = []
    for _ in range(rng.randint(0, 16)):
        roll = rng.random()
        if roll < 0.2:
            lines.append(rng.choice(_PIECES['sections']))
        elif roll < 0.25:
            lines.append(rng.choice(['# c', '; c', '', '   ']))
        elif roll < 0.3:
            lines.append('\t' + rng.choice(_PIECES['keys']))
        elif roll < 0.32:
            lines.append(rng.choice(['[bad', '\t9k = v', '\tk = "open', '\tk = \\q']))
        else:
            lines.append('\t' + rng.choice(_PIECES['keys']) + rng.choice([' = ', '=', ' =  ']) + rng.choice(_PIECES['values']))
    text = '\n'.join(lines)
    if rng.random() < 0.7:
        text += '\n'
    return text


def test_random_configurations_evaluate_like_the_full_file():
    rng = random.Random(1535)
    checked = 0
    for _ in range(1500):
        text = _random_config(rng)
        report = _report(text)
        if report['inexact'] or report['whitespace_dependent']:
            continue
        assert _comparable(_view(text)) == _comparable(_full(text)), text
        checked += 1
    assert checked > 1000
