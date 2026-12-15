"""Tests for the pure ISC dhcpd execute() contract (#1593).

Tests marked "native" reproduce runs of isc-dhcp-server 4.4.3-P1-4ubuntu2 on Ubuntu 24.04:
dhcpd started as the packaged unit starts it (``-user dhcpd -group dhcpd -f -4``) in one
network namespace, ``dhclient`` in another over a veth pair, traced with
``strace -f -e trace=execve``, and ``dhcpd -t -cf <file>`` for configuration tests. Each
hook appended ``basename uid=$(id -un) args=$*`` to a log; the expected runs are quoted.
"""
from __future__ import annotations

import ast
from pathlib import Path

from app import dhcpd_execute as dx

ARGV = ['dhcpd', '-user', 'dhcpd', '-group', 'dhcpd', '-f', '-4', '-cf', '/etc/dhcp/dhcpd.conf']


def run(text: str, argv: list[str] | None = ARGV, **extra):
    record = {'path': dx.DEFAULT_CONFIG, 'state': 'regular', 'text': text, **extra}
    return dx.assess_config([record], argv=argv)


def by_program(result):
    return {p['program']: p for p in result['programs']}


NATIVE_T1 = '''# native trace 1
execute("/usr/local/bin/g-scope", "global");
on commit { execute("/usr/local/bin/g-commit", binary-to-ascii(10, 8, ".", leased-address)); }
on expiry { execute("/usr/local/bin/g-expiry"); }
subnet 10.77.0.0 netmask 255.255.255.0 {
  range 10.77.0.50 10.77.0.60;
  on commit { execute("/usr/local/bin/first-commit"); }
  on commit {
    if option host-name = "nomatch" { execute("/usr/local/bin/cond-yes"); }
    else { execute("/usr/local/bin/s-commit", "sub", "two words"); }
  }
  on release { execute("pathsearch-release", "r"); }
}
'''


def test_native_global_scope_runs_as_root_at_startup_then_as_process_user():
    # native: g-scope uid=root args=global (x2 before privilege drop), then
    # g-scope uid=dhcpd args=global once per DHCPDISCOVER evaluation.
    result = run(NATIVE_T1)
    assert result['complete'] and not result['rejected_by_parser']
    g = by_program(result)['/usr/local/bin/g-scope']
    assert g['events'] == ['startup', 'config_test', 'scope_evaluation']
    assert g['run_as'] == ['root', 'dhcpd']
    assert g['runs_as_root_at_startup'] is True
    assert g['argv_literal'] == ['/usr/local/bin/g-scope', 'global']
    assert g['via_shell'] is False and g['synchronous'] is True


def test_native_last_on_commit_in_innermost_scope_wins():
    # native: only "s-commit uid=dhcpd args=sub two words" ran on DHCPACK; g-commit and
    # first-commit were replaced, and the false if-branch did not run.
    progs = by_program(run(NATIVE_T1))
    assert progs['/usr/local/bin/first-commit']['replaced_in_same_scope'] is True
    s_commit = progs['/usr/local/bin/s-commit']
    assert s_commit['replaced_in_same_scope'] is False
    assert s_commit['events'] == ['commit']
    assert s_commit['argv_literal'] == ['/usr/local/bin/s-commit', 'sub', 'two words']
    assert s_commit['conditions'] == ['not (option host-name = "nomatch")']
    assert progs['/usr/local/bin/cond-yes']['conditions'] == ['if option host-name = "nomatch"']
    g_commit = progs['/usr/local/bin/g-commit']
    assert g_commit['replaced_in_same_scope'] is False
    assert {tuple(m['scope']) for m in g_commit['may_be_replaced_by']} == {
        ('subnet 10.77.0.0 netmask 255.255.255.0',)}
    assert g_commit['argv_literal'] is None
    assert g_commit['arguments'] == [{
        'literal': False, 'value': None,
        'expression': 'binary-to-ascii(10, 8, ".", leased-address)'}]
    assert g_commit['run_as'] == ['dhcpd']


def test_native_release_uses_execvp_path_search_as_process_user():
    # native: execve walked $PATH for "pathsearch-release"; it ran as dhcpd on DHCPRELEASE.
    rel = by_program(run(NATIVE_T1))['pathsearch-release']
    assert rel['events'] == ['release'] and rel['path_search'] is True
    assert rel['run_as'] == ['dhcpd']


NATIVE_T2 = '''default-lease-time 4; max-lease-time 4; min-lease-time 4;
on commit or release { execute("/usr/local/bin/g-commit", "both"); }
on expiry { execute("/usr/local/bin/g-expiry", "exp"); }
class "allc" { match if substring(hardware, 0, 1) = 1; on commit { execute("/usr/local/bin/cond-yes", "class"); } }
subnet 10.77.0.0 netmask 255.255.255.0 {
  execute("/usr/local/bin/s-scope", "subnet");
  pool { range 10.77.0.50 10.77.0.60; allow members of "allc"; }
}
'''


def test_native_class_replaces_global_commit_but_not_release_and_subnet_scope_per_packet():
    # native: s-scope uid=dhcpd (DISCOVER and REQUEST, never at startup), cond-yes class on
    # commit instead of g-commit, g-expiry uid=dhcpd exp after the 4 s lease ended.
    result = run(NATIVE_T2)
    progs = by_program(result)
    s_scope = progs['/usr/local/bin/s-scope']
    assert s_scope['events'] == ['scope_evaluation']
    assert s_scope['run_as'] == ['dhcpd'] and s_scope['runs_as_root_at_startup'] is False
    g = progs['/usr/local/bin/g-commit']
    assert g['events'] == ['commit', 'release']
    assert g['may_be_replaced_by'] == [{'scope': ['class "allc"'], 'file': dx.DEFAULT_CONFIG, 'line': 4, 'events': ['commit'],
                                        'conditional': False}]
    assert progs['/usr/local/bin/g-expiry']['may_be_replaced_by'] == []
    assert progs['/usr/local/bin/cond-yes']['scope'] == ['class "allc"']


def test_native_config_test_runs_global_branches_and_expression_arguments():
    # native: `dhcpd -t` printed "cond-no uid=root args=else" and "second-commit uid=root args=ab".
    text = ('if exists host-name { execute("/usr/local/bin/cond-yes"); } '
            'else { execute("/usr/local/bin/cond-no", "else"); }\n'
            'execute("/usr/local/bin/second-commit", concat("a", "b"));\n')
    progs = by_program(run(text))
    assert progs['/usr/local/bin/cond-no']['conditions'] == ['not (exists host-name)']
    assert 'config_test' in progs['/usr/local/bin/cond-no']['events']
    second = progs['/usr/local/bin/second-commit']
    assert second['argv_literal'] is None
    assert second['arguments'][0]['expression'] == 'concat("a", "b")'


def test_native_else_if_and_case_insensitive_keyword():
    # native: rc=0, "second-commit uid=root args=else"; EXECUTE(...) ran "cond-no args=upper".
    text = ('if exists host-name { execute("/usr/local/bin/cond-yes"); } '
            'else if exists user-class { execute("/usr/local/bin/cond-no", "elseif"); } '
            'else { execute("/usr/local/bin/second-commit", "else"); }\n'
            'EXECUTE("/usr/local/bin/upper", "upper");\n')
    progs = by_program(run(text))
    assert progs['/usr/local/bin/cond-no']['conditions'] == [
        'not (exists host-name)', 'if exists user-class']
    assert progs['/usr/local/bin/second-commit']['conditions'] == [
        'not (exists host-name)', 'not (exists user-class)']
    assert '/usr/local/bin/upper' in progs


def test_native_escaped_nul_truncates_program():
    # native: execve("/usr/local/bin/cond-no", ["/usr/local/bin/cond-no", "nul"]).
    result = run('execute("/usr/local/bin/cond-no\\000tail", "nul");\n')
    prog = result['programs'][0]
    assert prog['program'] == '/usr/local/bin/cond-no' and prog['truncated_at_nul'] is True
    assert prog['argv_literal'] == ['/usr/local/bin/cond-no', 'nul']
    assert any(g['code'] == 'program_truncated_at_nul' for g in result['gaps'])


def test_native_rejected_configurations():
    # native: `dhcpd -t` exits 1 for each, and nothing runs.
    for text, reason in (
            ('execute(concat("/usr/local/bin/", "x"));', 'expecting_quoted_string'),
            ('on renew { execute("/usr/local/bin/cond-no"); }', 'expecting_lease_event_type'),
            ('execute "/usr/local/bin/cond-no";', 'left_parenthesis_expected'),
            ('subnet 10.9.0.0 netmask 255.255.0.0 { on commit { subnet 10.8.0.0 netmask '
             '255.255.0.0 { } } }', 'declaration_in_executable_block')):
        result = run(text)
        assert result['rejected_by_parser'] and not result['complete'], text
        code = 'nonliteral_program' if reason == 'expecting_quoted_string' else 'parse_error'
        assert any(g['code'] == code and g['blocking'] and g['line'] == 1 for g in result['gaps'])
        assert reason in [e['reason'] for e in result['config_errors']], text
        assert all(p.get('runs_only_if_config_accepted') for p in result['programs'])


def test_comments_strings_and_escapes():
    text = ('# execute("/bin/commented");\n'
            'execute("/usr/bin/logger", "a#b", "tab\\there", "q\\"uote", "\\x41\\101");\n')
    prog = run(text)['programs'][0]
    assert prog['argv_literal'] == ['/usr/bin/logger', 'a#b', 'tab\there', 'q"uote', 'AA']
    assert prog['line'] == 2


def test_host_scope_outranks_class_and_subnet():
    text = ('subnet 10.0.0.0 netmask 255.0.0.0 { on commit { execute("/s"); } }\n'
            'class "c" { on commit { execute("/c"); } }\n'
            'host h { hardware ethernet 00:11:22:33:44:55; on commit { execute("/h"); } }\n')
    progs = by_program(run(text))
    assert [m['scope'] for m in progs['/s']['may_be_replaced_by']] == [['class "c"'], ['host h']]
    assert [m['scope'] for m in progs['/c']['may_be_replaced_by']] == [['host h']]
    assert progs['/h']['may_be_replaced_by'] == []


def test_conditional_later_on_may_replace_only():
    text = ('on commit { execute("/a"); }\n'
            'if exists host-name { on commit { execute("/b"); } }\n')
    progs = by_program(run(text))
    assert progs['/a']['replaced_in_same_scope'] is False
    assert progs['/a']['may_be_replaced_by'][0]['conditional'] is True


def test_partial_replacement_of_multi_event_on():
    progs = by_program(run('on commit or release { execute("/a"); }\non commit { execute("/b"); }\n'))
    assert progs['/a']['replaced_events'] == ['commit']
    assert progs['/a']['replaced_in_same_scope'] is False


def test_process_user_from_command_line():
    assert run('execute("/a");', argv=['dhcpd', '-f'])['programs'][0]['run_as'] == ['root']
    unobserved = run('execute("/a");', argv=None)
    assert unobserved['process_user']['source'] == 'packaged_unit_default'
    assert any(g['code'] == 'process_user_unobserved' and not g['blocking']
               for g in unobserved['gaps'])
    assert unobserved['complete'] is True


def test_include_and_nested_on_are_blocking_gaps():
    result = run('include "/etc/dhcp/extra.conf";\nexecute("/a");\n')
    assert not result['complete']
    assert [g['code'] for g in result['gaps']] == ['include']
    nested = run('on commit { on release { execute("/a"); } }\n')
    assert not nested['complete']
    assert 'nested_on_statement' in [g['code'] for g in nested['gaps']]


def test_execute_in_data_block_and_unbalanced_braces():
    assert 'execute_in_data_block' in [g['code'] for g in
                                       run('key k { execute("/a"); }')['gaps']]
    bad = run('subnet 10.0.0.0 netmask 255.0.0.0 { execute("/a");\n')
    assert not bad['complete'] and bad['rejected_by_parser']
    extra = run('execute("/a"); }\n')
    assert not extra['complete']


def test_file_states_and_limits():
    assert dx.assess_config([], argv=ARGV)['gaps'][0]['code'] == 'file_not_observed'
    missing = dx.assess_config([{'path': dx.DEFAULT_CONFIG, 'state': 'missing'}], argv=ARGV)
    assert missing['rejected_by_parser'] and missing['programs'] == []
    unknown = dx.assess_config([{'path': dx.DEFAULT_CONFIG, 'state': 'unknown'}], argv=ARGV)
    assert not unknown['complete']
    weird = dx.assess_config([{'path': dx.DEFAULT_CONFIG, 'state': 'socket'}], argv=ARGV)
    assert weird['gaps'][0]['code'] == 'file_state_not_modelled'
    assert run('x' * (dx.MAX_TEXT + 1))['gaps'][0]['code'] == 'over_limit'
    assert run('execute("/a");\x00')['gaps'][0]['code'] == 'binary'
    assert run('"' + 'a' * dx.TOKBUF + '";')['gaps'][0]['code'] == 'token_over_buffer'
    assert run('execute("/a);')['complete'] is False
    for result in (missing, unknown, weird):
        assert result['origin'] == 'not_assessed'


def test_gap_limit_is_bounded():
    text = '\n'.join('include "/f%d";' % i for i in range(dx.MAX_GAPS + 10))
    gaps = run(text)['gaps']
    assert len(gaps) == dx.MAX_GAPS + 1 and gaps[-1]['code'] == 'gaps_truncated'


def test_module_is_pure():
    tree = ast.parse(Path(dx.__file__).read_text())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split('.')[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add((node.module or '').split('.')[0])
    assert imported <= {'__future__', 'typing'}
    for name in ('open', 'exec', 'eval', 'subprocess', 'os'):
        assert not any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(tree))


def test_case_string_colon_label_does_not_end_label_skip_early():
    # #1716: a string case label ":" is the case expression, not the label's ':' terminator.
    template = ('on commit { switch (option host-name) { case %s: execute("/bin/a"); '
                'default: execute("/bin/b"); } }\n')
    colon = run(template % '":"')
    plain = run(template % '"a"')
    assert [p['program'] for p in colon['programs']] == ['/bin/a', '/bin/b']
    assert [p['program'] for p in colon['programs']] == [p['program'] for p in plain['programs']]
    assert colon['rejected_by_parser'] == plain['rejected_by_parser']
    assert colon['config_errors'] == plain['config_errors']


def test_string_punctuation_lookalikes_are_not_syntax():
    # A quoted ";" or "{" is a string token, so dhcpd rejects these instead of treating them as syntax.
    for text, reason in (
            ('on commit ";" execute("/bin/x");', 'left_brace_expected'),
            ('on commit "{" execute("/bin/x"); }', 'left_brace_expected'),
            ('if option host-name = "a" { } else "{" execute("/bin/x"); }', 'left_brace_expected'),
            ('execute("/bin/x") ";"', None)):
        result = run(text)
        assert result['rejected_by_parser'], text
        if reason:
            assert reason in [e['reason'] for e in result['config_errors']], text


def test_case_label_skip_tracks_parentheses_around_hex_constants():
    # #1719: a colon-separated hex constant (parse_cshl) inside a parenthesized or argument
    # case expression does not end the label; only a depth-0 ':' does.
    template = ('on commit { switch (hardware) { case %s: execute("/bin/a"); '
                'default: execute("/bin/b"); } }\n')
    for label in ('concat("a", 1:2)', '(1:2:3)', 'substring(option host-name, 0, 1)'):
        result = run(template % label)
        assert [p['program'] for p in result['programs']] == ['/bin/a', '/bin/b'], label
        assert not result['rejected_by_parser'], label
        assert result['config_errors'] == [], label
        assert result['complete'] is True, label
        assert result['gaps'] == [], label


def test_case_label_ending_in_bare_hex_constant_is_a_blocking_gap():
    # #1719: parse_cshl consumes a ':' after a bare number or hex name in a data switch, and a
    # numeric switch ends the label there instead. Which applies depends on the switch
    # expression's type, which is not modelled, so the result discloses a blocking gap.
    template = ('on commit { switch (hardware) { case %s: execute("/bin/a"); '
                'default: execute("/bin/b"); } }\n')
    for label in ('1:2:3', '1', 'beef', '01:00:5e'):
        result = run(template % label)
        assert result['complete'] is False, label
        gaps = [g for g in result['gaps'] if g['code'] == 'case_label_hex_colon']
        assert len(gaps) == 1 and gaps[0]['blocking'] and gaps[0]['line'] == 1, label
        # Nothing is under-reported: the statements after the first depth-0 ':' are parsed.
        assert '/bin/b' in [p['program'] for p in result['programs']], label
    # A parenthesized or string label is bounded with confidence: no gap.
    for label in ('(1:2:3)', '"a:b"', 'concat(1:2, "x")'):
        result = run(template % label)
        assert not [g for g in result['gaps'] if g['code'] == 'case_label_hex_colon'], label


def test_case_label_without_colon_is_rejected_not_skipped_across_statements():
    # parse_case_statement requires ':' after the expression ("colon expected."); the label skip
    # must not run past ';' or '}' to a later statement's ':'.
    result = run('on commit { switch (option host-name) { case "a" execute("/bin/a"); '
                 'default: execute("/bin/b"); } }\n')
    assert result['rejected_by_parser']
    assert 'colon_expected' in [e['reason'] for e in result['config_errors']]
    result = run('on commit { switch (option host-name) { case "a" } }\n'
                 'on commit { execute("/bin/after"); }\n')
    assert result['rejected_by_parser']
    assert 'colon_expected' in [e['reason'] for e in result['config_errors']]
    assert '/bin/after' in [p['program'] for p in result['programs']]


# --- include following (increment 7): parse_statement / read_conf_file / conf_file_subparse ---

INC = '/etc/dhcp/extra.conf'


def run_files(main: str, extra: dict[str, object], argv: list[str] | None = ARGV):
    files = [{'path': dx.DEFAULT_CONFIG, 'state': 'regular', 'text': main}]
    for path, value in extra.items():
        if isinstance(value, str):
            files.append({'path': path, 'state': 'regular', 'text': value})
        else:
            files.append({'path': path, **value})
    return dx.assess_config(files, argv=argv)


def test_root_include_programs_run_from_the_included_file_in_the_root_group():
    result = run_files('include "%s";\non commit { execute("/m"); }\n' % INC,
                       {INC: '\n\nexecute("/g");\non release { execute("/r", "x"); }\n'})
    assert result['complete'] and not result['rejected_by_parser']
    assert result['included_files'] == [INC]
    progs = by_program(result)
    assert progs['/g']['file'] == INC and progs['/g']['line'] == 3
    assert progs['/g']['runs_as_root_at_startup'] and progs['/g']['run_as'] == ['root', 'dhcpd']
    assert progs['/r']['events'] == ['release'] and progs['/r']['file'] == INC
    assert progs['/m']['file'] == dx.DEFAULT_CONFIG
    assert result['contract_version'] == 2


def test_include_in_a_declaration_parses_in_that_scope():
    main = ('subnet 10.0.0.0 netmask 255.0.0.0 {\n  include "%s";\n'
            '  on release { execute("/after"); }\n}\nexecute("/top");\n' % INC)
    progs = by_program(run_files(main, {INC: 'pool { on commit { execute("/p"); } }\n'}))
    assert progs['/p']['scope'] == ['subnet 10.0.0.0 netmask 255.0.0.0', 'pool']
    assert progs['/p']['runs_as_root_at_startup'] is False
    assert progs['/after']['scope'] == ['subnet 10.0.0.0 netmask 255.0.0.0']
    assert progs['/top']['scope'] == [] and progs['/top']['runs_as_root_at_startup']


def test_included_file_is_parsed_to_its_own_end_of_file():
    # A brace in an included file can neither close nor open an including block.
    closing = run_files('subnet 10.0.0.0 netmask 255.0.0.0 {\n include "%s";\n'
                        ' execute("/still-subnet");\n}\n' % INC, {INC: 'execute("/i"); }\n'})
    assert closing['rejected_by_parser']
    assert {e['file'] for e in closing['config_errors']} == {INC}
    assert by_program(closing)['/still-subnet']['scope'] == ['subnet 10.0.0.0 netmask 255.0.0.0']
    opening = run_files('include "%s";\nexecute("/root");\n' % INC,
                        {INC: 'subnet 10.0.0.0 netmask 255.0.0.0 {\n'})
    assert opening['rejected_by_parser'] and not opening['complete']
    assert by_program(opening)['/root']['scope'] == []
    assert any(g['code'] == 'unterminated_block' and g['file'] == INC for g in opening['gaps'])


def test_on_statement_replacement_follows_parse_order_across_files():
    # The included on (line 9 of its file) is parsed before the main on (line 5).
    main = 'include "%s";\n\n\n\non commit { execute("/m"); }\n' % INC
    progs = by_program(run_files(main, {INC: '\n' * 8 + 'on commit { execute("/a"); }\n'}))
    assert progs['/a']['replaced_in_same_scope'] is True
    assert progs['/m']['replaced_in_same_scope'] is False and progs['/m']['replaced_events'] == []
    inner = by_program(run_files('on commit { execute("/m"); }\nhost h { include "%s"; }\n' % INC,
                                 {INC: 'on commit { execute("/h"); }\n'}))
    assert inner['/m']['may_be_replaced_by'] == [
        {'scope': ['host h'], 'file': INC, 'line': 1, 'events': ['commit'], 'conditional': False}]


def test_missing_include_target_stops_dhcpd():
    result = run_files('include "%s";\nexecute("/a");\n' % INC, {INC: {'state': 'missing'}})
    assert result['rejected_by_parser']
    assert result['config_errors'][0]['reason'] == 'include_file_not_found'
    assert by_program(result)['/a']['runs_only_if_config_accepted'] is True


def test_include_in_an_executable_block_rejects_the_configuration():
    for text in ('on commit { include "%s"; }\n' % INC,
                 'if option host-name = "a" { include "%s"; }\n' % INC):
        result = run_files(text, {INC: 'execute("/never");\n'})
        assert result['rejected_by_parser']
        assert result['config_errors'][0]['reason'] == 'include_in_executable_block'
        assert '/never' not in by_program(result)
    bad = run_files('include extra;\n', {})
    assert bad['config_errors'][0]['reason'] == 'filename_string_expected'


def test_unresolvable_include_targets_are_blocking_gaps():
    cases = [
        ('include "dhcpd.extra";', {}, 'include_relative_path'),
        ('include "%s";' % INC, {INC: {'state': 'unreadable'}}, 'include_unreadable'),
        ('include "%s";' % INC, {INC: {'state': 'not_regular'}}, 'include_not_regular'),
        ('include "%s";' % INC, {INC: {'state': 'unknown'}}, 'file_state_unknown'),
        ('include "%s";' % INC, {INC: {'state': 'regular'}}, 'file_text_missing'),
        ('include "%s";' % INC, {INC: 'include "%s";\n' % dx.DEFAULT_CONFIG}, 'include_cycle'),
        ('key k { include "%s"; }' % INC, {INC: 'execute("/x");'}, 'include_in_data_block'),
    ]
    for text, extra, code in cases:
        result = run_files(text + '\n', extra)
        assert not result['complete'], code
        assert code in [g['code'] for g in result['gaps']], code
        assert not result['rejected_by_parser'], code
    nested = run_files('include "%s";\n' % INC, {INC: 'include "/etc/dhcp/missing";\n'})
    assert nested['gaps'][-1] == {'code': 'include', 'file': INC, 'line': 1,
                                  'detail': '/etc/dhcp/missing', 'blocking': True}


def test_include_fan_out_is_bounded():
    many = {'/etc/dhcp/i%d' % i: 'execute("/p%d");' % i for i in range(dx.MAX_INCLUDE_FILES + 3)}
    main = ''.join('include "%s";\n' % path for path in many)
    result = run_files(main, many)
    assert len(result['included_files']) == dx.MAX_INCLUDE_FILES
    assert 'include_limit' in [g['code'] for g in result['gaps']] and not result['complete']
    chain = {'/etc/dhcp/c%d' % i: 'include "/etc/dhcp/c%d";' % (i + 1)
             for i in range(dx.MAX_INCLUDE_DEPTH + 2)}
    deep = run_files('include "/etc/dhcp/c0";\n', chain)
    assert 'include_cycle' in [g['code'] for g in deep['gaps']] and not deep['complete']
