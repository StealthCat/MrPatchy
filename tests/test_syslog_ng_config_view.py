"""Startup Files evaluates the agents' reduced /etc/syslog-ng files for the commands syslog-ng runs (#1570
increment 6)."""
import time

from app import persistence, startup_inventory, syslog_ng_programs
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

ROOT = '/etc/syslog-ng'
CONF = ROOT + '/syslog-ng.conf'
DEFAULTS = '/etc/default/syslog-ng'
SYSCONFIG = '/etc/sysconfig/syslog-ng'
SCOPE = (ROOT, DEFAULTS, SYSCONFIG)

MAIN = (b'@version: 4.3\n'
        b'@define secret_token "hunter2"\n'
        b'source s_local { system(); internal(); };\n'
        b'destination d_alert { program("/usr/local/bin/alert --token s3cret" hook-commands(startup("/usr/bin/logger up"))); };\n'
        b'destination d_unused { program("/usr/bin/unused"); };\n'
        b'log { source(s_local); destination(d_alert); };\n'
        b'@include "/etc/syslog-ng/conf.d/*.conf"\n')
EXTRA = b'destination d_extra { program("/opt/ship.sh"); };\nlog { source(s_local); destination(d_extra); };\n'


def entry(path, data=None, kind='regular', reduce=True):
    row = {'path': path, 'kind': kind, 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': 4, 'mtime_ns': 1}
    if kind == 'regular':
        row['sha256'] = 'a' * 64
        if data is not None and reduce:
            if path.startswith(ROOT + '/'):
                row['syslog_ng'] = agent.parse_syslog_ng_config(data)
            else:
                row['syslog_ng_options'] = agent.parse_syslog_ng_options(data)
    elif kind == 'symlink':
        row['target'] = '/srv/elsewhere.conf'
    return row


def inventory(entries, missing=(DEFAULTS, SYSCONFIG), state='collected', scope=SCOPE):
    return {'scope': list(scope), 'state': state, 'entries': entries, 'gaps': [], 'skipped': 0,
            'missing_roots': list(missing)}


def tree(*extra):
    return [entry(CONF, MAIN), *extra]


def view(entries, **kw):
    report = inventory(entries, **kw)
    persistence.validate(report)
    return startup_inventory.syslog_ng_view(report)


def running(result):
    return sorted(c['command'] for c in result['commands'] if c['status'] == 'runs')


def test_complete_collection_lists_running_commands_as_root_and_follows_directory_globs():
    result = view(tree(entry(ROOT + '/conf.d/ship.conf', EXTRA)))
    assert result['complete'] is True and result['starts'] is True, result['gaps']
    assert running(result) == ['/opt/ship.sh', '/usr/bin/logger up', '/usr/local/bin/alert --token [REDACTED]']
    commands = {c['command']: c for c in result['commands']}
    assert commands['/usr/bin/unused']['status'] == 'not_referenced'
    ship = commands['/opt/ship.sh']
    assert ship['path'] == ROOT + '/conf.d/ship.conf' and ship['line'] == 1 and ship['argv'][:2] == ['/bin/sh', '-c']
    assert ship['runs_as'] == {'user': 'root', 'group': None, 'source': 'package_default'}
    hook = next(c for c in result['commands'] if c['kind'] == 'hook')
    assert hook['hook'] == 'startup' and hook['argv'][:3] == ['sh', '-c', '--']
    assert result['running'] == 3
    assert result['origin'] == 'not_assessed' and result['authorizes_response'] is False
    assert 'hunter2' not in repr(result) and 's3cret' not in repr(result)


def test_reduced_view_matches_the_contract_over_original_text():
    result = view(tree(entry(ROOT + '/conf.d/ship.conf', EXTRA)))
    original = syslog_ng_programs.resolve({CONF: MAIN.decode(), ROOT + '/conf.d/ship.conf': EXTRA.decode()},
                                          {ROOT: ['conf.d', 'syslog-ng.conf'], ROOT + '/conf.d': ['ship.conf']})
    strip = lambda cs: [(c['kind'], c['object'], c['status'], c['path'], c['line']) for c in cs]
    assert strip(result['commands']) == strip(original['commands'])
    assert result['starts'] == original['starts'] and result['complete'] == original['complete']


def test_service_user_option_sets_the_account():
    result = view(tree() + [entry(DEFAULTS, b'SYSLOGNG_OPTS="--user log --group adm"\n')], missing=(SYSCONFIG,))
    assert result['runs_as'] == {'user': 'log', 'group': 'adm', 'source': 'option'}
    assert all(c['runs_as'] == result['runs_as'] for c in result['commands'] if c['status'] == 'runs')
    assert result['complete'] is True


def test_service_that_does_not_start_or_loads_another_file_leaves_no_account():
    for opts, code in ((b'SYSLOGNG_OPTS="--version"\n', 'service_exits'),
                       (b'SYSLOGNG_OPTS="--bogus"\n', 'service_rejected'),
                       (b'SYSLOGNG_OPTS="-f /srv/other.conf"\n', 'service_alternate_config')):
        result = view(tree() + [entry(DEFAULTS, opts)], missing=(SYSCONFIG,))
        assert result['runs_as'] == {'user': None, 'group': None, 'source': None}
        assert any(g['code'] == code and g['blocking'] for g in result['gaps']), (code, result['gaps'])
        assert result['complete'] is False


def test_unobserved_option_file_leaves_the_account_undetermined():
    result = view(tree(), missing=(), scope=(ROOT,))
    assert result['service_status'] == 'unresolved' and result['runs_as']['user'] is None
    assert any(g['code'] == 'service_unresolved' and g['blocking'] for g in result['gaps'])


def test_refused_unreported_and_symlinked_includes_are_blocking_gaps():
    cases = (
        (entry(ROOT + '/conf.d/big.conf', b'x' * (agent.SYSLOG_NG_TEXT_LIMIT + 1)), 'over_limit'),
        (entry(ROOT + '/conf.d/nul.conf', b'a\x00b'), 'binary'),
        (entry(ROOT + '/conf.d/old.conf', EXTRA, reduce=False), 'not_reported'),
        (entry(ROOT + '/conf.d/link.conf', kind='symlink'), 'not_followed'),
    )
    for row, state in cases:
        result = view(tree(row))
        gap = next(g for g in result['gaps'] if g['path'] == row['path'])
        assert gap['code'] == 'file_not_observed' and gap['blocking'] and gap['state'] == state, gap
        assert result['complete'] is False
        assert all(c['complete'] is False for c in result['commands'] if c['status'] == 'runs')


def test_incomplete_collection_does_not_confirm_listings():
    result = view(tree(entry(ROOT + '/conf.d/ship.conf', EXTRA)), state='incomplete')
    codes = {g['code'] for g in result['gaps']}
    assert 'listing_not_observed' in codes and result['complete'] is False
    assert '/opt/ship.sh' not in running(result)


def test_scl_outside_etc_is_not_observed():
    data = b'@version: 4.3\n@include "scl.conf"\n'
    scl = b'@include "scl/*/*.conf"\n'
    result = view([entry(CONF, data), entry(ROOT + '/scl.conf', scl)])
    assert result['complete'] is False
    assert any(g['blocking'] and (g['path'] or '').startswith('/usr/share/syslog-ng') for g in result['gaps']), result['gaps']


def test_unrecorded_include_target_is_a_blocking_gap_not_a_refusal():
    # Inventories do not record empty directories, so a missing target may be an empty directory include.
    for include in (b'"/etc/syslog-ng/missing.d"', b"'/etc/syslog-ng/missing.d'"):
        data = MAIN + b'@include ' + include + b'\n'
        result = view([entry(CONF, data)])
        assert result['starts'] is True and result['fatal'] == []
        gap = next(g for g in result['gaps'] if g['code'] == 'include_target_unrecorded')
        assert gap['blocking'] and gap['path'] == ROOT + '/missing.d' and 'refuses to start' in gap['detail']
        assert result['complete'] is False and result['running'] == 2
    quoted = MAIN + b"@include '/etc/syslog-ng/it\\'s.d'\n"
    gap = next(g for g in view([entry(CONF, quoted)])['gaps'] if g['code'] == 'include_target_unrecorded')
    assert gap['path'] == ROOT + "/it\\'s.d"  # single-quoted syslog-ng strings keep the backslash


def test_startup_inventory_api_attaches_the_view_to_the_main_configuration(admin):
    report = inventory(tree(entry(ROOT + '/conf.d/ship.conf', EXTRA), entry(ROOT + '/conf.d/old.conf', EXTRA, reduce=False)))
    with Session() as s:
        s.add(Host(id='one', name='one', address='192.0.2.1', fingerprint='test'))
        s.add(Inspection(id='new', host_id='one', created=time.time(), report={'persistence': report}))
        s.commit()
    response = admin.get('/api/hosts/one/security/startup-inventory')
    assert response.status_code == 200, response.text
    rows = {r['path']: r for r in response.json()['items']}
    main = rows[CONF]
    assert main['syslog_ng_state'] == 'reduced' and 'syslog_ng' in main
    assert main['syslog_ng']['running'] == 3 and main['syslog_ng']['complete'] is False
    assert rows[ROOT + '/conf.d/old.conf']['syslog_ng_state'] == 'not_reported'
    assert 'syslog_ng' not in rows[ROOT + '/conf.d/ship.conf']
    assert 'hunter2' not in response.text and 's3cret' not in response.text


def test_coverage_gap_describes_the_command_evaluation():
    gap = next(g for g in startup_inventory.GAPS if g.startswith('syslog-ng:'))
    assert 'program()' in gap and 'not yet evaluated' not in gap and 'complete collection' in gap


def test_relative_include_missing_under_etc_falls_through_to_the_unobserved_scl_directory():
    result = view([entry(CONF, MAIN + b"@include 'missing.d'\n")])
    gap = next(g for g in result['gaps'] if g['code'] == 'file_not_observed')
    assert gap['path'] == '/usr/share/syslog-ng/include/missing.d' and gap['blocking']
    assert 'outside /etc/syslog-ng are not collected' in gap['detail'] and result['complete'] is False
