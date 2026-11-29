"""Which reported cron and anacron jobs run rsnapshot (#1530 increment 4).

Option handling is checked against Perl's own ``Getopt::Std::getopts('vtxqVDc:')`` (the call in
rsnapshot 1.4.5 ``parse_cmd_line_opts``) and word splitting against ``/bin/sh`` running a stand-in
``rsnapshot`` that records its argv. Both differentials skip when the interpreter is missing.
"""
import json
import os
import random
import shutil
import subprocess
import time

import pytest

from app import persistence, rsnapshot_invocations as ri, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = '/etc/rsnapshot.conf'


@pytest.mark.parametrize('command,state,extra', [
    ('/usr/bin/rsnapshot alpha', 'backup_run', {'level': 'alpha', 'config_state': 'default_config', 'path_lookup': False}),
    ('rsnapshot daily >/dev/null 2>&1', 'backup_run', {'level': 'daily', 'path_lookup': True}),
    ("LANG=C /usr/bin/rsnapshot 'weekly'", 'backup_run', {'level': 'weekly'}),
    ('rsnapshot -c /etc/rsnapshot.d/db.conf sync', 'backup_run',
     {'config': '/etc/rsnapshot.d/db.conf', 'config_state': 'alternate_config_not_collected'}),
    ('rsnapshot -cdb.conf daily', 'backup_run', {'config': 'db.conf', 'config_state': 'relative_to_job_directory'}),
    ('rsnapshot -c /etc//rsnapshot.conf daily', 'backup_run', {'config_state': 'alternate_config_not_collected'}),
    ('rsnapshot -c /etc/../etc/rsnapshot.conf daily', 'backup_run', {'config_state': 'alternate_config_not_collected'}),
    ('rsnapshot -c /etc/./rsnapshot.conf daily', 'backup_run', {'config_state': 'alternate_config_not_collected'}),
    ('rsnapshot -c /tmp/../etc/rsnapshot.conf daily', 'backup_run', {'config_state': 'alternate_config_not_collected'}),
    ('rsnapshot -c /etc/rsnapshot.conf daily', 'backup_run', {'config_state': 'default_config'}),
    ('rsnapshot -vt daily', 'test_only', {'flags': ['v', 't']}),
    ('rsnapshot du localhost', 'read_only', {'command': 'du'}),
    ('rsnapshot configtest', 'parses_config_only', {}),
    ('rsnapshot upgrade-config-file', 'rewrites_config', {}),
    ('rsnapshot version', 'exits', {'reason': 'informational_command'}),
    ('rsnapshot alpha -v', 'exits', {'reason': 'extra_arguments'}),
    ('rsnapshot -Z alpha', 'exits', {'reason': 'unknown_option', 'option': '-Z'}),
    ('rsnapshot -c', 'exits', {'reason': 'config_option_without_file'}),
    ('rsnapshot', 'exits', {'reason': 'no_command_shows_usage'}),
    ('rsnapshot --help daily', 'backup_run', {'flags': ['--help']}),
    ('nice -n 19 /usr/bin/rsnapshot daily', 'unknown', {'reason': 'started_through_another_program'}),
    ('/usr/local/sbin/run-rsnapshot.sh', 'unknown', {'reason': 'mentions_rsnapshot'}),
    ('rsnapshot daily && rsnapshot weekly', 'unknown', {'reason': 'shell_syntax'}),
    ('rsnapshot $LEVEL', 'unknown', {'reason': 'shell_syntax'}),
    ('rsnapshot "$LEVEL"', 'unknown', {'reason': 'shell_expansion'}),
    ('rsnapshot daily | logger', 'unknown', {'reason': 'shell_syntax'}),
    ('rsnapshot daily a>b', 'unknown', {'reason': 'shell_syntax'}),
    ('rsnapshot daily 2>', 'unknown', {'reason': 'redirection_without_target'}),
    ("rsnapshot 'daily", 'unknown', {'reason': 'unterminated_quote'}),
    ("'A=b' rsnapshot daily", 'unknown', {'reason': 'started_through_another_program'}),
])
def test_commands(command, state, extra):
    result = ri.assess_command(command)
    assert result['state'] == state, result
    for key, value in extra.items():
        assert result[key] == value, (key, result)


def test_commands_that_do_not_mention_rsnapshot_are_not_listed():
    assert ri.assess_command('/usr/bin/backup daily') is None
    assert ri.assess(jobs=[{'command': 'run-parts /etc/cron.daily', 'mechanism': 'cron'}])['invocations'] == []


def test_non_posix_shell_is_not_understood():
    assert ri.assess_command('rsnapshot daily', shell='/usr/bin/fish')['reason'] == 'non_posix_shell'
    assert ri.assess_command('rsnapshot daily', shell='/bin/bash')['state'] == 'backup_run'


def test_contract_never_complete_and_never_authorizes():
    result = ri.assess([{'mechanism': 'cron', 'path': '/etc/cron.d/rsnapshot', 'line': 3, 'account': 'root',
                         'command': 'rsnapshot alpha', 'schedule': '0 */4 * * *', 'loading': 'eligible'}])
    assert result['complete'] is False and result['authorizes_response'] is False and result['origin'] == 'not_assessed'
    assert result['backup_runs'] == 1 and result['backup_accounts'] == ['root']
    assert result['invocations'][0]['source'] == {'mechanism': 'cron', 'path': '/etc/cron.d/rsnapshot', 'line': 3}
    assert result['not_observed']


def test_redacted_and_unknown_commands_are_blocking_gaps():
    result = ri.assess([{'mechanism': 'cron', 'path': '/etc/crontab', 'line': 1, 'account': 'root',
                         'command': 'rsnapshot alpha', 'redacted': True},
                        {'mechanism': 'cron', 'path': '/etc/crontab', 'line': 2, 'account': 'root',
                         'command': 'nice rsnapshot beta'}])
    reasons = {(g['reason'], g['line']) for g in result['gaps']}
    assert ('command_redacted_or_truncated', 1) in reasons and ('started_through_another_program', 2) in reasons
    assert all(g['blocking'] for g in result['gaps']) and result['invocations'][0]['inexact'] is True
    assert ri.assess('nope')['gaps'][0]['reason'] == 'input_malformed'


PERL = r'''
use Getopt::Std; use strict;
$Getopt::Std::STANDARD_HELP_VERSION = 0;
local $SIG{__WARN__} = sub {};
open(my $null, '>', '/dev/null'); select($null);
my %o; my $ok = getopts('vtxqVDc:', \%o);
select(STDOUT);
my @f = map { $_ } grep { $_ ne 'c' } sort keys %o;
print join("\x1f", ($ok ? 1 : 0), (defined $o{c} ? "C$o{c}" : 'N'), join(',', @f), @ARGV), "\n";
'''

WORDS = ['-v', '-t', '-x', '-q', '-V', '-D', '-vt', '-c', '-cfile.conf', '/etc/alt.conf', '-vc', '-Z', '-vZ', '--',
         '-', 'alpha', 'sync', 'du', '-tc/x.conf', '--help']


@pytest.mark.skipif(shutil.which('perl') is None, reason='perl not available')
def test_option_parsing_matches_perl_getopt_std():
    rng = random.Random(1530)
    cases = [[], ['-c'], ['--', '-v'], ['-vtc', 'f', 'daily'], ['-c', '-v', 'daily'], ['--help', 'alpha']]
    cases += [[rng.choice(WORDS) for _ in range(rng.randint(1, 5))] for _ in range(300)]
    for argv in cases:
        out = subprocess.run(['perl', '-e', PERL, '--', *argv], capture_output=True, text=True, check=True).stdout
        fields = out.rstrip('\n').split('\x1f')
        ok, config, flags, rest = fields[0] == '1', fields[1], fields[2], fields[3:]
        mine = ri.parse_argv(argv)
        if not ok:
            assert mine['state'] == 'exits' and mine['reason'] in ('unknown_option', 'config_option_without_file'), (argv, mine)
            continue
        assert mine.get('reason') not in ('unknown_option', 'config_option_without_file'), (argv, mine)
        assert sorted(set(f for f in mine['flags'] if len(f) == 1)) == sorted(f for f in flags.split(',') if f), (argv, mine)
        assert mine['config_from_option'] == config.startswith('C'), (argv, mine)
        if config.startswith('C'):
            assert mine['config'] == config[1:], (argv, mine)
        assert ([mine['command'], *mine['arguments']] if mine['command'] is not None else []) == rest, (argv, mine)


SH_COMMANDS = ['rsnapshot alpha', 'rsnapshot alpha >/dev/null 2>&1', "rsnapshot 'al pha' 2> /dev/null",
               'A=1 rsnapshot -c /etc/x.conf sync', 'rsnapshot\t-vt  daily', 'rsnapshot a\\ b', 'rsnapshot "x y" </dev/null',
               "rsnapshot du 'host one'", 'rsnapshot -c"q.conf" beta', 'rsnapshot daily 1>>/dev/null', 'rsnapshot x 2>&-']


@pytest.mark.skipif(not os.path.exists('/bin/sh'), reason='/bin/sh not available')
def test_word_splitting_matches_sh(tmp_path):
    record = tmp_path / 'argv.json'
    stub = tmp_path / 'bin' / 'rsnapshot'
    stub.parent.mkdir()
    stub.write_text('#!/usr/bin/env python3\nimport json,os,sys\nopen(os.environ["RECORD"],"w").write(json.dumps(sys.argv[1:]))\n')
    stub.chmod(0o755)
    env = {'PATH': f'{stub.parent}:/usr/bin:/bin', 'RECORD': str(record)}
    for command in SH_COMMANDS:
        mine = ri.assess_command(command)
        assert mine['state'] != 'unknown', (command, mine)
        subprocess.run(['/bin/sh', '-c', command], env=env, cwd=tmp_path, check=True)
        native = json.loads(record.read_text())
        assert ri.parse_argv(native) == {k: v for k, v in mine.items() if k not in ('program', 'path_lookup', 'config_state')}, command


def _row(path, text, **extra):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1,
            'sha256': 'b' * 64, **extra}


def _inventory():
    crond = '# m h dom mon dow user command\n0 */4 * * * root /usr/bin/rsnapshot alpha\n30 3 * * * backup rsnapshot -c /etc/rsnapshot.d/db.conf beta >/dev/null 2>&1\n15 2 * * * root nice rsnapshot gamma\n'
    anacron = 'SHELL=/bin/sh\n7 10 rsnapshot.weekly /usr/bin/rsnapshot -t weekly\n1 5 cron.daily run-parts /etc/cron.daily\n'
    conf = 'config_version\t1.2\nsnapshot_root\t/var/cache/rsnapshot/\n'
    return {'scope': ['/etc/cron.d', '/etc/anacrontab', CONF], 'state': 'collected', 'gaps': [], 'skipped': 0, 'missing_roots': [],
            'entries': [_row('/etc/cron.d/rsnapshot', crond, cron=agent.parse_cron(crond.encode(), 'system')),
                        _row('/etc/anacrontab', anacron, anacron=agent.parse_anacrontab(anacron.encode())),
                        _row(CONF, conf, rsnapshot=agent.parse_rsnapshot_conf(conf.encode()))]}


def test_view_from_agent_reported_jobs():
    inventory = _inventory()
    persistence.validate(inventory)
    family = 'debian'
    loading = {e['path']: si.cron_loading.assess(e, family) for e in inventory['entries'] if si.cron_loading.applies(e['path'])}
    view = si.rsnapshot_invocations_view(inventory, loading)
    rows = {(i['source']['mechanism'], i['source']['line']): i for i in view['invocations']}
    assert set(rows) == {('cron', 2), ('cron', 3), ('cron', 4), ('anacron', 2)}
    assert rows[('cron', 2)]['state'] == 'backup_run' and rows[('cron', 2)]['account'] == 'root'
    assert rows[('cron', 2)]['schedule'] == '0 */4 * * *' and rows[('cron', 2)]['loading'] == 'eligible'
    assert rows[('cron', 3)]['account'] == 'backup' and rows[('cron', 3)]['config_state'] == 'alternate_config_not_collected'
    assert rows[('cron', 4)]['state'] == 'unknown'
    assert rows[('anacron', 2)]['state'] == 'test_only' and rows[('anacron', 2)]['account'] == 'root'
    assert view['backup_runs'] == 2 and view['backup_accounts'] == ['backup', 'root']
    assert view['complete'] is False and view['authorizes_response'] is False
    assert {g['reason'] for g in view['gaps']} >= {'alternate_config_not_collected', 'started_through_another_program'}


def test_page_serves_the_view_on_the_rsnapshot_row(admin):
    with Session() as s:
        s.add(Host(id='rs', name='rs', address='192.0.2.9', fingerprint='test'))
        s.add(Inspection(id='rs-new', host_id='rs', created=time.time() - 1, report={'persistence': _inventory()}))
        s.commit()
    response = admin.get('/api/hosts/rs/security/startup-inventory')
    assert response.status_code == 200, response.text
    rows = {r['path']: r for r in response.json()['items']}
    view = rows[CONF]['rsnapshot_invocations']
    # This stored inventory names no distribution family, so cron loading is unknown and both runs stay uncertain.
    assert view['backup_runs'] == 0 and view['uncertain_backup_runs'] == 2 and len(view['invocations']) == 4
    assert 'rsnapshot_invocations' not in rows['/etc/cron.d/rsnapshot']


def _view(inventory, family='debian'):
    loading = {e['path']: si.cron_loading.assess(e, family) for e in inventory['entries'] if si.cron_loading.applies(e['path'])}
    return si.rsnapshot_invocations_view(inventory, loading)


def test_skipped_cron_file_is_listed_but_never_counted_as_running():
    inventory = _inventory()
    inventory['entries'][0]['mode'] = 0o666  # Debian cron skips group/other-writable /etc/cron.d files.
    view = _view(inventory)
    row = next(i for i in view['invocations'] if i['source'] == {'mechanism': 'cron', 'path': '/etc/cron.d/rsnapshot', 'line': 2})
    assert row['loading'] == 'skipped' and row['scheduled'] == 'no' and row['state'] == 'backup_run'
    assert view['backup_runs'] == 0 and view['backup_accounts'] == [] and view['not_loaded_backup_runs'] == 2
    assert view['uncertain_backup_runs'] == 0


def test_unknown_loading_stays_uncertain():
    view = _view(_inventory(), family=None)
    rows = [i for i in view['invocations'] if i['source']['mechanism'] == 'cron']
    assert all(i['loading'] == 'unknown' and i['scheduled'] == 'uncertain' for i in rows)
    assert view['backup_runs'] == 0 and view['backup_accounts'] == []
    assert view['uncertain_backup_runs'] == 2 and view['uncertain_backup_accounts'] == ['backup', 'root']


def test_page_shows_jobs_when_the_default_configuration_is_absent(admin):
    crond = '0 1 * * * root /usr/bin/rsnapshot -c /etc/rsnapshot.d/nightly.conf daily\n'
    inventory = {'scope': ['/etc/cron.d', CONF], 'state': 'collected', 'gaps': [], 'skipped': 0, 'missing_roots': [CONF],
                 'entries': [_row('/etc/cron.d/nightly', crond, cron=agent.parse_cron(crond.encode(), 'system'))]}
    persistence.validate(inventory)
    with Session() as s:
        s.add(Host(id='rs2', name='rs2', address='192.0.2.10', fingerprint='test'))
        s.add(Inspection(id='rs2-new', host_id='rs2', created=time.time() - 1, report={'persistence': inventory}))
        s.commit()
    response = admin.get('/api/hosts/rs2/security/startup-inventory')
    assert response.status_code == 200, response.text
    rows = {r['path']: r for r in response.json()['items']}
    view = rows['/etc/cron.d/nightly']['rsnapshot_invocations']
    assert [(i['config'], i['config_state']) for i in view['invocations']] == [('/etc/rsnapshot.d/nightly.conf', 'alternate_config_not_collected')]
