"""Which level a scheduled rsnapshot run names, and what that run does (#1530 increment 5).

Expected outcomes come from rsnapshot 1.4.5 ``rsnapshot-program.pl`` (Ubuntu 24.04 package
``rsnapshot_1.4.5-2_all.deb``, sha256 ``8762c5c6...a4b7a4a``):

* ``parse_config_file`` (lines 685-712, 915-973): ``sync_first`` takes ``1`` or ``0``; ``retain``/``interval``
  names match ``^[\\w\\d]+$``, are not reserved words and need a count matching ``^\\d+$`` that is above 0.
  Any other value is ``config_err``, which rejects the whole file.
* ``validate_config_file`` (lines 1599-1625, 1662-1666): no level, or a first level kept once with a second
  level, exits 1; ``sync`` without ``sync_first 1`` exits 1.
* ``get_interval_data`` (lines 2590-2665): the first matching level is used; an unknown name bails.
* ``handle_interval`` (lines 3063-3190): ``sync`` and the lowest level run ``cmd_preexec``, the backups and
  ``cmd_postexec``; the lowest level only rotates with ``sync_first 1``; higher levels only rotate.
"""
import time

import pytest

from app import persistence, rsnapshot_invocations as ri, startup_inventory as si
from app.db import Host, Session
from app.incidents import Inspection
from target import agent

CONF = '/etc/rsnapshot.conf'
BASE = 'config_version\t1.2\nsnapshot_root\t/var/cache/rsnapshot/\ncmd_rsync\t/usr/bin/rsync\nbackup\t/etc/\tlocalhost/\n'
TWO = 'retain\talpha\t6\nretain\tbeta\t7\n'


def _levels(lines, **kw):
    report = agent.parse_rsnapshot_conf((BASE + lines).encode())
    return ri.config_levels(report['statements'], **kw)


def _run(lines, level):
    found = ri.assess_command(f'/usr/bin/rsnapshot {level}')
    return {**found, **ri.check_level(found, _levels(lines))}


@pytest.mark.parametrize('lines,level,expected', [
    (TWO, 'alpha', {'state': 'backup_run', 'level_check': 'lowest_level', 'runs': 'hooks_and_backups'}),
    (TWO, 'beta', {'state': 'backup_run', 'level_check': 'higher_level', 'runs': 'rotation_only', 'level_position': 2}),
    (TWO, 'daily', {'state': 'exits', 'reason': 'unknown_level', 'level_check': 'unknown_level'}),
    ('retain\talpha\t6\n', 'Alpha', {'state': 'exits', 'reason': 'unknown_level'}),
    ('interval\thourly\t6\n', 'hourly', {'level_check': 'lowest_level', 'runs': 'hooks_and_backups'}),
    ('retain\talpha\t6\n', 'sync', {'state': 'exits', 'reason': 'sync_first_disabled', 'level_check': 'sync'}),
    ('sync_first\t1\nretain\talpha\t6\n', 'sync', {'state': 'backup_run', 'level_check': 'sync', 'runs': 'hooks_and_backups'}),
    ('sync_first\t1\nretain\talpha\t6\n', 'alpha', {'level_check': 'lowest_level', 'runs': 'rotation_only'}),
    ('sync_first\t1\nsync_first\t0\nretain\talpha\t6\n', 'sync', {'state': 'exits', 'reason': 'sync_first_disabled'}),
    ('', 'alpha', {'state': 'exits', 'reason': 'no_levels_configured'}),
    ('retain\talpha\t1\nretain\tbeta\t7\n', 'alpha', {'state': 'exits', 'reason': 'first_level_kept_once_with_higher_level'}),
    ('retain\talpha\t1\n', 'alpha', {'level_check': 'lowest_level', 'runs': 'hooks_and_backups'}),
    ('retain\talpha\t06\n', 'alpha', {'level_check': 'lowest_level'}),
    ('retain\talpha\t6\textra\n', 'alpha', {'level_check': 'lowest_level'}),
    ('retain\talpha\t6\t\n', 'alpha', {'level_check': 'lowest_level'}),
    ('retain\talpha\t\t6\n', 'alpha', {'level_check': 'lowest_level'}),  # split /\t+/ joins the tabs
    (TWO + 'retain\talpha\t3\n', 'alpha', {'level_check': 'lowest_level'}),  # first match wins
    ('retain\tdaily\t7\nretain\tweekly\t4\nretain\tmonthly\t3\n', 'monthly', {'level_check': 'higher_level', 'level_position': 3}),
])
def test_level_outcomes_follow_rsnapshot_handle_interval(lines, level, expected):
    result = _run(lines, level)
    for key, value in expected.items():
        assert result.get(key) == value, (key, result)
    assert result['level'] == level


@pytest.mark.parametrize('lines,reason', [
    ('sync_first\tyes\nretain\talpha\t6\n', 'sync_first_not_0_or_1'),
    ('retain\tdelete\t6\nretain\talpha\t6\n', 'level_reserved_word'),
    ('retain\tsync\t6\n', 'level_reserved_word'),
    ('retain\tal-pha\t6\n', 'level_not_alphanumeric'),
    ('retain\talé\t6\n', 'level_not_alphanumeric'),  # rsnapshot reads bytes, so \w is ASCII only
    ('retain\talpha\t0\n', 'level_count_not_positive'),
    ('retain\talpha\t000\n', 'level_count_not_positive'),
    ('retain\talpha\t+6\n', 'level_count_not_positive'),
    ('retain\talpha\t-1\n', 'level_count_not_positive'),
    ('retain\talpha\n', 'level_count_blank'),
])
def test_invalid_level_lines_reject_the_configuration(lines, reason):
    levels = _levels(lines)
    assert levels['state'] == 'config_rejected' and levels['errors'][0]['reason'] == reason, levels
    result = _run(lines, 'alpha')
    assert result['state'] == 'backup_run' and result['level_check'] == 'config_rejected'


def test_levels_beyond_the_displayed_list_still_resolve():
    many = ''.join(f'retain\tlevel{n}\t2\n' for n in range(1, 66))
    levels = _levels(many)
    assert levels['level_count'] == 65 and len(levels['levels']) == 64
    for level, expected in (('level1', {'level_check': 'lowest_level', 'runs': 'hooks_and_backups'}),
                            ('level64', {'level_check': 'higher_level', 'level_position': 64}),
                            ('level65', {'level_check': 'higher_level', 'runs': 'rotation_only', 'level_position': 65}),
                            ('level66', {'state': 'exits', 'reason': 'unknown_level'})):
        found = ri.assess_command(f'/usr/bin/rsnapshot {level}')
        result = ri.check_level(found, levels)
        assert {k: result.get(k) for k in expected} == expected, level
    shown = si._rsnapshot_levels_bounded(levels)
    assert shown['level_count'] == 65 and len(shown['levels']) == 64 and 'level_names' not in shown


def test_levels_are_not_checked_when_the_list_may_be_incomplete():
    assert _levels(TWO + 'include_conf\t/etc/rsnapshot.d/extra.conf\n')['reason'] == 'include_conf_not_collected'
    assert _levels(TWO, exact=False)['reason'] == 'config_lines_inexact'
    assert _levels(TWO, accepted=False) == {'state': 'config_rejected', 'reason': 'config_rejected_by_parser'}
    older = [{'line': 1, 'end': 1, 'directive': 'retain', 'values': None}]
    assert ri.config_levels(older)['reason'] == 'level_lines_not_reported_by_agent'
    assert ri.config_levels(None)['reason'] == 'config_not_parsed'
    found = ri.assess_command('rsnapshot alpha')
    assert ri.check_level(found, ri.config_levels(older)) == {'level_check': 'not_checked',
                                                              'level_reason': 'level_lines_not_reported_by_agent'}


def test_assess_counts_runs_and_names_gaps():
    jobs = [{'mechanism': 'cron', 'path': '/etc/cron.d/rsnapshot', 'line': n, 'account': 'root', 'command': c,
             'loading': 'eligible'} for n, c in enumerate(['rsnapshot alpha', 'rsnapshot beta', 'rsnapshot daily',
                                                           'rsnapshot -t alpha', 'rsnapshot -c /etc/other.conf alpha'], 1)]
    result = ri.assess(jobs, _levels(TWO))
    states = [(i['state'], i.get('level_check'), i.get('runs')) for i in result['invocations']]
    assert states == [('backup_run', 'lowest_level', 'hooks_and_backups'), ('backup_run', 'higher_level', 'rotation_only'),
                      ('exits', 'unknown_level', None), ('test_only', None, None), ('backup_run', None, None)]
    assert result['hook_runs'] == 1 and result['unknown_level_runs'] == 1 and result['backup_runs'] == 3
    assert result['levels']['state'] == 'known' and [l['name'] for l in result['levels']['levels']] == ['alpha', 'beta']
    assert result['complete'] is False and result['authorizes_response'] is False
    # Without a level list the result is unchanged from increment 4.
    assert 'level_check' not in ri.assess(jobs)['invocations'][0] and 'levels' not in ri.assess(jobs)
    unknown = ri.assess(jobs[:1], ri.config_levels(None))
    assert unknown['gaps'] == [{'reason': 'level_not_checked', 'detail': 'config_not_parsed', 'mechanism': 'cron',
                                'path': '/etc/cron.d/rsnapshot', 'line': 1, 'blocking': True}]


def _row(path, text, **extra):
    return {'path': path, 'kind': 'regular', 'uid': 0, 'gid': 0, 'mode': 0o644, 'size': len(text), 'mtime_ns': 1,
            'sha256': 'b' * 64, **extra}


def _inventory(conf):
    crond = ('0 */4 * * * root /usr/bin/rsnapshot alpha\n30 3 * * * root /usr/bin/rsnapshot beta\n'
             '0 5 * * * root /usr/bin/rsnapshot daily\n')
    entries = [_row('/etc/cron.d/rsnapshot', crond, cron=agent.parse_cron(crond.encode(), 'system'))]
    if conf is not None:
        entries.append(_row(CONF, conf, rsnapshot=agent.parse_rsnapshot_conf(conf.encode())))
    return {'scope': ['/etc/cron.d', CONF], 'state': 'collected', 'gaps': [], 'skipped': 0,
            'missing_roots': [] if conf is not None else [CONF], 'entries': entries}


def _view(inventory):
    persistence.validate(inventory)
    loading = {e['path']: si.cron_loading.assess(e, 'debian') for e in inventory['entries'] if si.cron_loading.applies(e['path'])}
    return si.rsnapshot_invocations_view(inventory, loading)


def test_view_checks_levels_from_the_agent_reported_configuration():
    view = _view(_inventory(BASE + TWO))
    rows = {i['level']: i for i in view['invocations']}
    assert rows['alpha']['level_check'] == 'lowest_level' and rows['alpha']['runs'] == 'hooks_and_backups'
    assert rows['beta']['level_check'] == 'higher_level' and rows['beta']['runs'] == 'rotation_only'
    assert rows['daily']['state'] == 'exits' and rows['daily']['reason'] == 'unknown_level'
    assert view['hook_runs'] == 1 and view['unknown_level_runs'] == 1 and view['backup_runs'] == 2
    assert view['levels'] == {'state': 'known', 'level_count': 2, 'sync_first': False,
                              'levels': [{'name': 'alpha', 'count': 6, 'line': 5}, {'name': 'beta', 'count': 7, 'line': 6}]}
    assert view['complete'] is False and view['authorizes_response'] is False


def test_view_reports_why_levels_are_unknown():
    assert _view(_inventory(None))['levels'] == {'state': 'not_checked', 'reason': 'config_not_listed'}
    rejected = _view(_inventory(BASE.replace('cmd_rsync\t/usr/bin/rsync\n', '') + TWO))
    assert rejected['levels'] == {'state': 'config_rejected', 'reason': 'config_rejected_by_parser'}
    assert all(i['level_check'] == 'config_rejected' for i in rejected['invocations'])
    assert sum(g['reason'] == 'level_not_checked' for g in rejected['gaps']) == 3
    bad = _view(_inventory(BASE + 'retain\tal-pha\t6\n'))['levels']
    assert bad['state'] == 'config_rejected' and bad['errors'] == [{'line': 5, 'reason': 'level_not_alphanumeric', 'name': 'al-pha'}]


def test_older_agent_without_level_values_still_validates_and_is_not_checked():
    inventory = _inventory(BASE + TWO)
    report = inventory['entries'][1]['rsnapshot']
    for item in report['statements']:
        if item['directive'] in ('retain', 'interval', 'sync_first'):
            item['values'] = None
    view = _view(inventory)
    assert view['levels'] == {'state': 'not_checked', 'reason': 'level_lines_not_reported_by_agent'}
    assert {i['level_check'] for i in view['invocations'] if i['state'] == 'backup_run'} == {'not_checked'}
    # Values for every other retained directive must still be reported.
    report['statements'][1]['values'] = None
    with pytest.raises(ValueError):
        persistence.validate_rsnapshot(report, CONF)


def test_agent_keeps_level_values_as_reported():
    report = agent.parse_rsnapshot_conf(b'retain\tal-pha\t6\nsync_first\t1\n')
    assert [s['values'] for s in report['statements']] == [['al-pha', '6'], ['1']]
    assert report['inexact'] == []


def test_page_serves_levels_on_the_rsnapshot_row(admin):
    with Session() as s:
        s.add(Host(id='rsl', name='rsl', address='192.0.2.11', fingerprint='test'))
        s.add(Inspection(id='rsl-new', host_id='rsl', created=time.time() - 1, report={'persistence': _inventory(BASE + TWO)}))
        s.commit()
    response = admin.get('/api/hosts/rsl/security/startup-inventory')
    assert response.status_code == 200, response.text
    view = {r['path']: r for r in response.json()['items']}[CONF]['rsnapshot_invocations']
    assert [l['name'] for l in view['levels']['levels']] == ['alpha', 'beta']
    assert {i['level']: i.get('level_check') for i in view['invocations']} == {
        'alpha': 'lowest_level', 'beta': 'higher_level', 'daily': 'unknown_level'}


def _with_include(text, main='include_conf\t/etc/levels.conf\nretain\tbeta\t7\n'):
    inventory = _inventory(BASE + main)
    inventory['entries'][-1]['rsnapshot_includes'] = [
        {'path': '/etc/levels.conf', 'state': 'regular',
         'rsnapshot': agent.parse_rsnapshot_conf(text.encode(), known=agent.RSNAPSHOT_KNOWN)}]
    return inventory


def test_reported_include_sets_first_level_and_sync_first():
    view = _view(_with_include('retain\talpha\t6\nsync_first\t1\n'))
    assert view['levels']['levels'] == [
        {'file': '/etc/levels.conf', 'name': 'alpha', 'count': 6, 'line': 1},
        {'name': 'beta', 'count': 7, 'line': 6}]
    assert view['levels']['sync_first'] is True
    assert view['invocations'][0]['runs'] == 'rotation_only'
    assert view['invocations'][1]['level_check'] == 'higher_level'


def test_reported_include_error_keeps_source():
    levels = _view(_with_include('retain\tal-pha\t3\n'))['levels']
    assert levels['state'] == 'config_rejected'
    assert levels['errors'][0]['file'] == '/etc/levels.conf'


def test_repeated_include_preserves_order_and_last_sync_first():
    call = 'include_conf\t/etc/levels.conf\n'
    view = _view(_with_include('retain\talpha\t6\nsync_first\t1\n',
                               call + 'retain\tbeta\t7\n' + call + 'sync_first\t0\n'))
    assert [level['name'] for level in view['levels']['levels']] == ['alpha', 'beta', 'alpha']
    assert view['levels']['sync_first'] is False


@pytest.mark.parametrize('text', ['include_conf\t/etc/other.conf\n', 'include_conf\t`/bin/foo`\n',
                                  'retain\talpha\t6\nunknown\tsecret\n'])
def test_unresolved_included_data_blocks_job_checks(text):
    view = _view(_with_include(text))
    assert view['levels']['state'] == 'not_checked'
    assert all(job.get('level_check') == 'not_checked' for job in view['invocations'])
