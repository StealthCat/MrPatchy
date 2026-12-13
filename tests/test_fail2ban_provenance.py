"""Package provenance of fail2ban configuration (#1263 increment 4).

``tests/fixtures/fail2ban_provenance_native.json`` was captured natively on Ubuntu 24.04.5 (dpkg 1.22.6)
with fail2ban 1.0.2-3ubuntu0.1 installed. Each scenario holds the raw ``dpkg-query -S`` result for every
regular file under ``/etc/fail2ban`` and the inventory's own SHA-256 and md5 of those files:

- ``stock``: the package as installed (166 files, all conffiles).
- ``changed``: ``# local tweak`` appended to ``action.d/iptables-multiport.conf``, a new
  ``action.d/notify-ops.conf``, and a ``jail.local`` that enables ``sshd`` with ``%(action_)s`` plus
  ``notify-ops`` and ``nginx-http-auth`` with ``smtp.py[dest=root@localhost]``.
- ``diverted``: ``changed`` plus ``dpkg-divert --local --rename --divert
  /var/backups/nginx-http-auth.conf.dpkg-orig --add /etc/fail2ban/filter.d/nginx-http-auth.conf`` and a
  byte-identical copy put back.
- ``distrib_rename``: ``changed`` plus the default ``dpkg-divert --local --rename`` (to
  ``nginx-http-auth.conf.distrib``) and an edited copy put back.
"""
import copy
import json
from pathlib import Path

import pytest

from app import fail2ban_jails, fail2ban_provenance as fp

NATIVE = json.loads((Path(__file__).parent / 'fixtures' / 'fail2ban_provenance_native.json').read_text())
BASEDIR = '/etc/fail2ban'
JAIL_CONF = BASEDIR + '/jail.conf'
JAIL_LOCAL = BASEDIR + '/jail.local'
DEFAULTS = BASEDIR + '/jail.d/defaults-debian.conf'
MULTIPORT = BASEDIR + '/action.d/iptables-multiport.conf'
NOTIFY = BASEDIR + '/action.d/notify-ops.conf'
SMTP_PY = BASEDIR + '/action.d/smtp.py'
NGINX_FILTER = BASEDIR + '/filter.d/nginx-http-auth.conf'
SSHD_FILTER = BASEDIR + '/filter.d/sshd.conf'


def scenario(name):
    data = NATIVE['scenarios'][name]
    files = {path: {'path': path, 'sha256': sha256, 'md5': md5} for path, sha256, md5 in NATIVE['stock_files']}
    for path in data['files_removed']:
        files.pop(path)
    for path, sha256, md5 in data['files_set']:
        files[path] = {'path': path, 'sha256': sha256, 'md5': md5}
    return [files[path] for path in sorted(files)], copy.deepcopy(data['search']), copy.deepcopy(NATIVE['packages'])


def provenance(name):
    return fp.evaluate(*scenario(name))


def assessment(name):
    """fail2ban_jails.assess over the scenario's captured jail-family text, as Startup Files runs it:
    every other observed file exists but its text was not captured."""
    files, _, _ = scenario(name)
    paths = {item['path'] for item in files}
    texts = {path: text for path, text in NATIVE['jail_texts'].items() if path in paths}
    uncaptured = {path: 'definitions_not_evaluated' for path in paths if path not in texts}
    return fail2ban_jails.assess(texts, [], uncaptured, [BASEDIR])


def by_path(result):
    return {record['path']: record for record in result['records']}


def starting(origins):
    return {jail['jail']: jail for jail in origins['jails']}


def test_stock_package_files_match_the_database_but_stay_unverifiable():
    result = provenance('stock')
    assert result['schema'] == 'mrpatchy.fail2ban_provenance.v1' and result['complete'] is True
    assert result['safety'] == 'not_assessed' and result['authorizes_response'] is False
    assert len(result['records']) == 166
    for record in result['records']:
        assert (record['provenance'], record['basis'], record['verification']) == (
            'unverifiable', 'package_db_digest_match', 'unauthenticated')
    records = by_path(result)
    assert records[JAIL_CONF]['fail2ban_file'] == 'jail' and records[DEFAULTS]['fail2ban_file'] == 'jail'
    assert records[BASEDIR + '/fail2ban.conf']['fail2ban_file'] == 'server'
    assert records[BASEDIR + '/paths-debian.conf']['fail2ban_file'] == 'paths'
    assert records[MULTIPORT]['fail2ban_file'] == 'action' and records[SMTP_PY]['fail2ban_file'] == 'action'
    assert records[SSHD_FILTER]['fail2ban_file'] == 'filter'
    assert records[BASEDIR + '/filter.d/ignorecommands/apache-fakegooglebot']['fail2ban_file'] == 'filter'


def test_conffiles_outside_etc_fail2ban_are_ignored():
    # The package's conffile list also names /etc/default, /etc/init.d, logrotate and monit files.
    assert ' /etc/default/fail2ban ' in NATIVE['packages']['stdout']
    assert provenance('stock')['complete'] is True


def test_stock_jail_origins_have_nothing_to_review():
    origins = fp.jail_origins(assessment('stock'), provenance('stock'))
    assert origins['complete'] is True and origins['gaps'] == [] and origins['review'] == []
    assert origins['safety'] == 'not_assessed' and origins['authorizes_response'] is False
    # Load order: jail.conf's [INCLUDES] before= files (paths-debian.conf, itself after paths-common.conf)
    # precede it.
    assert [entry['path'] for entry in origins['loaded_files']] == [
        BASEDIR + '/paths-common.conf', BASEDIR + '/paths-debian.conf', JAIL_CONF, DEFAULTS]
    assert all(entry['file_provenance'] == 'unverifiable' for entry in origins['loaded_files'])
    jails = starting(origins)
    # Ubuntu's defaults-debian.conf enables sshd with the nftables banaction.
    assert list(jails) == ['sshd']
    assert [f['path'] for f in jails['sshd']['filter']['files']] == [SSHD_FILTER]
    assert [(a['name'], a['kind'], a['runs_as']) for a in jails['sshd']['actions']] == [('nftables', 'command', 'root')]


def test_custom_jail_and_action_files_and_an_edited_conffile_are_classified():
    records = by_path(provenance('changed'))
    assert (records[JAIL_LOCAL]['provenance'], records[JAIL_LOCAL]['basis']) == ('custom', 'no_owning_package')
    assert (records[NOTIFY]['provenance'], records[NOTIFY]['basis']) == ('custom', 'no_owning_package')
    assert (records[MULTIPORT]['provenance'], records[MULTIPORT]['basis']) == ('modified', 'package_db_digest_differs')
    assert records[SMTP_PY]['provenance'] == 'unverifiable'


def test_review_lists_custom_and_modified_files_with_the_jails_that_read_them():
    origins = fp.jail_origins(assessment('changed'), provenance('changed'))
    assert origins['complete'] is True and origins['gaps'] == []
    assert origins['review'] == [
        {'path': MULTIPORT, 'file_provenance': 'modified', 'file_basis': 'package_db_digest_differs', 'used_by': ['sshd']},
        {'path': NOTIFY, 'file_provenance': 'custom', 'file_basis': 'no_owning_package', 'used_by': ['sshd']},
        {'path': JAIL_LOCAL, 'file_provenance': 'custom', 'file_basis': 'no_owning_package', 'used_by': ['*']},
    ]
    jails = starting(origins)
    assert set(jails) == {'sshd', 'nginx-http-auth'}
    sshd = {action['name']: action for action in jails['sshd']['actions']}
    assert [f['file_provenance'] for f in sshd['iptables-multiport']['files']] == ['modified']
    assert [f['file_provenance'] for f in sshd['notify-ops']['files']] == ['custom']
    python = jails['nginx-http-auth']['actions']
    assert [(a['name'], a['kind'], a['runs_as']) for a in python] == [('smtp.py', 'python', 'root')]
    assert python[0]['files'] == [{'path': SMTP_PY, 'file_provenance': 'unverifiable', 'file_basis': 'package_db_digest_match'}]


def test_a_local_diversion_is_unknown_and_keeps_the_result_incomplete():
    records = by_path(provenance('diverted'))
    assert records[NGINX_FILTER]['provenance'] == 'unknown'
    assert 'diverted' in [gap['code'] for gap in records[NGINX_FILTER]['gaps']]
    origins = fp.jail_origins(assessment('diverted'), provenance('diverted'))
    assert origins['complete'] is False and [g['code'] for g in origins['gaps']] == ['file_unclassified']
    review = {entry['path']: entry for entry in origins['review']}
    assert review[NGINX_FILTER]['file_provenance'] == 'unknown' and review[NGINX_FILTER]['used_by'] == ['nginx-http-auth']


def test_a_renamed_distrib_file_keeps_both_paths_unknown_without_losing_other_files():
    # dpkg-query -S prints only the diversion lines for the .distrib path, with no owner and no error.
    files, search, packages = scenario('distrib_rename')
    assert NGINX_FILTER + '.distrib' in [item['path'] for item in files] and search['returncode'] == 1
    result = fp.evaluate(files, search, packages)
    assert not result['complete']
    records = by_path(result)
    assert records[NGINX_FILTER]['provenance'] == records[NGINX_FILTER + '.distrib']['provenance'] == 'unknown'
    assert records[JAIL_CONF]['provenance'] == 'unverifiable'
    origins = fp.jail_origins(assessment('distrib_rename'), result)
    assert not origins['complete']
    assert JAIL_CONF not in [entry['path'] for entry in origins['review']]


def test_an_attributed_file_without_a_record_is_unknown():
    files, search, packages = scenario('changed')
    files = [item for item in files if item['path'] != SMTP_PY]
    search['stdout'] = ''.join(line + '\n' for line in search['stdout'].splitlines() if not line.endswith(' ' + SMTP_PY))
    result = fp.evaluate(files, search, packages)
    assert result['complete'] is True
    origins = fp.jail_origins(assessment('changed'), result)
    assert origins['complete'] is False and [g['code'] for g in origins['gaps']] == ['file_unclassified']
    entry = {e['path']: e for e in origins['review']}[SMTP_PY]
    assert entry == {'path': SMTP_PY, 'file_provenance': 'unknown', 'file_basis': 'no_provenance_record',
                     'used_by': ['nginx-http-auth']}


def test_an_unverifiable_file_on_another_basis_is_reviewed():
    result = provenance('stock')
    record = by_path(result)[SSHD_FILTER]
    record['basis'] = 'some_other_basis'
    origins = fp.jail_origins(assessment('stock'), result)
    assert origins['review'] == [{'path': SSHD_FILTER, 'file_provenance': 'unverifiable',
                                  'file_basis': 'some_other_basis', 'used_by': ['sshd']}]


def test_jails_that_do_not_start_are_not_attributed():
    origins = fp.jail_origins(assessment('stock'), provenance('stock'))
    stock_assessment = assessment('stock')
    assert len(stock_assessment['jails']) > 1 and list(starting(origins)) == ['sshd']


def test_an_assessment_gap_other_than_unevaluated_definitions_is_incomplete():
    stock = assessment('stock')
    stock['gaps'].append({'code': 'file_not_observed', 'detail': BASEDIR + '/jail.d', 'blocking': True})
    origins = fp.jail_origins(stock, provenance('stock'))
    assert origins['complete'] is False
    assert [g['code'] for g in origins['gaps']] == ['assessment_incomplete']
    # A blocked assessment (jails unresolved) still reports the loaded files it reached.
    blocked = fail2ban_jails.assess({JAIL_CONF: '[sshd]\nenabled = true\nfilter = %(missing)s\n'}, [], {}, [BASEDIR])
    origins = fp.jail_origins(blocked, provenance('stock'))
    assert origins['complete'] is False and origins['jails'] == []


def test_a_malformed_jail_after_an_assessment_gap_reports_only_the_malformed_input():
    stock = assessment('stock')
    stock['gaps'].append({'code': 'parse_error', 'detail': JAIL_LOCAL, 'blocking': True})
    stock['jails'].append({'jail': 'x', 'status': 'starts', 'actions': None})
    origins = fp.jail_origins(stock, provenance('stock'))
    assert origins['complete'] is False and [g['code'] for g in origins['gaps']] == ['malformed_assessment']
    assert origins['loaded_files'] == [] and origins['jails'] == [] and origins['review'] == []


def test_a_non_blocking_gap_does_not_make_the_result_incomplete():
    stock = assessment('stock')
    stock['gaps'].append({'code': 'note', 'detail': 'informational', 'blocking': False})
    assert fp.jail_origins(stock, provenance('stock'))['complete'] is True


def test_assessment_digest_is_carried():
    stock = assessment('stock')
    assert fp.jail_origins(stock, provenance('stock'))['assessment_digest'] == stock['digest']


@pytest.mark.parametrize('status', [None, 'starting', 'STARTS', 'disabled', 1, True])
def test_an_unrecognized_or_missing_jail_status_fails_closed(status):
    # Coordinator review of #2269: a status other than starts/not_started/config_error must not
    # silently drop the jail's filter and action files while the result stays complete.
    stock = assessment('stock')
    assert fp.jail_origins(stock, provenance('stock'))['complete'] is True
    sshd = next(j for j in stock['jails'] if j['jail'] == 'sshd')
    if status is None:
        del sshd['status']
    else:
        sshd['status'] = status
    origins = fp.jail_origins(stock, provenance('stock'))
    assert origins['complete'] is False
    assert [g['code'] for g in origins['gaps']] == ['malformed_assessment']
    assert origins['jails'] == [] and origins['loaded_files'] == [] and origins['review'] == []
    assert origins['authorizes_response'] is False


@pytest.mark.parametrize('status', ['not_started', 'config_error'])
def test_recognized_non_starting_statuses_are_skipped(status):
    stock = assessment('stock')
    for jail in stock['jails']:
        jail['status'] = status
    origins = fp.jail_origins(stock, provenance('stock'))
    assert origins['jails'] == [] and origins['complete'] is True


def test_jail_statuses_match_the_assessment_contract():
    import inspect
    source = inspect.getsource(fail2ban_jails)
    for status in fp.JAIL_STATUSES:
        assert f"'{status}'" in source


@pytest.mark.parametrize('mutate', [
    lambda a: a.clear(),
    lambda a: a.update(contract_version=99),
    lambda a: a.update(loaded_files='jail.conf'),
    lambda a: a.update(loaded_files=[1]),
    lambda a: a.update(jails={}),
    lambda a: a.update(gaps=None),
    lambda a: a['gaps'].append('x'),
    lambda a: a['jails'].append('x'),
    lambda a: a['jails'][0].update(actions=None),
    lambda a: a['jails'][0].update(filter={'name': 'sshd', 'files': 'x'}),
    lambda a: a['jails'][0]['actions'].append({'name': 'x', 'kind': 'command'}),
    lambda a: a['jails'][0]['actions'].append({'name': 'x.py', 'kind': 'python'}),
    lambda a: a['jails'][0]['actions'].append({'name': 'x', 'kind': 'shell', 'files': []}),
    lambda a: a['jails'][0]['actions'].append({'kind': 'command', 'files': []}),
])
def test_malformed_assessments_fail_closed(mutate):
    stock = assessment('stock')
    stock['jails'] = [jail for jail in stock['jails'] if jail['status'] == 'starts']
    mutate(stock)
    origins = fp.jail_origins(stock, provenance('stock'))
    assert origins['complete'] is False
    assert [g['code'] for g in origins['gaps']] == ['malformed_assessment']
    assert origins['jails'] == [] and origins['loaded_files'] == [] and origins['review'] == []
    assert origins['authorizes_response'] is False


@pytest.mark.parametrize('bad', [None, {}, {'schema': 'mrpatchy.lvm_provenance.v1', 'records': []},
                                 {'schema': fp.SCHEMA, 'records': None}])
def test_missing_or_foreign_provenance_fails_closed(bad):
    origins = fp.jail_origins(assessment('stock'), bad)
    assert origins['complete'] is False
    assert [g['code'] for g in origins['gaps']] == ['malformed_provenance', 'file_unclassified']
    assert all(entry['file_basis'] == 'no_provenance_record' for entry in origins['review'])


def test_incomplete_provenance_keeps_the_result_incomplete():
    result = provenance('stock')
    result['complete'] = False
    assert fp.jail_origins(assessment('stock'), result)['complete'] is False


@pytest.mark.parametrize('path', [
    '/etc/fail2ban', '/etc/fail2ban/', '/etc/fail2ban/../passwd', '/etc/fail2ban/./jail.conf',
    '/etc/fail2ban//jail.conf', '/etc/fail2ban.bak/jail.conf', '/usr/local/etc/fail2ban/jail.conf',
    'etc/fail2ban/jail.conf', '/etc/fail2ban/jail.conf\n', '/etc/fail2ban/a\x00b', '/etc/fail2ban/' + 'a' * 4096,
    None, 5,
])
def test_paths_outside_etc_fail2ban_are_refused(path):
    assert fp.fail2ban_path(path) is False
    files, search, packages = scenario('stock')
    files[0] = dict(files[0], path=path)
    result = fp.evaluate(files, search, packages)
    assert result['complete'] is False and result['records'] == []
    assert [g['code'] for g in result['gaps']] == ['malformed_files']


@pytest.mark.parametrize(('path', 'role'), [
    ('/etc/fail2ban/jail.conf', 'jail'), ('/etc/fail2ban/jail.local', 'jail'),
    ('/etc/fail2ban/jail.d/x.local', 'jail'), ('/etc/fail2ban/jail.d/sub/x.conf', 'other'),
    ('/etc/fail2ban/fail2ban.local', 'server'), ('/etc/fail2ban/fail2ban.d/x.conf', 'server'),
    ('/etc/fail2ban/paths-overrides.local', 'paths'), ('/etc/fail2ban/action.d/x.local', 'action'),
    ('/etc/fail2ban/filter.d/x.d/y.conf', 'filter'), ('/etc/fail2ban/README', 'other'),
])
def test_file_roles(path, role):
    assert fp.fail2ban_path(path) is True
    assert fp._describe(path) == role


def test_more_files_than_the_jail_contract_reads_are_refused():
    files, search, packages = scenario('stock')
    extra = [{'path': f'{BASEDIR}/filter.d/extra-{n}.conf', 'sha256': '0' * 64, 'md5': '0' * 32}
             for n in range(fp.MAX_FILES - len(files) + 1)]
    result = fp.evaluate(files + extra, search, packages)
    assert result['complete'] is False and [g['code'] for g in result['gaps']] == ['malformed_files']
