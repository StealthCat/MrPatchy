"""Package provenance of syslog-ng's root commands (#1570 increment 7).

The dpkg-query output, exit statuses and digests below were captured natively on Ubuntu 24.04
(dpkg 1.22.6) with ``syslog-ng-core 4.3.1-2build5`` installed from noble/universe. The custom case
added ``/etc/syslog-ng/conf.d/zz.conf`` with a program() destination on a log path. The modified case
appended ``# edit`` to ``syslog-ng.conf``. The diversion case ran
``dpkg-divert --local --no-rename --add /etc/syslog-ng/syslog-ng.conf``.
"""
import copy

import pytest

from app import syslog_ng_programs, syslog_ng_provenance as sp

MAIN = '/etc/syslog-ng/syslog-ng.conf'
ZZ = '/etc/syslog-ng/conf.d/zz.conf'
DEFAULTS = '/etc/default/syslog-ng'
SYSCONFIG = '/etc/sysconfig/syslog-ng'
INIT = '/etc/init.d/syslog-ng'

MAIN_FILE = {'path': MAIN, 'sha256': '6c177d35aacd8ff4953680108c0ce43cc3687ddcbe77490b2206d6bb4de062ce',
             'md5': '25931f844631bc768c57bc81bef6e221'}
ZZ_FILE = {'path': ZZ, 'sha256': 'd806534ae8fa63756342e6a0a8c7bc2a3982d1f3d68c94657cf20be7c62677c8',
           'md5': '1e8e44c3ad4998e4292e540176db8b43'}
DEFAULTS_FILE = {'path': DEFAULTS, 'sha256': '22ff36f0b66bcb7c2b7afc8ae5809e05b83b49862f5830d0ac345989120bc470',
                 'md5': '535f07245c154d9e6cb1252293c87132'}
INIT_FILE = {'path': INIT, 'sha256': '47ef2d55715ea258af2c3fe68dbcbfc2768137774859ca71e0b614abbc545552',
             'md5': '54c84329c90758b5a6db9f9985ed0afe'}
EDITED_MAIN = {'path': MAIN, 'sha256': '5c273f4c2a21cac9725e5c21e594c85dc4e06d102474b818ac96dbe471099d30',
               'md5': '986f7c980ee1151cef9c2a7a8427e265'}

OWNED = ('syslog-ng-core: /etc/syslog-ng/syslog-ng.conf\nsyslog-ng-core: /etc/default/syslog-ng\n'
         'syslog-ng-core: /etc/init.d/syslog-ng\n')
SEARCH = {'stdout': OWNED, 'stderr': '', 'returncode': 0}
SEARCH_CUSTOM = {'stdout': OWNED,
                 'stderr': 'dpkg-query: no path found matching pattern /etc/syslog-ng/conf.d/zz.conf\n',
                 'returncode': 1}
SEARCH_DIVERTED = {'stdout': ('local diversion from: /etc/syslog-ng/syslog-ng.conf\n'
                              'local diversion to: /etc/syslog-ng/syslog-ng.conf.distrib\n' + OWNED),
                   'stderr': '', 'returncode': 0}
PACKAGES = {'stdout': ('syslog-ng-core\t4.3.1-2build5\n'
                       ' /etc/default/syslog-ng 535f07245c154d9e6cb1252293c87132\n'
                       ' /etc/init.d/syslog-ng 54c84329c90758b5a6db9f9985ed0afe\n'
                       ' /etc/logcheck/ignore.d.paranoid/syslog-ng 06d6ab800ca17f0eff4e95f20b8d69a2\n'
                       ' /etc/logcheck/ignore.d.server/syslog-ng 04a2c223c735ff8380c8530322460e89\n'
                       ' /etc/logcheck/violations.ignore.d/syslog-ng d7efc0ad4366eb3961d0fc479255fc28\n'
                       ' /etc/logrotate.d/syslog-ng 7f3d34189310926c75e9a23a340c5179\n'
                       ' /etc/syslog-ng/python/README.md 10fb7ef8506978f3cc46c6aad3f1b94f\n'
                       ' /etc/syslog-ng/syslog-ng.conf 25931f844631bc768c57bc81bef6e221\n'),
            'returncode': 0}

# A package-shaped main configuration whose hook runs, plus the planted conf.d destination.
MAIN_TEXT = ('@version: 4.3\n'
             'source s_src { system(); internal(); };\n'
             'destination d_log { file("/var/log/x" hook-commands(startup("/usr/bin/true"))); };\n'
             'destination d_unused { program("/usr/bin/unused"); };\n'
             'log { source(s_src); destination(d_log); };\n'
             '@include "/etc/syslog-ng/conf.d/*.conf"\n')
ZZ_TEXT = 'destination d_zz { program("/usr/local/bin/zz"); };\nlog { source(s_src); destination(d_zz); };\n'


def by_path(result):
    return {record['path']: record for record in result['records']}


def resolve(zz=True, main=MAIN_TEXT):
    files = {MAIN: main}
    listing = []
    if zz:
        files[ZZ] = ZZ_TEXT
        listing = ['zz.conf']
    return syslog_ng_programs.resolve(files, {'/etc/syslog-ng/conf.d': listing})


def test_stock_install_classifies_package_conffiles():
    result = sp.evaluate([MAIN_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH, PACKAGES)
    assert result['complete'] is True
    assert result['safety'] == 'not_assessed' and result['authorizes_response'] is False
    records = by_path(result)
    for path in (MAIN, DEFAULTS, INIT):
        assert records[path]['provenance'] == 'unverifiable'
        assert records[path]['basis'] == 'package_db_digest_match'
    assert records[MAIN]['syslog_ng_file'] == 'main_config'
    assert records[DEFAULTS]['syslog_ng_file'] == 'service_defaults'
    assert records[INIT]['syslog_ng_file'] == 'init_script'


def test_planted_conf_d_file_is_custom_and_edited_main_is_modified():
    records = by_path(sp.evaluate([MAIN_FILE, ZZ_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH_CUSTOM, PACKAGES))
    assert records[ZZ]['provenance'] == 'custom' and records[ZZ]['syslog_ng_file'] == 'config_include'
    records = by_path(sp.evaluate([EDITED_MAIN, DEFAULTS_FILE, INIT_FILE], SEARCH, PACKAGES))
    assert records[MAIN]['provenance'] == 'modified'


def test_local_diversion_is_unknown():
    result = sp.evaluate([MAIN_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH_DIVERTED, PACKAGES)
    record = by_path(result)[MAIN]
    assert record['provenance'] == 'unknown'
    assert 'diverted' in [gap['code'] for gap in record['gaps']]
    assert result['complete'] is False
    origins = sp.program_origins(resolve(zz=False), result)
    assert origins['complete'] is False and MAIN in origins['review']


def test_accepts_contract_paths():
    for path in (MAIN, ZZ, DEFAULTS, SYSCONFIG, INIT, '/etc/syslog-ng/patterndb.d/a.xml',
                 '/etc/syslog-ng/python/README.md', '/etc/syslog-ng/conf.d/.hidden', '/etc/syslog-ng/scl.conf'):
        assert sp.syslog_ng_path(path) is True


@pytest.mark.parametrize('path', [
    '/etc/syslog-ng', '/etc/syslog-ng/', '/etc/syslog-ng/../passwd', '/etc/syslog-ng/./a.conf',
    '/etc/syslog-ng//a.conf', '/etc/syslog-ng/a\n.conf', '/usr/share/syslog-ng/include/scl.conf',
    '/etc/default/syslog-ng.bak', '/etc/syslog-ngx/a.conf', 'etc/syslog-ng/a.conf', None, 7,
    '/etc/syslog-ng/' + 'a' * 256,
])
def test_paths_outside_the_contract_are_refused(path):
    assert sp.syslog_ng_path(path) is False
    result = sp.evaluate([{'path': path, 'sha256': '0' * 64, 'md5': '0' * 32}], SEARCH, PACKAGES)
    assert result['complete'] is False and result['records'] == []
    assert result['gaps'][0]['code'] == 'malformed_files'


def test_running_commands_report_their_defining_file():
    provenance = sp.evaluate([MAIN_FILE, ZZ_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH_CUSTOM, PACKAGES)
    origins = sp.program_origins(resolve(), provenance)
    assert origins['complete'] is True and origins['starts'] is True
    assert origins['safety'] == 'not_assessed' and origins['authorizes_response'] is False
    commands = {command['driver'] + ':' + str(command['line']) + ':' + command['path']: command
                for command in origins['commands']}
    hook = commands['file:3:' + MAIN]
    assert hook['kind'] == 'hook' and hook['hook'] == 'startup' and hook['status'] == 'runs'
    assert (hook['file_provenance'], hook['file_basis']) == ('unverifiable', 'package_db_digest_match')
    planted = commands['program:1:' + ZZ]
    assert planted['status'] == 'runs' and planted['context'] == 'destination'
    assert (planted['file_provenance'], planted['file_basis']) == ('custom', 'no_owning_package')
    assert commands['program:4:' + MAIN]['status'] == 'not_referenced'
    # Unverifiable package bytes are never shown to match an authenticated artifact, so they stay
    # reviewable; a command that does not run is not listed.
    assert origins['review'] == [MAIN, ZZ, MAIN + ':3', ZZ + ':1', DEFAULTS]
    assert [item['path'] for item in origins['configuration_files']] == [MAIN, ZZ]
    assert [item['file_provenance'] for item in origins['configuration_files']] == ['unverifiable', 'custom']
    assert origins['environment_files'] == [
        {'path': DEFAULTS, 'file_provenance': 'unverifiable', 'file_basis': 'package_db_digest_match'},
        {'path': SYSCONFIG, 'file_provenance': 'not_observed', 'file_basis': None},
    ]


def test_an_unclassified_file_or_command_is_a_gap():
    provenance = sp.evaluate([MAIN_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH, PACKAGES)
    origins = sp.program_origins(resolve(), provenance)
    assert origins['complete'] is False
    assert 'file_unclassified' in [gap['code'] for gap in origins['gaps']]
    planted = [command for command in origins['commands'] if command['path'] == ZZ][0]
    assert (planted['file_provenance'], planted['file_basis']) == ('unknown', 'no_provenance_record')
    assert ZZ + ':1' in origins['review']


def test_a_sysconfig_file_on_debian_is_custom_and_reviewed():
    sysconfig = {'path': SYSCONFIG, 'sha256': '1' * 64, 'md5': '1' * 32}
    search = {'stdout': OWNED,
              'stderr': 'dpkg-query: no path found matching pattern /etc/sysconfig/syslog-ng\n', 'returncode': 1}
    provenance = sp.evaluate([MAIN_FILE, DEFAULTS_FILE, INIT_FILE, sysconfig], search, PACKAGES)
    assert by_path(provenance)[SYSCONFIG]['syslog_ng_file'] == 'service_sysconfig'
    origins = sp.program_origins(resolve(zz=False), provenance)
    assert origins['environment_files'][1] == {'path': SYSCONFIG, 'file_provenance': 'custom',
                                               'file_basis': 'no_owning_package'}
    assert SYSCONFIG in origins['review']


def test_confgen_reports_the_module_and_use_site_files():
    main = ('@version: 4.3\n'
            '@module confgen context(source) name(gen) exec("/usr/local/bin/gen")\n'
            'source s_src { system(); };\n'
            'log { source(s_src); };\n'
            '@include "/etc/syslog-ng/conf.d/*.conf"\n')
    files = {MAIN: main, ZZ: 'source s_gen { gen(); };\nlog { source(s_gen); };\n'}
    resolution = syslog_ng_programs.resolve(files, {'/etc/syslog-ng/conf.d': ['zz.conf']})
    provenance = sp.evaluate([EDITED_MAIN, ZZ_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH_CUSTOM, PACKAGES)
    origins = sp.program_origins(resolution, provenance)
    confgen = [command for command in origins['commands'] if command['kind'] == 'confgen'][0]
    assert confgen['path'] == MAIN and confgen['file_provenance'] == 'modified'
    assert confgen['used_at']['path'] == ZZ and confgen['used_at']['file_provenance'] == 'custom'
    # The generated configuration is not observed, so the resolution and the join stay incomplete.
    assert origins['complete'] is False


def test_scl_and_other_files_outside_etc_are_outside_contract_scope():
    resolution = resolve(zz=False)
    resolution = copy.deepcopy(resolution)
    resolution['files'].append({'path': '/usr/share/syslog-ng/include/scl.conf', 'included_from': MAIN,
                                'status': 'read'})
    provenance = sp.evaluate([MAIN_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH, PACKAGES)
    origins = sp.program_origins(resolution, provenance)
    scl = origins['configuration_files'][-1]
    assert (scl['file_provenance'], scl['file_basis']) == ('unknown', 'outside_contract_scope')
    assert origins['complete'] is False


def test_incomplete_inputs_never_complete():
    provenance = sp.evaluate([MAIN_FILE, ZZ_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH_CUSTOM, PACKAGES)
    incomplete = copy.deepcopy(provenance)
    incomplete['complete'] = False
    assert sp.program_origins(resolve(), incomplete)['complete'] is False
    unresolved = copy.deepcopy(resolve())
    unresolved['complete'] = False
    assert sp.program_origins(unresolved, provenance)['complete'] is False
    # The owner record set is incomplete when dpkg-query -W fails.
    failed = sp.evaluate([MAIN_FILE, ZZ_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH_CUSTOM,
                         {'stdout': '', 'returncode': 1})
    assert failed['complete'] is False
    assert sp.program_origins(resolve(), failed)['complete'] is False


@pytest.mark.parametrize('resolution', [
    None, {}, {'contract_version': 99, 'commands': [], 'files': []},
    {'contract_version': syslog_ng_programs.CONTRACT_VERSION, 'commands': 'x', 'files': []},
    {'contract_version': syslog_ng_programs.CONTRACT_VERSION, 'commands': [{'path': MAIN}], 'files': []},
    {'contract_version': syslog_ng_programs.CONTRACT_VERSION, 'commands': [], 'files': [{'path': None}]},
    {'contract_version': syslog_ng_programs.CONTRACT_VERSION,
     'commands': [{'kind': 'confgen', 'path': MAIN, 'line': 1, 'status': 'runs'}], 'files': []},
])
def test_malformed_resolution_fails_closed(resolution):
    provenance = sp.evaluate([MAIN_FILE, DEFAULTS_FILE, INIT_FILE], SEARCH, PACKAGES)
    origins = sp.program_origins(resolution, provenance)
    assert origins['complete'] is False and origins['authorizes_response'] is False
    assert origins['gaps'][-1]['code'] == 'malformed_resolution'


def test_wrong_provenance_schema_is_a_gap():
    origins = sp.program_origins(resolve(zz=False), {'schema': 'other', 'records': [], 'complete': True})
    assert origins['complete'] is False
    assert origins['gaps'][0]['code'] == 'malformed_provenance'
    assert all(item['file_provenance'] in ('unknown', 'not_observed')
               for item in origins['configuration_files'] + origins['environment_files'])
