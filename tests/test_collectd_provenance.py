"""Package provenance of collectd's exec-plugin programs (#1551 increment 5).

The dpkg-query output, exit statuses and digests below were captured natively on Ubuntu 24.04
(dpkg 1.22.6) with ``collectd`` and ``collectd-core`` 5.12.0-17.1build2 installed from noble/universe.
The modified case appended ``LoadPlugin exec`` and an ``<Plugin exec>`` block with
``Exec "nobody" "/usr/local/bin/collectd-stats"`` to ``collectd.conf``. The custom case created
``/etc/collectd/collectd.conf.d/exec.conf`` with a ``NotificationExec "nobody:adm"`` line. The
diversion case ran ``dpkg-divert --local --no-rename --add`` on ``thresholds.conf``.
"""
import copy

from app import collectd_exec, collectd_provenance as cp, dpkg_provenance

MAIN = '/etc/collectd/collectd.conf'
DIR = '/etc/collectd/collectd.conf.d'
FILTERS = DIR + '/filters.conf'
THRESHOLDS = DIR + '/thresholds.conf'
DROPIN = DIR + '/exec.conf'
COLLECTION = '/etc/collectd/collection.conf'
DEFAULTS = '/etc/default/collectd'
INIT = '/etc/init.d/collectd'


def digest(path, sha256, md5):
    return {'path': path, 'sha256': sha256, 'md5': md5}


STOCK_MAIN = digest(MAIN, 'e44556bb63f0cb8da495494cd71f65207ac81db9fa13f8e5d36e667879db9928', '933fbac026ad065634f0522f9aa2fef2')
STOCK_FILTERS = digest(FILTERS, 'fd7a16b37dc897d12a525488eb28dde540115e02477b0751b799321c241c306b', '81de64e0167e3d2a19558c969c8fa077')
STOCK_THRESHOLDS = digest(THRESHOLDS, '3a81a65747a7b57d2d415c8397f836a9d50a38df26e24471b2b6f843a228ecd2', 'c0dd4d4cff6f1a770e025ecc424a6890')
STOCK_COLLECTION = digest(COLLECTION, '15bf371606befcf01a676992e380c490f1d1574c20943f92cef687ce1f390a6a', 'd0387b174c17963efec0fd69374bd31e')
STOCK_DEFAULTS = digest(DEFAULTS, '1fcd7145bf8391d843e186f8e494b92da02ee8232ad9b71b30be3434cbb16d79', '9ada760f6a13482edd487562dde76fe1')
STOCK_INIT = digest(INIT, '8d9c6d72202c134709c83722836708933ed8ebd085067e9b3312a0a93e583d88', '05d90f4b1210783aad3c671ecd9665cf')
MODIFIED_MAIN = digest(MAIN, 'ee8d81b6dc7cb3990e900de1e25d62b4a049243e674d356792721984327bd769', 'a0b4eea505b54fd0a63b0ddfc62baeda')
CUSTOM_DROPIN = digest(DROPIN, '5dfd0e36651e4165e06a8d14867c533f648c1e3af0b0f507032205c9647c18bd', '61cb66457e1ca802c232da9573897153')

STOCK = [STOCK_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS, STOCK_COLLECTION, STOCK_DEFAULTS, STOCK_INIT]
STOCK_SEARCH = {'stdout': ('collectd: /etc/collectd/collectd.conf\n'
                           'collectd: /etc/collectd/collectd.conf.d/filters.conf\n'
                           'collectd: /etc/collectd/collectd.conf.d/thresholds.conf\n'
                           'collectd-core: /etc/collectd/collection.conf\n'
                           'collectd-core: /etc/default/collectd\n'
                           'collectd-core: /etc/init.d/collectd\n'),
                'stderr': '', 'returncode': 0}
EDITED_SEARCH = {'stdout': ('collectd: /etc/collectd/collectd.conf\n'
                            'collectd: /etc/collectd/collectd.conf.d/filters.conf\n'
                            'collectd: /etc/collectd/collectd.conf.d/thresholds.conf\n'
                            'collectd-core: /etc/default/collectd\n'),
                 'stderr': 'dpkg-query: no path found matching pattern /etc/collectd/collectd.conf.d/exec.conf\n',
                 'returncode': 1}
DIVERTED_SEARCH = {'stdout': ('collectd: /etc/collectd/collectd.conf\n'
                              'collectd: /etc/collectd/collectd.conf.d/filters.conf\n'
                              'local diversion from: /etc/collectd/collectd.conf.d/thresholds.conf\n'
                              'local diversion to: /etc/collectd/collectd.conf.d/thresholds.conf.distrib\n'
                              'collectd: /etc/collectd/collectd.conf.d/thresholds.conf\n'),
                   'stderr': '', 'returncode': 0}
PACKAGES = {'stdout': ('collectd\t5.12.0-17.1build2\n'
                       ' /etc/collectd/collectd.conf 933fbac026ad065634f0522f9aa2fef2\n'
                       ' /etc/collectd/collectd.conf.d/filters.conf 81de64e0167e3d2a19558c969c8fa077\n'
                       ' /etc/collectd/collectd.conf.d/thresholds.conf c0dd4d4cff6f1a770e025ecc424a6890\n'
                       'collectd-core\t5.12.0-17.1build2\n'
                       ' /etc/collectd/collection.conf d0387b174c17963efec0fd69374bd31e\n'
                       ' /etc/default/collectd 9ada760f6a13482edd487562dde76fe1\n'
                       ' /etc/init.d/collectd 05d90f4b1210783aad3c671ecd9665cf\n'),
            'returncode': 0}
COLLECTD_ONLY = {'stdout': PACKAGES['stdout'].split('collectd-core\t')[0], 'returncode': 0}

# Reduced content of the files above, in the form collectd_exec.evaluate() takes (not the hashed
# bytes). The stock collectd.conf ends with this Include; the packaged drop-ins are comments only.
# The exec block sits before the Include here: appended after it, as in the native edit, the drop-in's
# block would come before LoadPlugin exec and collectd would ignore it.
INCLUDE = '<Include "/etc/collectd/collectd.conf.d">\n\tFilter "*.conf"\n</Include>\n'
STOCK_MAIN_TEXT = 'LoadPlugin syslog\n' + INCLUDE
MODIFIED_MAIN_TEXT = ('LoadPlugin syslog\nLoadPlugin exec\n<Plugin exec>\n'
                      '\tExec "nobody" "/usr/local/bin/collectd-stats"\n</Plugin>\n' + INCLUDE)
DROPIN_TEXT = '<Plugin exec>\n\tNotificationExec "nobody:adm" "/usr/local/sbin/notify-admin" "--urgent"\n</Plugin>\n'
PASSWD = 'root:x:0:0:::\nnobody:x:65534:65534:::\n'
GROUP = 'root:x:0:\nadm:x:4:\nnogroup:x:65534:\n'


def by_path(result):
    return {record['path']: record for record in result['records']}


def resolve(main_text, dropins=None, extra_files=None):
    dropins = {'filters.conf': '# stock\n', 'thresholds.conf': '# stock\n', **(dropins or {})}
    files = {MAIN: main_text, **{f'{DIR}/{name}': text for name, text in dropins.items()}, **(extra_files or {})}
    return collectd_exec.evaluate(files=files, directories={DIR: sorted(dropins)},
                                  passwd_text=PASSWD, group_text=GROUP)


def test_stock_files_match_the_package_database_but_stay_unverifiable():
    result = cp.evaluate(STOCK, STOCK_SEARCH, PACKAGES)
    assert result['schema'] == 'mrpatchy.collectd_provenance.v1' and result['complete'] is True
    assert result['safety'] == 'not_assessed' and result['authorizes_response'] is False
    records = by_path(result)
    for item in STOCK:
        assert records[item['path']]['provenance'] == 'unverifiable'
        assert records[item['path']]['basis'] == 'package_db_digest_match'
        assert records[item['path']]['verification'] == 'unauthenticated'
    assert records[MAIN]['collectd_file'] == 'main_config'
    assert records[FILTERS]['collectd_file'] == 'config_include'
    assert records[COLLECTION]['collectd_file'] == 'config_include'
    assert records[DEFAULTS]['collectd_file'] == 'service_defaults'
    assert records[INIT]['collectd_file'] == 'init_script'
    assert all(record['provenance'] != 'verified_default' for record in result['records'])


def test_edited_main_is_modified_and_an_added_drop_in_is_custom():
    files = [MODIFIED_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS, CUSTOM_DROPIN, STOCK_DEFAULTS]
    result = cp.evaluate(files, EDITED_SEARCH, PACKAGES)
    records = by_path(result)
    assert result['complete'] is True
    assert records[MAIN]['provenance'] == 'modified' and records[MAIN]['basis'] == 'package_db_digest_differs'
    assert records[DROPIN]['provenance'] == 'custom' and records[DROPIN]['basis'] == 'no_owning_package'
    assert records[FILTERS]['provenance'] == 'unverifiable'


def test_a_locally_diverted_drop_in_is_not_matched_to_the_package_digest():
    result = cp.evaluate([STOCK_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS], DIVERTED_SEARCH, COLLECTD_ONLY)
    records = by_path(result)
    assert records[FILTERS]['provenance'] == 'unverifiable'
    assert (records[THRESHOLDS]['provenance'], records[THRESHOLDS]['basis']) == ('unknown', 'insufficient_evidence')
    assert result['complete'] is False


def test_rpm_family_and_other_paths_are_refused():
    for path in ('/etc/collectd.conf', '/etc/collectd.d/exec.conf', '/etc/collectd/../passwd',
                 '/etc/collectd/', '/etc/collectd/a\nb', '/usr/share/collectd/types.db', 'etc/collectd/x.conf'):
        assert cp.collectd_path(path) is False, path
        result = cp.evaluate([digest(path, STOCK_MAIN['sha256'], STOCK_MAIN['md5'])], STOCK_SEARCH, PACKAGES)
        assert result['complete'] is False and result['records'] == []
        assert result['gaps'][0]['code'] == 'malformed_files'
    assert cp.collectd_path(DROPIN) and cp.collectd_path(DEFAULTS) and cp.collectd_path(INIT)


def test_programs_name_the_provenance_of_the_file_that_defines_them():
    evaluation = resolve(MODIFIED_MAIN_TEXT, {'exec.conf': DROPIN_TEXT})
    assert evaluation['complete'] is True and len(evaluation['programs']) == 2
    provenance = cp.evaluate([MODIFIED_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS, CUSTOM_DROPIN, STOCK_DEFAULTS],
                             EDITED_SEARCH, PACKAGES)
    result = cp.program_origins(evaluation, provenance)
    assert result['complete'] is True and result['gaps'] == []
    assert result['safety'] == 'not_assessed' and result['authorizes_response'] is False
    assert result['config_accepted'] is True
    programs = {row['executable']: row for row in result['programs']}
    stats = programs['/usr/local/bin/collectd-stats']
    notify = programs['/usr/local/sbin/notify-admin']
    assert (stats['kind'], stats['file'], stats['user'], stats['starts']) == ('exec', MAIN, 'nobody', True)
    assert (stats['file_provenance'], stats['file_basis']) == ('modified', 'package_db_digest_differs')
    assert (notify['kind'], notify['file'], notify['group']) == ('notification_exec', DROPIN, 'adm')
    assert (notify['file_provenance'], notify['file_basis']) == ('custom', 'no_owning_package')
    files = {row['path']: row for row in result['configuration_files']}
    assert [row['path'] for row in result['configuration_files']] == [MAIN, DROPIN, FILTERS, THRESHOLDS]
    assert files[MAIN]['file_provenance'] == 'modified' and files[DROPIN]['file_provenance'] == 'custom'
    assert files[FILTERS]['file_provenance'] == 'unverifiable'
    assert f"{MAIN}:{stats['line']}" in result['review'] and f"{DROPIN}:{notify['line']}" in result['review']
    # Even stock files stay listed: a matching md5 comes from the target's own database.
    assert {MAIN, DROPIN, FILTERS, THRESHOLDS, cp.DEFAULTS} <= set(result['review'])
    services = {row['path']: row for row in result['service_files']}
    assert services[cp.DEFAULTS]['file_provenance'] == 'unverifiable'
    assert services[cp.INIT_SCRIPT] == {'path': cp.INIT_SCRIPT, 'file_provenance': 'not_observed',
                                        'file_basis': None, 'applies_to': 'sysvinit'}
    assert cp.INIT_SCRIPT not in result['review']


def test_a_refused_program_is_reported_but_not_listed_for_review():
    text = STOCK_MAIN_TEXT + 'LoadPlugin exec\n<Plugin exec>\n\tExec "root" "/usr/local/bin/as-root"\n</Plugin>\n'
    evaluation = resolve(text)
    assert evaluation['programs'][0]['refused'] == 'root_user' and evaluation['programs'][0]['starts'] is False
    result = cp.program_origins(evaluation, cp.evaluate([MODIFIED_MAIN], EDITED_SEARCH | {'stdout': 'collectd: /etc/collectd/collectd.conf\n', 'stderr': '', 'returncode': 0}, COLLECTD_ONLY))
    row = result['programs'][0]
    assert row['refused'] == 'root_user' and row['file_provenance'] == 'modified'
    assert f"{MAIN}:{row['line']}" not in result['review'] and MAIN in result['review']
    # The packaged drop-ins were not classified, so the parsed files stay incomplete.
    assert result['complete'] is False and result['gaps'][0]['code'] == 'file_unclassified'


def test_a_program_in_a_file_outside_etc_collectd_is_unknown_and_incomplete():
    text = STOCK_MAIN_TEXT + 'Include "/opt/collectd/exec.conf"\n'
    evaluation = resolve(text, extra_files={'/opt/collectd/exec.conf': 'LoadPlugin exec\n<Plugin exec>\n\tExec "nobody" "/opt/run"\n</Plugin>\n'})
    assert evaluation['complete'] is True
    provenance = cp.evaluate([STOCK_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS], STOCK_SEARCH | {'stdout': STOCK_SEARCH['stdout'].split('collectd-core')[0]}, COLLECTD_ONLY)
    assert provenance['complete'] is True
    result = cp.program_origins(evaluation, provenance)
    row = result['programs'][0]
    assert (row['file'], row['file_provenance'], row['file_basis']) == ('/opt/collectd/exec.conf', 'unknown', 'outside_contract_scope')
    assert '/opt/collectd/exec.conf' in result['review'] and f"/opt/collectd/exec.conf:{row['line']}" in result['review']
    assert result['complete'] is False
    assert [gap['code'] for gap in result['gaps']] == ['file_unclassified']


def test_a_drop_in_without_a_record_is_unclassified():
    evaluation = resolve(STOCK_MAIN_TEXT, {'exec.conf': DROPIN_TEXT})
    provenance = cp.evaluate([STOCK_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS], STOCK_SEARCH | {'stdout': STOCK_SEARCH['stdout'].split('collectd-core')[0]}, COLLECTD_ONLY)
    result = cp.program_origins(evaluation, provenance)
    # LoadPlugin exec is missing, so the drop-in's block is ignored: no program, but the file is still read.
    assert evaluation['exec_plugin_loaded'] is False and result['programs'] == []
    files = {item['path']: item for item in result['configuration_files']}
    assert (files[DROPIN]['file_provenance'], files[DROPIN]['file_basis']) == ('unknown', 'no_provenance_record')
    assert result['complete'] is False and DROPIN in result['review']


def test_filtered_out_and_skipped_files_do_not_block_completeness():
    evaluation = resolve(STOCK_MAIN_TEXT, {'notes.txt': 'anything\n', 'broken.conf': '<Plugin\n'})
    statuses = {item['path']: item['status'] for item in evaluation['files']}
    assert statuses[DIR + '/notes.txt'] == 'filtered_out' and statuses[DIR + '/broken.conf'] == 'parse_error'
    provenance = cp.evaluate([STOCK_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS],
                             {'stdout': STOCK_SEARCH['stdout'].split('collectd-core')[0], 'stderr': '', 'returncode': 0}, COLLECTD_ONLY)
    result = cp.program_origins(evaluation, provenance)
    assert result['complete'] is True
    assert DIR + '/notes.txt' not in result['review'] and DIR + '/broken.conf' not in result['review']
    files = {item['path']: item for item in result['configuration_files']}
    assert files[DIR + '/broken.conf']['status'] == 'parse_error'
    assert files[DIR + '/broken.conf']['file_provenance'] == 'unknown'


def test_an_incomplete_evaluation_or_provenance_is_never_complete():
    evaluation = resolve(MODIFIED_MAIN_TEXT, {'exec.conf': DROPIN_TEXT})
    provenance = cp.evaluate([MODIFIED_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS, CUSTOM_DROPIN, STOCK_DEFAULTS],
                             EDITED_SEARCH, PACKAGES)
    incomplete = copy.deepcopy(evaluation)
    incomplete['complete'] = False
    assert cp.program_origins(incomplete, provenance)['complete'] is False
    partial = copy.deepcopy(provenance)
    partial['complete'] = False
    assert cp.program_origins(evaluation, partial)['complete'] is False
    unaccounted = collectd_exec.evaluate(files={MAIN: MODIFIED_MAIN_TEXT}, directories={DIR: []})
    assert unaccounted['complete'] is False
    result = cp.program_origins(unaccounted, provenance)
    assert result['complete'] is False and result['programs'][0]['starts'] is None
    assert f"{MAIN}:{result['programs'][0]['line']}" in result['review']


def test_malformed_inputs_fail_closed():
    evaluation = resolve(MODIFIED_MAIN_TEXT)
    provenance = cp.evaluate([MODIFIED_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS],
                             {'stdout': EDITED_SEARCH['stdout'].split('collectd-core')[0], 'stderr': '', 'returncode': 0}, COLLECTD_ONLY)
    assert cp.program_origins(evaluation, provenance)['complete'] is True
    for broken in (None, [], {}, {**evaluation, 'contract': 'syslog_ng'}, {**evaluation, 'contract_version': 99},
                   {**evaluation, 'programs': None}, {**evaluation, 'files': None},
                   {**evaluation, 'programs': [{}] * (collectd_exec.MAX_PROGRAMS + 1)},
                   {**evaluation, 'files': [None]}, {**evaluation, 'programs': [{'file': MAIN, 'line': True}]},
                   {**evaluation, 'programs': [{'file': None, 'line': 1}]}):
        result = cp.program_origins(broken, provenance)
        assert result['complete'] is False and result['gaps'][-1]['code'] == 'malformed_evaluation'
        assert result['programs'] == [] and result['authorizes_response'] is False
    for bad in (None, {}, {**provenance, 'schema': 'mrpatchy.lvm_provenance.v1'}, {**provenance, 'records': None}):
        result = cp.program_origins(evaluation, bad)
        assert result['complete'] is False
        assert result['gaps'][0]['code'] == 'malformed_provenance'
        assert all(row['file_provenance'] == 'unknown' for row in result['programs'])


def test_unknown_record_classes_are_not_trusted():
    evaluation = resolve(MODIFIED_MAIN_TEXT)
    provenance = cp.evaluate([MODIFIED_MAIN, STOCK_FILTERS, STOCK_THRESHOLDS],
                             {'stdout': EDITED_SEARCH['stdout'].split('collectd-core')[0], 'stderr': '', 'returncode': 0}, COLLECTD_ONLY)
    forged = copy.deepcopy(provenance)
    for record in forged['records']:
        record['provenance'] = 'trusted'
    forged['records'].append({'path': cp.DEFAULTS, 'provenance': 'safe'})
    result = cp.program_origins(evaluation, forged)
    assert result['complete'] is False
    assert all(row['file_provenance'] == 'unknown' for row in result['programs'] + result['configuration_files'])
    assert {row['path']: row['file_provenance'] for row in result['service_files']}[cp.DEFAULTS] == 'unknown'


def test_uses_the_shared_reducers_without_changing_them():
    assert cp.evaluate.__module__ == 'app.collectd_provenance'
    parsed = dpkg_provenance.parse_packages(PACKAGES['stdout'], 0)
    assert parsed['complete'] is True
    assert parsed['packages']['collectd-core']['conffiles'][INIT]['md5'] == STOCK_INIT['md5']
    assert cp.MAX_FILES == collectd_exec.MAX_FILES + 2
