"""Package provenance of the LVM2 configuration cascade (#1599 increment 6).

The dpkg-query output, exit statuses and digests below were captured natively on Ubuntu 24.04
(dpkg 1.22.6) with lvm2 2.03.16-3ubuntu3.2 installed. The modified case appended
``global { thin_check_executable = "/usr/local/sbin/thin_check_wrapper" }`` to lvm.conf (``lvmconfig
--typeconfig full`` then printed that value). The host-tag case created ``/etc/lvm/lvm_db.conf``. The
diversion case ran ``dpkg-divert --local --rename --add /etc/lvm/lvmlocal.conf``.
"""
import copy

from app import dpkg_provenance, lvm_commands, lvm_provenance as lp, request_key_provenance

MAIN = '/etc/lvm/lvm.conf'
LOCAL = '/etc/lvm/lvmlocal.conf'
TAG = '/etc/lvm/lvm_db.conf'

STOCK = [
    {'path': MAIN, 'sha256': 'ef4955e4c81761bdd6cb37c73c54b80b3a6ce04288baccb2238c05f016d6c91b', 'md5': '4a76bea425627b2b23faf920850753d8'},
    {'path': LOCAL, 'sha256': '6034be4f1d62cadb9fec2e7c5f1a7592f44ef21b2bebc70585eac940f0da6f88', 'md5': 'a149b0ec175b15065a7ae82c849e77c9'},
]
MODIFIED_MAIN = {'path': MAIN, 'sha256': 'c262746276668b3dc7fefecb980bb6385b6ca0fe20f107220d2674ae1675d651', 'md5': '443bbaea75207b07537aa95fc7c28fa2'}
TAG_FILE = {'path': TAG, 'sha256': 'd6bcbeaa079e3fe58e0d7befe4f95aba24cfca8c12b5f446faa340566dfd659b', 'md5': '009455a8bb61cfa4067bc233df84a8c0'}

OWNED = 'lvm2: /etc/lvm/lvm.conf\nlvm2: /etc/lvm/lvmlocal.conf\n'
SEARCH = {'stdout': OWNED, 'stderr': '', 'returncode': 0}
SEARCH_WITH_TAG = {'stdout': OWNED, 'stderr': 'dpkg-query: no path found matching pattern /etc/lvm/lvm_db.conf\n', 'returncode': 1}
SEARCH_DIVERTED = {'stdout': ('lvm2: /etc/lvm/lvm.conf\n'
                              'local diversion from: /etc/lvm/lvmlocal.conf\n'
                              'local diversion to: /etc/lvm/lvmlocal.conf.distrib\n'
                              'lvm2: /etc/lvm/lvmlocal.conf\n'),
                   'stderr': '', 'returncode': 0}
PACKAGES = {'stdout': ('lvm2\t2.03.16-3ubuntu3.2\n'
                       ' /etc/lvm/lvm.conf 4a76bea425627b2b23faf920850753d8\n'
                       ' /etc/lvm/lvmlocal.conf a149b0ec175b15065a7ae82c849e77c9\n'
                       ' /etc/lvm/profile/cache-mq.profile 9df1883c03bac9d3041e75745cb5e0ec\n'
                       ' /etc/lvm/profile/cache-smq.profile d27b7f0947c6ac21944c05e6098b9850\n'
                       ' /etc/lvm/profile/command_profile_template.profile 3bab119bec857c31a53725da2d0a9408\n'
                       ' /etc/lvm/profile/lvmdbusd.profile ffa904d375ce53ebb6befe7d65cf391a\n'
                       ' /etc/lvm/profile/metadata_profile_template.profile bccbaf503cb8f0adb5b4f841f7c1f735\n'
                       ' /etc/lvm/profile/thin-generic.profile f57ede2b5b249024766c51a223e15ed5\n'
                       ' /etc/lvm/profile/thin-performance.profile f4de81439550553043e04f019a48a827\n'
                       ' /etc/lvm/profile/vdo-small.profile da26d10e71e517a6f02ff0d53395e3c9\n'),
            'returncode': 0}

# Effective content of the files above, in the form lvm_commands.assess() takes.
PACKAGED_LVM_CONF = 'global {\n\t# thin_check_executable = "/usr/sbin/thin_check"\n}\n'
MODIFIED_LVM_CONF = PACKAGED_LVM_CONF + 'global {\n\tthin_check_executable = "/usr/local/sbin/thin_check_wrapper"\n}\n'
PACKAGED_LVMLOCAL_CONF = 'local {\n}\n'


def by_path(result):
    return {record['path']: record for record in result['records']}


def assess(main_text, extra=None, hostname='vm'):
    records = [{'path': MAIN, 'state': 'regular', 'text': main_text},
               {'path': LOCAL, 'state': 'regular', 'text': PACKAGED_LVMLOCAL_CONF}]
    records += extra or []
    return lvm_commands.assess(records, hostname=hostname)


def test_stock_files_match_the_package_database_but_stay_unverifiable():
    result = lp.evaluate(STOCK, SEARCH, PACKAGES)
    assert result['schema'] == 'mrpatchy.lvm_provenance.v1' and result['complete'] is True
    assert result['safety'] == 'not_assessed' and result['authorizes_response'] is False
    records = by_path(result)
    for path in (MAIN, LOCAL):
        assert records[path]['provenance'] == 'unverifiable'
        assert records[path]['basis'] == 'package_db_digest_match'
        assert records[path]['verification'] == 'unauthenticated'
    assert records[MAIN]['lvm_file'] == 'main' and records[LOCAL]['lvm_file'] == 'local'
    assert all(record['provenance'] != 'verified_default' for record in result['records'])


def test_edited_lvm_conf_is_modified_and_an_unowned_tag_file_is_custom():
    result = lp.evaluate([MODIFIED_MAIN, STOCK[1], TAG_FILE], SEARCH_WITH_TAG, PACKAGES)
    records = by_path(result)
    assert records[MAIN]['provenance'] == 'modified' and records[MAIN]['basis'] == 'package_db_digest_differs'
    assert records[TAG]['provenance'] == 'custom' and records[TAG]['basis'] == 'no_owning_package'
    assert records[TAG]['lvm_file'] == 'host_tag'
    assert records[LOCAL]['provenance'] == 'unverifiable'
    assert result['complete'] is True


def test_diverted_lvmlocal_conf_is_not_treated_as_package_bytes():
    result = lp.evaluate(STOCK, SEARCH_DIVERTED, PACKAGES)
    record = by_path(result)[LOCAL]
    assert record['provenance'] == 'unknown' and [gap['code'] for gap in record['gaps']] == ['diverted']
    assert by_path(result)[MAIN]['provenance'] == 'unverifiable' and result['complete'] is False


def test_paths_outside_the_cascade_are_refused():
    for path in ('/etc/lvm/profile/thin-generic.profile', '/etc/lvm/lvm_-x.conf', '/etc/lvm/lvm_..conf',
                 '/etc/lvm/lvm_a/b.conf', '/etc/lvm/lvm_.conf', '/etc/lvm/lvm.conf.bak', '/etc/lvm/lvm_db.conf\n',
                 '/etc/lvm/lvm_d b.conf', '/etc/lvm2/lvm.conf', 'lvm.conf', None):
        assert lp.lvm_path(path) is False, path
        files = [{'path': path, 'sha256': 'a' * 64, 'md5': 'b' * 32}]
        result = lp.evaluate(files, SEARCH, PACKAGES)
        assert result['records'] == [] and result['complete'] is False
        assert result['gaps'][0]['code'] == 'malformed_files'
    for path in (MAIN, LOCAL, TAG, '/etc/lvm/lvm_web.01+x.conf'):
        assert lp.lvm_path(path) is True, path


def test_file_count_is_bounded_by_the_tag_limit():
    tags = [{'path': f'/etc/lvm/lvm_t{index}.conf', 'sha256': 'a' * 64, 'md5': 'b' * 32}
            for index in range(lvm_commands.MAX_TAGS + 1)]
    result = lp.evaluate(STOCK + tags, SEARCH, PACKAGES)
    assert result['records'] == [] and result['gaps'][0]['code'] == 'malformed_files'
    assert lp.MAX_FILES == 2 + lvm_commands.MAX_TAGS


def test_malformed_search_output_fails_closed():
    search = {'stdout': OWNED + 'lvm2: /etc/lvm/lvm.conf\n', 'stderr': '', 'returncode': 0}
    result = lp.evaluate(STOCK, search, PACKAGES)
    assert result['complete'] is False
    assert all(record['provenance'] == 'unknown' for record in result['records'])
    assert any(gap['code'] == 'duplicate_search_line' for gap in result['gaps'])


def test_status_that_does_not_match_stderr_fails_closed():
    search = dict(SEARCH_WITH_TAG, returncode=0)
    result = lp.evaluate([*STOCK, TAG_FILE], search, PACKAGES)
    assert result['complete'] is False and {r['provenance'] for r in result['records']} == {'unknown'}


def test_build_defaults_need_no_file_review():
    provenance = lp.evaluate(STOCK, SEARCH, PACKAGES)
    origins = lp.setting_origins(assess(PACKAGED_LVM_CONF), provenance)
    assert origins['complete'] is True and origins['review'] == []
    assert origins['authorizes_response'] is False and origins['safety'] == 'not_assessed'
    thin = next(item for item in origins['settings'] if item['setting'] == 'global/thin_check_executable')
    assert thin == {'setting': 'global/thin_check_executable', 'kind': 'executable', 'runner': 'lvm',
                    'value_source': 'build_default', 'configured_in': None, 'changed_from_default': False,
                    'file_provenance': 'not_configured', 'file_basis': None}
    assert len(origins['settings']) == len(lvm_commands.SETTINGS)


def test_setting_from_an_edited_lvm_conf_is_listed_for_review():
    provenance = lp.evaluate([MODIFIED_MAIN, STOCK[1]], SEARCH, PACKAGES)
    origins = lp.setting_origins(assess(MODIFIED_LVM_CONF), provenance)
    thin = next(item for item in origins['settings'] if item['setting'] == 'global/thin_check_executable')
    assert thin['value_source'] == 'file' and thin['configured_in'] == MAIN
    assert thin['file_provenance'] == 'modified' and thin['file_basis'] == 'package_db_digest_differs'
    assert thin['changed_from_default'] is True
    assert origins['review'] == ['global/thin_check_executable'] and origins['complete'] is True


def test_setting_from_a_custom_host_tag_file_is_listed_for_review():
    main = 'tags {\n\tdb {}\n}\n'
    tag = {'path': TAG, 'state': 'regular', 'text': 'dmeventd {\n\tthin_command = "/usr/local/bin/grow"\n}\n'}
    assessment = assess(main, [tag])
    files = [{'path': MAIN, 'sha256': 'c' * 64, 'md5': 'd' * 32}, STOCK[1], TAG_FILE]
    provenance = lp.evaluate(files, SEARCH_WITH_TAG, PACKAGES)
    origins = lp.setting_origins(assessment, provenance)
    thin = next(item for item in origins['settings'] if item['setting'] == 'dmeventd/thin_command')
    assert thin['configured_in'] == TAG and thin['file_provenance'] == 'custom'
    assert origins['review'] == ['dmeventd/thin_command']


def test_wrong_type_value_keeps_the_naming_file_in_review():
    text = PACKAGED_LVM_CONF + 'global {\n\tthin_check_executable = 1\n}\n'
    provenance = lp.evaluate([MODIFIED_MAIN, STOCK[1]], SEARCH, PACKAGES)
    origins = lp.setting_origins(assess(text), provenance)
    thin = next(item for item in origins['settings'] if item['setting'] == 'global/thin_check_executable')
    assert thin['value_source'] == 'build_default' and thin['configured_in'] == MAIN
    assert thin['file_provenance'] == 'modified' and 'global/thin_check_executable' in origins['review']


def test_missing_provenance_record_is_unknown_and_incomplete():
    provenance = lp.evaluate([STOCK[1]], {'stdout': 'lvm2: /etc/lvm/lvmlocal.conf\n', 'stderr': '', 'returncode': 0}, PACKAGES)
    origins = lp.setting_origins(assess(MODIFIED_LVM_CONF), provenance)
    thin = next(item for item in origins['settings'] if item['setting'] == 'global/thin_check_executable')
    assert thin['file_provenance'] == 'unknown' and thin['file_basis'] == 'no_provenance_record'
    assert 'global/thin_check_executable' in origins['review']
    assert origins['complete'] is False
    assert any(gap['code'] == 'setting_file_unclassified' for gap in origins['gaps'])


def test_foreign_or_malformed_inputs_are_refused():
    assessment = assess(MODIFIED_LVM_CONF)
    foreign = request_key_provenance.evaluate(
        [{'path': '/etc/request-key.conf', 'sha256': 'a' * 64, 'md5': 'b' * 32}],
        {'stdout': '', 'stderr': 'dpkg-query: no path found matching pattern /etc/request-key.conf\n', 'returncode': 1}, None)
    origins = lp.setting_origins(assessment, foreign)
    assert origins['complete'] is False and origins['gaps'][0]['code'] == 'malformed_provenance'
    assert lp.setting_origins(None, foreign)['gaps'][0]['code'] == 'malformed_assessment'
    moved = copy.deepcopy(assessment)
    moved['system_dir'] = '/srv/lvm'
    assert lp.setting_origins(moved, lp.evaluate(STOCK, SEARCH, PACKAGES))['gaps'][0]['code'] == 'unsupported_system_dir'


def test_incomplete_assessment_keeps_origins_incomplete():
    provenance = lp.evaluate(STOCK, SEARCH, PACKAGES)
    origins = lp.setting_origins(assess('global {\n'), provenance)
    assert origins['complete'] is False


def test_request_key_contract_uses_the_shared_reducers():
    assert request_key_provenance.parse_search is dpkg_provenance.parse_search
    assert request_key_provenance.parse_packages is dpkg_provenance.parse_packages
    assert request_key_provenance.MAX_OUTPUT == dpkg_provenance.MAX_OUTPUT


def test_setting_from_a_diverted_file_is_unknown_and_incomplete():
    search = {'stdout': ('local diversion from: /etc/lvm/lvm.conf\n'
                         'local diversion to: /etc/lvm/lvm.conf.distrib\n' + OWNED),
              'stderr': '', 'returncode': 0}
    provenance = lp.evaluate([MODIFIED_MAIN, STOCK[1]], search, PACKAGES)
    origins = lp.setting_origins(assess(MODIFIED_LVM_CONF), provenance)
    thin = next(item for item in origins['settings'] if item['setting'] == 'global/thin_check_executable')
    assert thin['file_provenance'] == 'unknown' and thin['file_basis'] == 'insufficient_evidence'
    assert 'global/thin_check_executable' in origins['review'] and origins['complete'] is False
    assert any(gap['code'] == 'setting_file_unclassified' for gap in origins['gaps'])
