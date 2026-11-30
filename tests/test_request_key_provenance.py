"""Package provenance of request-key files (#1632 increment 5).

The dpkg-query output, exit statuses and digests below were captured natively on Ubuntu 24.04
(dpkg 1.22.6) with keyutils 1.6.3-3build1, nfs-common 1:2.6.4-3ubuntu5.1 and cifs-utils
2:7.0-2ubuntu0.6 installed. The modified and custom cases appended a rule to request-key.conf and
created /etc/request-key.d/local.conf; the diversion case ran
``dpkg-divert --package cifs-utils --rename --add /etc/request-key.conf``.
"""
import copy

from app import request_key_provenance as rkp

CONF = '/etc/request-key.conf'
IDMAP = '/etc/request-key.d/cifs.idmap.conf'
SPNEGO = '/etc/request-key.d/cifs.spnego.conf'
NFS = '/etc/request-key.d/id_resolver.conf'
LOCAL = '/etc/request-key.d/local.conf'

STOCK = [
    {'path': CONF, 'sha256': '87f286e86f12eb096e98663649116d375439ea0c689883ce9a3aa3a210b611cc', 'md5': '8ad8d7d3deb6e3fbaaf483ed94fb6284'},
    {'path': IDMAP, 'sha256': '39bd0c7870bd738ef48ff0b1c828a058ce1ebfee1780e74059f3350edfc6dc53', 'md5': '4c95734a68b45b65a5dc7b108836427b'},
    {'path': SPNEGO, 'sha256': '86a0c2e5c684bea4e872ce3bfbb58d531cd9ac835063676db0991989d28960ef', 'md5': 'db5289bad3063aea58e1814380259a28'},
    {'path': NFS, 'sha256': 'e1b438f7cee44660c76e2b44d37dde1a7fea9c47a3987658ba02f255fd25232a', 'md5': 'c7df239caa9880e7d6048cff6d46adc7'},
]
MODIFIED_CONF = {'path': CONF, 'sha256': 'fc256e4427511095705ff0c371e2f792485383478703f4f08cb3b66ca47bff17', 'md5': '9c04dce0d517a59fa9e283d7468abb62'}
LOCAL_FILE = {'path': LOCAL, 'sha256': '42ee08cb0dc39bf3159a8124fdca9190d164d318136abfa5c03b00bf60171ad3', 'md5': 'cbf9b8806e91fbf8281e187f63042227'}

OWNED = ('keyutils: /etc/request-key.conf\n'
         'cifs-utils: /etc/request-key.d/cifs.idmap.conf\n'
         'cifs-utils: /etc/request-key.d/cifs.spnego.conf\n'
         'nfs-common: /etc/request-key.d/id_resolver.conf\n')
SEARCH = {'stdout': OWNED, 'stderr': '', 'returncode': 0}
SEARCH_WITH_LOCAL = {'stdout': OWNED, 'stderr': 'dpkg-query: no path found matching pattern /etc/request-key.d/local.conf\n', 'returncode': 1}
SEARCH_DIVERTED = {'stdout': 'diversion by cifs-utils from: /etc/request-key.conf\n'
                             'diversion by cifs-utils to: /etc/request-key.conf.distrib\n' + OWNED,
                   'stderr': '', 'returncode': 0}
PACKAGES = {'stdout': ('cifs-utils\t2:7.0-2ubuntu0.6\n'
                       ' /etc/request-key.d/cifs.idmap.conf 4c95734a68b45b65a5dc7b108836427b\n'
                       ' /etc/request-key.d/cifs.spnego.conf db5289bad3063aea58e1814380259a28\n'
                       'keyutils\t1.6.3-3build1\n'
                       ' /etc/request-key.conf 8ad8d7d3deb6e3fbaaf483ed94fb6284\n'
                       'nfs-common\t1:2.6.4-3ubuntu5.1\n'
                       ' /etc/default/nfs-common 8059467ddff336afda6de2e3dff08c92\n'
                       ' /etc/init.d/nfs-common c0a02badc621ebb2029ed09cf2031fab\n'
                       ' /etc/request-key.d/id_resolver.conf c7df239caa9880e7d6048cff6d46adc7\n'),
            'returncode': 0}


def by_path(result):
    return {record['path']: record for record in result['records']}


def codes(record):
    return [gap['code'] for gap in record['gaps']]


def test_stock_files_are_package_owned_and_only_unauthenticated_matches():
    result = rkp.evaluate(STOCK, SEARCH, PACKAGES)
    records = by_path(result)
    assert result['complete'] is True and result['authorizes_response'] is False and result['safety'] == 'not_assessed'
    assert [record['path'] for record in result['records']] == [CONF, IDMAP, SPNEGO, NFS]
    for path, owner, version in ((CONF, 'keyutils', '1.6.3-3build1'), (IDMAP, 'cifs-utils', '2:7.0-2ubuntu0.6'),
                                 (SPNEGO, 'cifs-utils', '2:7.0-2ubuntu0.6'), (NFS, 'nfs-common', '1:2.6.4-3ubuntu5.1')):
        record = records[path]
        assert record['provenance'] == 'unverifiable', path
        assert record['basis'] == 'package_db_digest_match' and record['verification'] == 'unauthenticated'
        assert record['owner'] == {'package': owner, 'version': version}
        assert 'unauthenticated_match' in codes(record)
        assert record['safety'] == 'not_assessed'
    assert records[CONF]['request_key_file'] == 'config' and records[NFS]['request_key_file'] == 'drop_in'


def test_edited_conffile_is_modified_and_new_dropin_is_custom():
    files = [MODIFIED_CONF] + STOCK[1:] + [LOCAL_FILE]
    result = rkp.evaluate(files, SEARCH_WITH_LOCAL, PACKAGES)
    records = by_path(result)
    assert records[CONF]['provenance'] == 'modified' and records[CONF]['basis'] == 'package_db_digest_differs'
    assert records[LOCAL]['provenance'] == 'custom' and records[LOCAL]['basis'] == 'no_owning_package'
    assert records[LOCAL]['owner'] is None
    assert records[IDMAP]['provenance'] == 'unverifiable'
    assert result['complete'] is True


def test_diverted_config_is_unknown_even_when_bytes_match():
    result = rkp.evaluate(STOCK, SEARCH_DIVERTED, PACKAGES)
    records = by_path(result)
    assert records[CONF]['provenance'] == 'unknown' and 'diverted' in codes(records[CONF])
    assert records[NFS]['provenance'] == 'unverifiable'
    assert result['complete'] is False


def test_local_diversion_is_unknown():
    search = {'stdout': 'local diversion from: /etc/request-key.d/id_resolver.conf\n'
                        'local diversion to: /etc/request-key.d/id_resolver.conf.distrib\n' + OWNED,
              'stderr': '', 'returncode': 0}
    assert by_path(rkp.evaluate(STOCK, search, PACKAGES))[NFS]['provenance'] == 'unknown'


def test_diverted_path_with_no_owner_is_not_custom():
    search = {'stdout': 'local diversion from: /etc/request-key.d/local.conf\nlocal diversion to: /etc/request-key.d/local.conf.distrib\n',
              'stderr': '', 'returncode': 0}
    record = rkp.evaluate([LOCAL_FILE], search, None)['records'][0]
    assert record['provenance'] == 'unknown' and 'diverted' in codes(record)


def test_status_must_match_output():
    for search in ({'stdout': OWNED, 'stderr': '', 'returncode': 1},
                   {'stdout': OWNED, 'stderr': SEARCH_WITH_LOCAL['stderr'], 'returncode': 0},
                   {'stdout': OWNED, 'stderr': 'dpkg-query: error: database locked\n', 'returncode': 2},
                   {'stdout': OWNED, 'stderr': '', 'returncode': '0'}):
        result = rkp.evaluate(STOCK + [LOCAL_FILE], search, PACKAGES)
        assert result['complete'] is False
        assert {record['provenance'] for record in result['records']} == {'unknown'}
        assert 'ownership_not_collected' in codes(result['records'][0])


def test_unexplained_or_forged_search_lines_fail_closed():
    bad = [OWNED + 'keyutils: /etc/passwd\n',
           OWNED + 'keyutils: /etc/request-key.conf\n',
           OWNED.replace('keyutils:', 'Key Utils:'),
           'diversion by cifs-utils from: /etc/shadow\n' + OWNED,
           OWNED.replace('nfs-common: /etc/request-key.d/id_resolver.conf\n', ''),
           OWNED + 'garbage\n',
           OWNED + 'keyutils: /etc/request-key.conf\x1b[2J\n']
    for stdout in bad:
        result = rkp.evaluate(STOCK, {'stdout': stdout, 'stderr': '', 'returncode': 0}, PACKAGES)
        assert {record['provenance'] for record in result['records']} == {'unknown'}, stdout
        assert result['complete'] is False


def test_several_owners_of_one_file_are_unknown():
    search = {'stdout': OWNED.replace('keyutils: /etc/request-key.conf', 'keyutils, cifs-utils: /etc/request-key.conf'),
              'stderr': '', 'returncode': 0}
    record = by_path(rkp.evaluate(STOCK, search, PACKAGES))[CONF]
    assert record['provenance'] == 'unknown' and 'multiple_owners' in codes(record)


def test_architecture_qualified_owner_matches_its_package_record():
    search = {'stdout': OWNED.replace('keyutils:', 'keyutils:amd64:'), 'stderr': '', 'returncode': 0}
    packages = {'stdout': PACKAGES['stdout'].replace('keyutils\t', 'keyutils:amd64\t'), 'returncode': 0}
    record = by_path(rkp.evaluate(STOCK, search, packages))[CONF]
    assert record['provenance'] == 'unverifiable' and record['owner']['package'] == 'keyutils'


def test_package_records_must_cover_exactly_the_owners():
    missing = {'stdout': PACKAGES['stdout'].split('keyutils\t')[0] + 'nfs-common\t1:2.6.4-3ubuntu5.1\n', 'returncode': 0}
    extra = {'stdout': PACKAGES['stdout'] + 'bash\t5.2.21-2ubuntu4\n', 'returncode': 0}
    twice = {'stdout': PACKAGES['stdout'] + 'keyutils:i386\t1.6.3-3build1\n', 'returncode': 0}
    for packages in (missing, extra, twice, None, {'stdout': PACKAGES['stdout'], 'returncode': 1}):
        result = rkp.evaluate(STOCK, SEARCH, packages)
        assert {record['provenance'] for record in result['records']} == {'unknown'}
        assert result['complete'] is False


def test_conffile_states_that_cannot_be_compared():
    obsolete = copy.deepcopy(PACKAGES)
    obsolete['stdout'] = obsolete['stdout'].replace('8ad8d7d3deb6e3fbaaf483ed94fb6284', '8ad8d7d3deb6e3fbaaf483ed94fb6284 obsolete')
    record = by_path(rkp.evaluate(STOCK, SEARCH, obsolete))[CONF]
    assert record['provenance'] == 'unknown' and 'obsolete_conffile' in codes(record)

    pending = copy.deepcopy(PACKAGES)
    pending['stdout'] = pending['stdout'].replace('8ad8d7d3deb6e3fbaaf483ed94fb6284', 'newconffile')
    record = by_path(rkp.evaluate(STOCK, SEARCH, pending))[CONF]
    assert record['provenance'] == 'unverifiable' and record['basis'] == 'package_owned'
    assert 'conffile_digest_pending' in codes(record)

    plain = copy.deepcopy(PACKAGES)
    plain['stdout'] = plain['stdout'].replace(' /etc/request-key.conf 8ad8d7d3deb6e3fbaaf483ed94fb6284\n', '')
    record = by_path(rkp.evaluate(STOCK, SEARCH, plain))[CONF]
    assert record['provenance'] == 'unverifiable' and 'not_a_conffile' in codes(record)


def test_conffile_listed_by_two_packages_is_unknown():
    packages = {'stdout': PACKAGES['stdout'] + ' /etc/request-key.conf 8ad8d7d3deb6e3fbaaf483ed94fb6284\n', 'returncode': 0}
    record = by_path(rkp.evaluate(STOCK, SEARCH, packages))[CONF]
    assert record['provenance'] == 'unknown' and 'conffile_claimed_twice' in codes(record)


def test_malformed_package_output_fails_closed():
    for stdout in (' /etc/request-key.conf 8ad8d7d3deb6e3fbaaf483ed94fb6284\n' + PACKAGES['stdout'],
                   PACKAGES['stdout'].replace('8ad8d7d3deb6e3fbaaf483ed94fb6284', 'not-an-md5'),
                   PACKAGES['stdout'].replace('8ad8d7d3deb6e3fbaaf483ed94fb6284', '8ad8d7d3deb6e3fbaaf483ed94fb6284 forged'),
                   PACKAGES['stdout'].replace('keyutils\t1.6.3-3build1', 'keyutils 1.6.3-3build1')):
        result = rkp.evaluate(STOCK, SEARCH, {'stdout': stdout, 'returncode': 0})
        assert {record['provenance'] for record in result['records']} == {'unknown'}


def test_files_outside_request_key_scope_or_malformed_are_refused():
    for files in ([], [{'path': '/etc/passwd', 'sha256': '0' * 64, 'md5': '0' * 32}],
                  [{'path': '/etc/request-key.d/.hidden.conf', 'sha256': '0' * 64, 'md5': '0' * 32}],
                  [{'path': '/etc/request-key.d/notes.txt', 'sha256': '0' * 64, 'md5': '0' * 32}],
                  [{'path': '/etc/request-key.d/sub/x.conf', 'sha256': '0' * 64, 'md5': '0' * 32}],
                  [{'path': CONF, 'sha256': 'A' * 64, 'md5': '0' * 32}],
                  [{'path': CONF, 'sha256': '0' * 64}],
                  [STOCK[0], STOCK[0]],
                  [STOCK[0]] * (rkp.MAX_FILES + 1), 'x'):
        result = rkp.evaluate(files, SEARCH, PACKAGES)
        assert result['records'] == [] and result['complete'] is False
        assert result['gaps'][0]['code'] == 'malformed_files'


def test_path_controls_are_refused_even_where_report_text_allows_them():
    # Tab and LF separate fields and lines in dpkg-query report text, but never belong in a path.
    for name in ('a\tb.conf', 'a\nb.conf', 'a\rb.conf', 'a\x00b.conf', 'a\x1bb.conf', 'a\x7fb.conf',
                 'a\x85b.conf', 'a\x9fb.conf', 'a\u2028b.conf', 'a\u2029b.conf'):
        path = '/etc/request-key.d/' + name
        assert rkp.request_key_path(path) is False, repr(path)
        result = rkp.evaluate([{'path': path, 'sha256': '0' * 64, 'md5': '0' * 32}], SEARCH, PACKAGES)
        assert result['records'] == [] and result['gaps'][0]['code'] == 'malformed_files'
    for path in (CONF, IDMAP, '/etc/request-key.d/caf\u00e9.conf', '/etc/request-key.d/a b.conf'):
        assert rkp.request_key_path(path) is True, repr(path)


def test_report_text_keeps_tab_and_newline_separators_but_rejects_other_controls():
    assert rkp.evaluate(STOCK, SEARCH, PACKAGES)['complete'] is True
    for char in ('\r', '\x00', '\x0b', '\x0c', '\x7f', '\x85', '\u2028', '\u2029'):
        packages = {'stdout': PACKAGES['stdout'].replace('keyutils\t', 'keyutils' + char + '\t'), 'returncode': 0}
        result = rkp.evaluate(STOCK, SEARCH, packages)
        assert result['complete'] is False, repr(char)
        assert by_path(result)[CONF]['provenance'] == 'unknown', repr(char)
        search = {'stdout': OWNED.replace('keyutils:', 'keyutils' + char + ':'), 'stderr': '', 'returncode': 0}
        result = rkp.evaluate(STOCK, search, PACKAGES)
        assert result['complete'] is False and result['gaps'][0]['code'] == 'malformed_search_output', repr(char)


def test_over_limit_output_is_refused():
    huge = {'stdout': OWNED + 'x' * rkp.MAX_OUTPUT, 'stderr': '', 'returncode': 0}
    result = rkp.evaluate(STOCK, huge, PACKAGES)
    assert result['complete'] is False and result['gaps'][0]['code'] == 'malformed_search_output'


def test_no_owner_needs_no_package_query():
    search = {'stdout': '', 'stderr': 'dpkg-query: no path found matching pattern /etc/request-key.d/local.conf\n', 'returncode': 1}
    result = rkp.evaluate([LOCAL_FILE], search, None)
    assert result['complete'] is True and result['records'][0]['provenance'] == 'custom'


def test_inputs_are_not_mutated():
    files, search, packages = copy.deepcopy(STOCK), copy.deepcopy(SEARCH), copy.deepcopy(PACKAGES)
    rkp.evaluate(files, search, packages)
    assert files == STOCK and search == SEARCH and packages == PACKAGES
