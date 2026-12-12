"""request-key package provenance from RPM package-database evidence (#1632 increment 8).

app/rpm_provenance reduces per-path ``rpm -qf`` ownership and the owners' ``rpm -q`` file digest lists.
The stdout text below was captured natively from RPM 4.18.2, using packages built with rpmbuild and
installed into a scratch database. The classes are custom, modified, unverifiable or unknown, never
verified_default, and never a safety verdict.
"""
import copy

import pytest

from app import request_key_provenance, rpm_provenance

CONF = '/etc/request-key.conf'
RESOLVER = '/etc/request-key.d/id_resolver.conf'
SPNEGO = '/etc/request-key.d/cifs.spnego.conf'
IDMAP = '/etc/request-key.d/cifs.idmap.conf'
LEGACY = '/etc/request-key.d/legacy.conf'
ZZ = '/etc/request-key.d/zz.conf'

KEYUTILS = 'keyutils\t0:1.6.3-1.el9.x86_64'
NFS = 'nfs-utils\t0:2.5.4-1.el9.x86_64'
CIFS = 'cifs-utils\t0:7.0-5.el9.x86_64'
LEGACY_PKG = 'legacy-keys\t0:7.0-5.el9.x86_64'

# Native digests: request-key.conf had a line appended after installation; the others are unchanged.
SHA = {CONF: '9e54bdbf58b86485e2c47023b16c190328987824b807e1aa52225054d8deeff5',
       RESOLVER: '82feec2170b0e2a5b4bb810c4f4910431e0739acdf0fba28a202b2f563f6bc72',
       SPNEGO: '6d06dd616e629a46ecc0757e9a0cff4a60905da0fb3f5cc249d0d9c17739d704',
       IDMAP: '0' * 64,
       LEGACY: '1' * 64,
       ZZ: '08115d3b79cdae5a508e7aa00f59064794c386d35521a545737a06c817da5a43'}
MD5 = {LEGACY: '4ddb8e9b63aceda36111726f64d3d214'}

# Native rpm -q --qf PACKAGE_FORMAT output for the four owners.
PACKAGE_LINES = {
    KEYUTILS: [f'{KEYUTILS}\t8\t683c8b21c554cf5240ddc5e1b9c38175f34975b677029da5b43da77832db008c\tnormal\tcn\t{CONF}',
               f'{KEYUTILS}\t8\t{SHA[RESOLVER]}\tnormal\tcn\t{RESOLVER}',
               f'{KEYUTILS}\t8\t73cb3858a687a8494ca3323053016282f3dad39d42cf62ca4e79dda2aac7d9ac\tnormal\t\t/usr/bin/keyctl'],
    NFS: [f'{NFS}\t8\t{SHA[RESOLVER]}\tnormal\tcn\t{RESOLVER}'],
    CIFS: [f'{CIFS}\t8\t\tnormal\tg\t{IDMAP}',
           f'{CIFS}\t8\t{SHA[SPNEGO]}\tnormal\tcn\t{SPNEGO}'],
    LEGACY_PKG: [f'{LEGACY_PKG}\t(none)\t{MD5[LEGACY]}\tnormal\tcn\t{LEGACY}'],
}


def owned(*owners):
    return {'stdout': ''.join(owner + '\n' for owner in owners), 'stderr': '', 'returncode': 0}


def unowned(path):
    return {'stdout': f'file {path} is not owned by any package\n', 'stderr': '', 'returncode': 1}


SEARCH = {CONF: owned(KEYUTILS), RESOLVER: owned(KEYUTILS, NFS), SPNEGO: owned(CIFS), IDMAP: owned(CIFS),
          LEGACY: owned(LEGACY_PKG), ZZ: unowned(ZZ)}


def run(paths, packages=None, searches=None, files=None):
    files = files or [{'path': p, 'sha256': SHA[p], **({'md5': MD5[p]} if p in MD5 else {})} for p in paths]
    searches = searches if searches is not None else [{'path': p, **SEARCH[p]} for p in paths]
    if packages is None:
        owners = sorted({line for p in paths for line in SEARCH[p]['stdout'].splitlines()
                         if not line.startswith('file ')})
        packages = {'stdout': ''.join(row + '\n' for owner in owners for row in PACKAGE_LINES[owner]),
                    'stderr': '', 'returncode': 0} if owners else None
    return request_key_provenance.evaluate_rpm(files, searches, packages)


def record(result, path):
    return next(item for item in result['records'] if item['path'] == path)


def test_native_classes_from_rpm_database():
    result = run([CONF, SPNEGO, LEGACY, ZZ])
    assert result['package_manager'] == 'rpm' and result['complete'] is True
    assert result['safety'] == 'not_assessed' and result['authorizes_response'] is False
    conf, spnego, legacy, zz = (record(result, p) for p in (CONF, SPNEGO, LEGACY, ZZ))
    assert (conf['provenance'], conf['basis'], conf['verification']) == ('modified', 'package_db_digest_differs', 'unauthenticated')
    assert conf['owner'] == {'package': 'keyutils', 'version': '0:1.6.3-1.el9.x86_64'}
    assert conf['request_key_file'] == 'config' and spnego['request_key_file'] == 'drop_in'
    assert (spnego['provenance'], spnego['basis']) == ('unverifiable', 'package_db_digest_match')
    # An RPM without FILEDIGESTALGO uses MD5, which rpm prints as (none).
    assert (legacy['provenance'], legacy['basis']) == ('unverifiable', 'package_db_digest_match')
    assert (zz['provenance'], zz['basis']) == ('custom', 'no_owning_package')
    assert all(item['provenance'] != 'verified_default' for item in result['records'])


def test_md5_package_without_observed_md5_is_not_compared():
    result = run([LEGACY], files=[{'path': LEGACY, 'sha256': SHA[LEGACY]}])
    legacy = record(result, LEGACY)
    assert (legacy['provenance'], legacy['basis']) == ('unverifiable', 'package_owned')
    assert any(gap['code'] == 'package_db_not_compared' for gap in legacy['gaps'])


def test_shared_file_with_two_owners_is_unknown():
    resolver = record(run([RESOLVER]), RESOLVER)
    assert resolver['provenance'] == 'unknown'
    assert any(gap['code'] == 'multiple_owners' for gap in resolver['gaps'])


def test_ghost_file_is_ownership_only():
    idmap = record(run([IDMAP]), IDMAP)
    assert (idmap['provenance'], idmap['basis']) == ('unverifiable', 'package_owned')
    assert idmap['gaps'][0]['code'] == 'ghost_file'


@pytest.mark.parametrize('state', ['replaced', 'not installed', 'net shared'])
def test_file_not_in_normal_state_is_ownership_only(state):
    lines = {**PACKAGE_LINES, CIFS: [line.replace('\tnormal\t', f'\t{state}\t') for line in PACKAGE_LINES[CIFS]]}
    packages = {'stdout': ''.join(row + '\n' for row in lines[CIFS]), 'stderr': '', 'returncode': 0}
    spnego = record(run([SPNEGO], packages=packages), SPNEGO)
    assert (spnego['provenance'], spnego['basis']) == ('unverifiable', 'package_owned')
    assert spnego['gaps'][0]['code'] == 'file_state_not_normal'


def test_unsupported_digest_algorithm_is_ownership_only():
    packages = {'stdout': f'{CIFS}\t10\t{"a" * 128}\tnormal\tcn\t{SPNEGO}\n', 'stderr': '', 'returncode': 0}
    spnego = record(run([SPNEGO], packages=packages), SPNEGO)
    assert (spnego['provenance'], spnego['basis']) == ('unverifiable', 'package_owned')
    assert spnego['gaps'][0]['code'] == 'unsupported_digest_algorithm'


def test_path_missing_from_owner_file_list_is_unknown():
    packages = {'stdout': f'{CIFS}\t8\t\tnormal\tg\t{IDMAP}\n', 'stderr': '', 'returncode': 0}
    spnego = record(run([SPNEGO], packages=packages), SPNEGO)
    assert spnego['provenance'] == 'unknown'
    assert spnego['gaps'][0]['code'] == 'path_not_in_package'


def test_package_records_must_match_owners_exactly():
    packages = {'stdout': ''.join(row + '\n' for row in PACKAGE_LINES[CIFS] + PACKAGE_LINES[NFS]), 'stderr': '', 'returncode': 0}
    result = run([SPNEGO], packages=packages)
    assert result['complete'] is False and record(result, SPNEGO)['provenance'] == 'unknown'
    assert any(gap['code'] == 'package_records_mismatch' for gap in result['gaps'])


@pytest.mark.parametrize('search, code', [
    ({'stdout': '', 'stderr': f'error: file {SPNEGO}: No such file or directory\n', 'returncode': 1}, 'unexpected_owner_stderr'),
    ({'stdout': f'file {SPNEGO} is not owned by any package\n', 'stderr': '', 'returncode': 0}, 'unexpected_owner_status'),
    ({'stdout': f'file {ZZ} is not owned by any package\n', 'stderr': '', 'returncode': 1}, 'unexpected_owner_line'),
    ({'stdout': f'{CIFS}\n{CIFS}\n', 'stderr': '', 'returncode': 0}, 'duplicate_owner'),
    ({'stdout': f'{CIFS}\n', 'stderr': '', 'returncode': 1}, 'unexpected_owner_status'),
    ({'stdout': '', 'stderr': '', 'returncode': 0}, 'unexpected_owner_status'),
    ({'stdout': 'cifs-utils\t7.0-5.el9\n', 'stderr': '', 'returncode': 0}, 'unexpected_owner_line'),
    ({'stdout': 'cifs-utils\t0:7.0^git1-5.el9.x86_64\n', 'stderr': '', 'returncode': 0}, 'unexpected_owner_line'),
    ({'stdout': f'{CIFS}\x1b\n', 'stderr': '', 'returncode': 0}, 'malformed_owner_output'),
    ({'stdout': f'{CIFS}\n', 'stderr': '', 'returncode': '0'}, 'malformed_owner_output'),
])
def test_unexplained_owner_output_fails_closed_for_that_path(search, code):
    result = run([SPNEGO, ZZ], searches=[{'path': SPNEGO, **search}, {'path': ZZ, **SEARCH[ZZ]}], packages={})
    spnego, zz = record(result, SPNEGO), record(result, ZZ)
    assert spnego['provenance'] == 'unknown' and result['complete'] is False
    assert any(gap['code'] == code and gap.get('path') == SPNEGO for gap in result['gaps'])
    # Another path whose own query is explained keeps its class.
    assert zz['provenance'] == 'custom'


@pytest.mark.parametrize('stdout, stderr, code', [
    (f'{CIFS}\t8\t{SHA[SPNEGO]}\tnormal\tcn\n', '', 0),
    (f'{CIFS}\t8\t{SHA[SPNEGO][:-1]}\tnormal\tcn\t{SPNEGO}\n', '', 0),
    (f'{CIFS}\t(none)\t{SHA[SPNEGO]}\tnormal\tcn\t{SPNEGO}\n', '', 0),
    (f'{CIFS}\t8\t{SHA[SPNEGO]}\tnormal\tcn\t{SPNEGO}\n' * 2, '', 0),
    (f'{CIFS}\t8\t{SHA[SPNEGO]}\tnormal\tCN\t{SPNEGO}\n', '', 0),
    (f'{CIFS}\t8\t{SHA[SPNEGO]}\tnormal\tcn\trelative/path\n', '', 0),
    (f'{CIFS}\t8\t{SHA[SPNEGO]}\tnormal\tcn\t{SPNEGO}\n', 'warning\n', 0),
    (f'{CIFS}\t8\t{SHA[SPNEGO]}\tnormal\tcn\t{SPNEGO}\npackage nosuch is not installed\n', '', 1),
    ('x' * (rpm_provenance.MAX_OUTPUT + 1), '', 0),
])
def test_malformed_package_output_fails_closed(stdout, stderr, code):
    result = run([SPNEGO], packages={'stdout': stdout, 'stderr': stderr, 'returncode': code})
    assert result['complete'] is False and record(result, SPNEGO)['provenance'] == 'unknown'
    assert any(gap['code'] == 'malformed_package_output' for gap in result['gaps'])


def test_tab_in_packaged_file_name_stays_in_the_path_field():
    parsed = rpm_provenance.parse_packages(f'{CIFS}\t8\t{SHA[SPNEGO]}\tnormal\tcn\t/etc/a\tb\n')
    assert parsed['complete'] and list(parsed['packages'][('cifs-utils', '0:7.0-5.el9.x86_64')]) == ['/etc/a\tb']


@pytest.mark.parametrize('files', [
    [],
    [{'path': '/etc/passwd', 'sha256': SHA[ZZ]}],
    [{'path': '/etc/request-key.d/.hidden.conf', 'sha256': SHA[ZZ]}],
    [{'path': ZZ, 'sha256': 'Z' * 64}],
    [{'path': ZZ, 'sha256': SHA[ZZ], 'md5': 'nope'}],
    [{'path': ZZ, 'sha256': SHA[ZZ]}, {'path': ZZ, 'sha256': SHA[ZZ]}],
    [{'path': f'/etc/request-key.d/{n}.conf', 'sha256': SHA[ZZ]} for n in range(request_key_provenance.MAX_FILES + 1)],
])
def test_files_are_validated(files):
    result = request_key_provenance.evaluate_rpm(files, [], None)
    assert result['records'] == [] and result['gaps'][0]['code'] == 'malformed_files'


@pytest.mark.parametrize('searches', [
    None,
    [],
    [{'path': CONF, **SEARCH[CONF]}],
    [{'path': ZZ, **SEARCH[ZZ]}, {'path': ZZ, **SEARCH[ZZ]}],
    [{'path': ZZ, **SEARCH[ZZ]}, 'x'],
])
def test_one_search_per_file_is_required(searches):
    files = [{'path': ZZ, 'sha256': SHA[ZZ]}, {'path': SPNEGO, 'sha256': SHA[SPNEGO]}]
    result = request_key_provenance.evaluate_rpm(files, searches, None)
    assert result['records'] == [] and result['gaps'][0]['code'] == 'malformed_searches'


def test_inputs_are_not_mutated_and_queries_are_documented():
    searches = [{'path': p, **SEARCH[p]} for p in (CONF, ZZ)]
    before = copy.deepcopy(searches)
    run([CONF, ZZ], searches=searches)
    assert searches == before
    assert rpm_provenance.identity('cifs-utils', '0:7.0-5.el9.x86_64') == 'cifs-utils-0:7.0-5.el9.x86_64'
    assert rpm_provenance.OWNER_FORMAT == r'%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}.%{ARCH}\n'
    assert '%{=FILEDIGESTALGO}' in rpm_provenance.PACKAGE_FORMAT and rpm_provenance.PACKAGE_FORMAT.endswith(r'%{FILENAMES}\n]')


@pytest.mark.parametrize('returncode', [False, True, 0.0, '0', None])
def test_package_exit_status_must_be_an_integer(returncode):
    # bool is an int subclass and False == 0, so a plain comparison would accept False as success.
    stdout = ''.join(row + '\n' for row in PACKAGE_LINES[CIFS])
    assert rpm_provenance.parse_packages(stdout, '', returncode)['complete'] is False
    result = run([SPNEGO], packages={'stdout': stdout, 'stderr': '', 'returncode': returncode})
    assert result['complete'] is False and record(result, SPNEGO)['provenance'] == 'unknown'
    assert any(gap['code'] == 'malformed_package_output' for gap in result['gaps'])


@pytest.mark.parametrize('returncode', [False, True, 0.0, '1', None])
def test_owner_exit_status_must_be_an_integer(returncode):
    assert rpm_provenance.parse_owner(SPNEGO, f'{CIFS}\n', '', returncode)['complete'] is False
    assert rpm_provenance.parse_owner(ZZ, f'file {ZZ} is not owned by any package\n', '', returncode)['complete'] is False
