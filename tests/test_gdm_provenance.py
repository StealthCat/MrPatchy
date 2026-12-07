"""Package provenance of GDM's root login scripts (#1405 increment 4).

The paths, modes and digests come from Ubuntu 24.04 ``gdm3`` 46.0-2ubuntu1 amd64
(``gdm3_46.0-2ubuntu1_amd64.deb``, SHA-256 ``90484573f660e074e4dfc717a2123d4a0df29cc50bda473a14c60c9a27627faa``,
equal to its noble ``Packages.xz`` record). The ``${Conffiles}`` md5 lines are the package's control
``conffiles`` list with the md5 of each file's packaged bytes, which is what dpkg records on a fresh
install. They use the ``dpkg-query`` 1.22.6 report formats that ``app/dpkg_provenance`` was validated
against natively. The package was not installed for this capture, so these are package-derived, not a
live ``dpkg-query`` transcript. The custom case adds an executable ``PostLogin/Default`` containing
``#!/bin/sh\\necho hi\\n``. The modified case appends ``# edit\\n`` to ``PreSession/Default``.
"""
import copy

import pytest

from app import gdm_provenance as gp
from app import gdm_scripts

INIT = '/etc/gdm3/Init/Default'
POSTLOGIN_SAMPLE = '/etc/gdm3/PostLogin/Default.sample'
POSTLOGIN = '/etc/gdm3/PostLogin/Default'
PRESESSION = '/etc/gdm3/PreSession/Default'
POSTSESSION = '/etc/gdm3/PostSession/Default'
CUSTOM_CONF = '/etc/gdm3/custom.conf'

SHA = {
    INIT: 'd025b640f266431798813328e0c41b6ae94b3cb7302a7784e15ba8f423ee22e3',
    POSTLOGIN_SAMPLE: '2e705b4ae9c0a0f8a906046ff5b4f17a562fe6a4812d859be75fbe9ed675d15b',
    PRESESSION: '4002622b377be03f5fcfbe4289db9b1c79ae6998f8b461f8137a706e3701f914',
    POSTSESSION: 'a22b39ba67059f012c3964439401939238cbea01b166aa3c1268105039e246d7',
    CUSTOM_CONF: 'ceee968ce021213814ef4f87e19f6e76fcb0333170786dd0c006760ad61810af',
}
MD5 = {
    INIT: 'b39e6eb0ed834c74049ae9fa0f22c98c',
    POSTLOGIN_SAMPLE: 'ea12aa729c8c6c09ac7643f0dfba5726',
    PRESESSION: '230165e8c40035a23a4a053a98d32ea6',
    POSTSESSION: 'faa25c6c7940f930d70538c673a39726',
    CUSTOM_CONF: 'c6aca2790519798ce963b8b3254e22b3',
}
CUSTOM_SHA, CUSTOM_MD5 = '299001868fb8c02fd431c336c6d058f5558c5dff5b5af5e6fe04b870a6a9cbba', '46bbbe8aa98cc0714426e948474eaaf4'
EDITED_SHA, EDITED_MD5 = 'fcab2fcb141b8c209a47856b8e5f36beb3a93ea203a916fe9e8ba1418510eb16', '4a45b127acd75e3ec858b6454787e6fe'

STOCK_PATHS = (INIT, POSTLOGIN_SAMPLE, PRESESSION, POSTSESSION, CUSTOM_CONF)
STOCK = [{'path': path, 'sha256': SHA[path], 'md5': MD5[path]} for path in STOCK_PATHS]
OWNED = ''.join(f'gdm3: {path}\n' for path in STOCK_PATHS)
SEARCH = {'stdout': OWNED, 'stderr': '', 'returncode': 0}
SEARCH_CUSTOM = {'stdout': OWNED, 'stderr': f'dpkg-query: no path found matching pattern {POSTLOGIN}\n',
                 'returncode': 1}
SEARCH_DIVERTED = {'stdout': (f'local diversion from: {PRESESSION}\n'
                              f'local diversion to: {PRESESSION}.distrib\n' + OWNED),
                   'stderr': '', 'returncode': 0}
PACKAGES = {'stdout': ('gdm3\t46.0-2ubuntu1\n'
                       ' /etc/gdm3/Init/Default b39e6eb0ed834c74049ae9fa0f22c98c\n'
                       ' /etc/gdm3/PostLogin/Default.sample ea12aa729c8c6c09ac7643f0dfba5726\n'
                       ' /etc/gdm3/PostSession/Default faa25c6c7940f930d70538c673a39726\n'
                       ' /etc/gdm3/PreSession/Default 230165e8c40035a23a4a053a98d32ea6\n'
                       ' /etc/gdm3/Prime/Default f13634ea87f90dde2bec58dd26c7f49e\n'
                       ' /etc/gdm3/PrimeOff/Default 1f9f942f3d7e4cdb5b287cdde8494c59\n'
                       ' /etc/gdm3/Xsession bfdc116c9ef3c842fd243b0fdf8dc1cb\n'
                       ' /etc/gdm3/config-error-dialog.sh 674d1cb31784baeae751c943c6a7898a\n'
                       ' /etc/gdm3/custom.conf c6aca2790519798ce963b8b3254e22b3\n'
                       ' /etc/init.d/gdm3 e81ec39ff5c22e69749306e27f5ebb90\n'
                       ' /etc/insserv.conf.d/gdm3 61c8ab53b1be0158ef1ac24492e4543a\n'
                       ' /etc/pam.d/gdm-autologin 984f197ed79c28ba0131a51b7291aa42\n'
                       ' /etc/pam.d/gdm-fingerprint 961bb460f45aac79d5c3f84505936382\n'
                       ' /etc/pam.d/gdm-launch-environment 0803541abf05a0295ac5cf789f912155\n'
                       ' /etc/pam.d/gdm-password 1af84655e3a912c2b7b3502188036f36\n'
                       ' /etc/pam.d/gdm-smartcard-pkcs11-exclusive 58755193fb76730bb92517402420b4a1\n'
                       ' /etc/pam.d/gdm-smartcard-sssd-exclusive ba4ec46a3b52cbee7628498b635ca8e4\n'
                       ' /etc/pam.d/gdm-smartcard-sssd-or-password 68298fc024f6f30876b2ced5164e3f9c\n'),
            'returncode': 0}


def by_path(result):
    return {record['path']: record for record in result['records']}


def scripts(extra_postlogin=None, presession_sha=None, confdir='/etc/gdm3'):
    """The gdm_scripts evaluation of a stock Ubuntu /etc/gdm3, optionally with PostLogin/Default."""
    files = {INIT: SHA[INIT], POSTLOGIN_SAMPLE: SHA[POSTLOGIN_SAMPLE],
             PRESESSION: presession_sha or SHA[PRESESSION], POSTSESSION: SHA[POSTSESSION]}
    if extra_postlogin:
        files[POSTLOGIN] = extra_postlogin
    paths, listings = {}, {}
    for path, sha in files.items():
        path = path.replace('/etc/gdm3', confdir, 1)
        directory, name = path.rsplit('/', 1)
        paths[directory] = {'state': 'present', 'kind': 'directory'}
        listings.setdefault(directory, []).append(name)
        paths[path] = {'state': 'present', 'kind': 'regular', 'executable': True, 'sha256': sha}
    return gdm_scripts.evaluate({'confdir': confdir, 'paths': paths, 'listings': listings})


def test_stock_install_classifies_every_packaged_file_by_conffile_digest():
    result = gp.evaluate(STOCK, SEARCH, PACKAGES)
    assert result['complete'] is True and result['gaps'] == []
    assert result['schema'] == gp.SCHEMA and result['authorizes_response'] is False
    records = by_path(result)
    for path in STOCK_PATHS:
        record = records[path]
        assert record['provenance'] == 'unverifiable', path
        assert record['basis'] == 'package_db_digest_match', path
        assert record['owner'] == {'package': 'gdm3', 'version': '46.0-2ubuntu1'}
        assert record['observed_sha256'] == SHA[path]
        assert record['safety'] == 'not_assessed'
    assert records[CUSTOM_CONF]['gdm_file'] == 'daemon_config'
    assert {records[p]['gdm_file'] for p in STOCK_PATHS if p != CUSTOM_CONF} == {'phase_script'}


def test_stock_scripts_all_come_from_unchanged_package_files():
    evaluation = scripts()
    assert evaluation['complete'] is True
    origins = gp.script_origins(evaluation, gp.evaluate(STOCK, SEARCH, PACKAGES))
    assert origins['complete'] is True and origins['gaps'] == []
    assert origins['authorizes_response'] is False and origins['safety'] == 'not_assessed'
    by_script = {entry['path']: entry for entry in origins['scripts']}
    assert set(by_script) == {INIT, POSTLOGIN_SAMPLE, PRESESSION, POSTSESSION}
    assert by_script[PRESESSION]['failure_aborts_login'] is True
    assert by_script[PRESESSION]['selector'] == 'default'
    assert by_script[POSTSESSION]['failure_aborts_login'] is False
    # The package's sample runs only for an XDMCP host literally named Default.sample.
    assert by_script[POSTLOGIN_SAMPLE]['selector'] == 'remote_host'
    assert by_script[POSTLOGIN_SAMPLE]['runs_for'] == 'remote_xdmcp_display_from_this_host'
    for entry in by_script.values():
        assert entry['file_provenance'] == 'unverifiable'
        assert entry['file_basis'] == 'package_db_digest_match'
    assert origins['daemon_config'] == {'path': CUSTOM_CONF, 'file_provenance': 'unverifiable',
                                        'file_basis': 'package_db_digest_match'}
    # Unauthenticated digest matches still need review; nothing here is verified_default.
    assert set(origins['review']) == {INIT, POSTLOGIN_SAMPLE, PRESESSION, POSTSESSION, CUSTOM_CONF}


def test_unowned_postlogin_default_is_custom_and_aborting():
    files = STOCK + [{'path': POSTLOGIN, 'sha256': CUSTOM_SHA, 'md5': CUSTOM_MD5}]
    provenance = gp.evaluate(files, SEARCH_CUSTOM, PACKAGES)
    assert provenance['complete'] is True
    record = by_path(provenance)[POSTLOGIN]
    assert (record['provenance'], record['basis']) == ('custom', 'no_owning_package')
    origins = gp.script_origins(scripts(extra_postlogin=CUSTOM_SHA), provenance)
    assert origins['complete'] is True
    entry = next(e for e in origins['scripts'] if e['path'] == POSTLOGIN)
    assert entry['file_provenance'] == 'custom' and entry['failure_aborts_login'] is True
    assert entry['phase'] == 'PostLogin' and entry['selector'] == 'default'
    assert POSTLOGIN in origins['review']


def test_edited_presession_default_is_modified():
    files = [dict(item) for item in STOCK]
    files[2] = {'path': PRESESSION, 'sha256': EDITED_SHA, 'md5': EDITED_MD5}
    provenance = gp.evaluate(files, SEARCH, PACKAGES)
    record = by_path(provenance)[PRESESSION]
    assert (record['provenance'], record['basis']) == ('modified', 'package_db_digest_differs')
    origins = gp.script_origins(scripts(presession_sha=EDITED_SHA), provenance)
    entry = next(e for e in origins['scripts'] if e['path'] == PRESESSION)
    assert entry['file_provenance'] == 'modified'
    assert PRESESSION in origins['review'] and origins['complete'] is True


def test_diverted_script_is_not_a_package_digest_match():
    record = by_path(gp.evaluate(STOCK, SEARCH_DIVERTED, PACKAGES))[PRESESSION]
    assert record['provenance'] != 'verified_default'
    assert record['basis'] != 'package_db_digest_match'


def test_selection_and_provenance_must_describe_the_same_bytes():
    provenance = gp.evaluate(STOCK, SEARCH, PACKAGES)
    origins = gp.script_origins(scripts(presession_sha=EDITED_SHA), provenance)
    entry = next(e for e in origins['scripts'] if e['path'] == PRESESSION)
    assert (entry['file_provenance'], entry['file_basis']) == ('unknown', 'observation_digest_mismatch')
    assert origins['complete'] is False
    assert any(gap['code'] == 'script_file_unclassified' for gap in origins['gaps'])


def test_script_without_record_is_unknown_and_incomplete():
    provenance = gp.evaluate(STOCK, SEARCH, PACKAGES)
    origins = gp.script_origins(scripts(extra_postlogin=CUSTOM_SHA), provenance)
    entry = next(e for e in origins['scripts'] if e['path'] == POSTLOGIN)
    assert (entry['file_provenance'], entry['file_basis']) == ('unknown', 'no_provenance_record')
    assert POSTLOGIN in origins['review'] and origins['complete'] is False


def test_upstream_confdir_is_outside_contract_scope():
    evaluation = scripts(confdir='/etc/gdm')
    assert evaluation['complete'] is True
    origins = gp.script_origins(evaluation, gp.evaluate(STOCK, SEARCH, PACKAGES))
    assert origins['complete'] is False and origins['confdir'] == '/etc/gdm'
    assert any(gap['code'] == 'confdir_outside_contract_scope' for gap in origins['gaps'])
    assert {e['file_basis'] for e in origins['scripts']} == {'outside_contract_scope'}


def test_incomplete_script_evaluation_is_never_complete():
    evaluation = scripts()
    evaluation['complete'] = False
    assert gp.script_origins(evaluation, gp.evaluate(STOCK, SEARCH, PACKAGES))['complete'] is False


def test_incomplete_provenance_is_never_complete():
    provenance = gp.evaluate(STOCK, SEARCH, PACKAGES)
    provenance['complete'] = False
    assert gp.script_origins(scripts(), provenance)['complete'] is False


def test_missing_custom_conf_is_reported_not_observed():
    files = [item for item in STOCK if item['path'] != CUSTOM_CONF]
    search = {'stdout': ''.join(f'gdm3: {item["path"]}\n' for item in files), 'stderr': '', 'returncode': 0}
    origins = gp.script_origins(scripts(), gp.evaluate(files, search, PACKAGES))
    assert origins['daemon_config'] == {'path': CUSTOM_CONF, 'file_provenance': 'not_observed', 'file_basis': None}
    assert origins['complete'] is True


@pytest.mark.parametrize('path', [
    '/etc/gdm3/Prime/Default', '/etc/gdm3/PrimeOff/Default', '/etc/gdm3/Xsession', '/etc/pam.d/gdm-password',
    '/etc/gdm/PreSession/Default', '/etc/gdm3/PreSession/a/b', '/etc/gdm3/PreSession/..', '/etc/gdm3/PreSession/',
    '/etc/gdm3/PreSession/x\nmalicious', '/etc/gdm3/PreSession/x\x00', 'etc/gdm3/PreSession/Default',
    '/etc/gdm3/presession/Default', '/etc/gdm3/custom.conf.bak', None, 7, '/etc/gdm3/PreSession/' + 'a' * 256,
])
def test_refuses_paths_outside_the_contract(path):
    assert gp.gdm_path(path) is False
    result = gp.evaluate([{'path': path, 'sha256': CUSTOM_SHA, 'md5': CUSTOM_MD5}], SEARCH, PACKAGES)
    assert result['records'] == [] and result['complete'] is False


@pytest.mark.parametrize('path', [
    '/etc/gdm3/custom.conf', '/etc/gdm3/Init', '/etc/gdm3/PostLogin/Default', '/etc/gdm3/PostSession/:0',
    '/etc/gdm3/PreSession/host.example',
])
def test_accepts_contract_paths(path):
    assert gp.gdm_path(path) is True


def test_phase_path_itself_is_described_as_phase_path():
    files = [{'path': '/etc/gdm3/PreSession', 'sha256': CUSTOM_SHA, 'md5': CUSTOM_MD5}]
    search = {'stdout': '', 'stderr': 'dpkg-query: no path found matching pattern /etc/gdm3/PreSession\n',
              'returncode': 1}
    record = gp.evaluate(files, search, None)['records'][0]
    assert record['gdm_file'] == 'phase_path' and record['provenance'] == 'custom'


@pytest.mark.parametrize('scripts_input', [
    None, [], {}, {'contract_version': 99, 'phases': [], 'confdir': '/etc/gdm3'},
    {'contract_version': gdm_scripts.CONTRACT_VERSION, 'phases': None, 'confdir': '/etc/gdm3'},
    {'contract_version': gdm_scripts.CONTRACT_VERSION, 'phases': [], 'confdir': None},
])
def test_malformed_script_evaluation_fails_closed(scripts_input):
    origins = gp.script_origins(scripts_input, gp.evaluate(STOCK, SEARCH, PACKAGES))
    assert origins['complete'] is False and origins['scripts'] == []
    assert origins['gaps'][0]['code'] == 'malformed_scripts'


def test_malformed_phase_or_script_entries_fail_closed():
    provenance = gp.evaluate(STOCK, SEARCH, PACKAGES)
    for mutate in (
        lambda e: e['phases'].__setitem__(0, 'Init'),
        lambda e: e['phases'][0].__setitem__('phase', 'Prime'),
        lambda e: e['phases'][1].__setitem__('scripts', None),
        lambda e: e['phases'][2]['scripts'][0].__setitem__('path', 'relative'),
        lambda e: e['phases'][2]['scripts'].__setitem__(0, None),
    ):
        evaluation = copy.deepcopy(scripts())
        mutate(evaluation)
        origins = gp.script_origins(evaluation, provenance)
        assert origins['complete'] is False
        assert any(gap['code'] == 'malformed_scripts' for gap in origins['gaps'])


@pytest.mark.parametrize('provenance', [None, {}, {'schema': 'other', 'records': []},
                                        {'schema': gp.SCHEMA, 'records': None}])
def test_malformed_provenance_fails_closed(provenance):
    origins = gp.script_origins(scripts(), provenance)
    assert origins['complete'] is False
    assert any(gap['code'] == 'malformed_provenance' for gap in origins['gaps'])
    assert {e['file_provenance'] for e in origins['scripts']} == {'unknown'}


def _phases_without_scripts():
    evaluation = copy.deepcopy(scripts())
    for phase in evaluation['phases']:
        phase['scripts'] = []
    return evaluation


@pytest.mark.parametrize('phases', [
    [],
    ['Init', 'PostLogin', 'PreSession'],
    ['Init', 'PostLogin', 'PreSession', 'PostSession', 'PostSession'],
    ['Init', 'PostLogin', 'PreSession', 'PreSession'],
    ['Init', 'PostLogin', 'PreSession', 'Prime'],
    ['Init', 'PostLogin', 'PreSession', 'PostSession', 'Prime'],
])
def test_phase_set_must_be_exactly_the_four_login_phases(phases):
    """#2313: a missing, duplicated or unrecognised phase is a malformed evaluation, even with no scripts."""
    template = {phase['phase']: phase for phase in _phases_without_scripts()['phases']}
    evaluation = {'contract_version': gdm_scripts.CONTRACT_VERSION, 'confdir': '/etc/gdm3', 'complete': True,
                  'phases': [dict(template.get(name, template['Init']), phase=name) for name in phases]}
    origins = gp.script_origins(evaluation, {'schema': gp.SCHEMA, 'contract_version': gp.CONTRACT_VERSION,
                                             'records': [], 'complete': True})
    assert origins['complete'] is False and origins['scripts'] == []
    assert [gap['code'] for gap in origins['gaps']] == ['malformed_scripts']


def test_reported_empty_phases_reproduction_is_not_complete():
    """#2313's exact reproduction."""
    origins = gp.script_origins({'contract_version': 1, 'confdir': '/etc/gdm3', 'phases': [], 'complete': True},
                                {'schema': gp.SCHEMA, 'records': [], 'complete': True})
    assert origins['complete'] is False and origins['gaps']


def test_four_phases_without_scripts_remain_complete():
    """A valid evaluation in which no phase has a script needs no provenance and stays complete."""
    evaluation = _phases_without_scripts()
    assert evaluation['complete'] is True
    origins = gp.script_origins(evaluation, {'schema': gp.SCHEMA, 'contract_version': gp.CONTRACT_VERSION,
                                             'records': [], 'complete': True})
    assert origins['complete'] is True and origins['gaps'] == [] and origins['scripts'] == []
    assert origins['daemon_config']['file_provenance'] == 'not_observed'
    assert origins['authorizes_response'] is False
    shuffled = copy.deepcopy(evaluation)
    shuffled['phases'].reverse()
    assert gp.script_origins(shuffled, {'schema': gp.SCHEMA, 'contract_version': gp.CONTRACT_VERSION,
                                        'records': [], 'complete': True})['complete'] is True


@pytest.mark.parametrize('mutate', [
    lambda records: records.append(None),
    lambda records: records.append('record'),
    lambda records: records.append({}),
    lambda records: records[0].pop('path'),
    lambda records: records[0].__setitem__('path', 7),
    lambda records: records[0].__setitem__('path', '/etc/passwd'),
    lambda records: records[0].pop('provenance'),
    lambda records: records[0].pop('observed_sha256'),
    lambda records: records[0].__setitem__('observed_sha256', None),
])
def test_malformed_provenance_records_fail_closed(mutate):
    """#2313: a malformed record is never dropped silently; every record is discarded."""
    provenance = gp.evaluate(STOCK, SEARCH, PACKAGES)
    assert provenance['complete'] is True
    mutate(provenance['records'])
    origins = gp.script_origins(scripts(), provenance)
    assert origins['complete'] is False
    assert any(gap['code'] == 'malformed_provenance' for gap in origins['gaps'])
    assert {e['file_provenance'] for e in origins['scripts']} == {'unknown'}
    assert origins['daemon_config']['file_provenance'] == 'not_observed' and origins['review'] == [
        e['path'] for e in origins['scripts']]


@pytest.mark.parametrize('records', [[None], ['x'], [{}]])
def test_reported_malformed_record_reproduction_is_not_complete(records):
    """#2313: ``records: [None]`` with no scripts to join must not be complete either."""
    origins = gp.script_origins(_phases_without_scripts(),
                                {'schema': gp.SCHEMA, 'contract_version': gp.CONTRACT_VERSION,
                                 'records': records, 'complete': True})
    assert origins['complete'] is False
    assert [gap['code'] for gap in origins['gaps']] == ['malformed_provenance']


def test_provenance_contract_version_must_match():
    provenance = gp.evaluate(STOCK, SEARCH, PACKAGES)
    provenance['contract_version'] = gp.CONTRACT_VERSION + 1
    origins = gp.script_origins(scripts(), provenance)
    assert origins['complete'] is False
    assert {e['file_provenance'] for e in origins['scripts']} == {'unknown'}


def test_duplicate_provenance_records_fail_closed():
    provenance = gp.evaluate(STOCK, SEARCH, PACKAGES)
    provenance['records'].append(copy.deepcopy(provenance['records'][0]))
    origins = gp.script_origins(scripts(), provenance)
    assert origins['complete'] is False
    assert {e['file_provenance'] for e in origins['scripts']} == {'unknown'}


def test_forged_record_class_is_not_trusted():
    provenance = gp.evaluate(STOCK, SEARCH, PACKAGES)
    for record in provenance['records']:
        record['provenance'] = 'trusted'
    origins = gp.script_origins(scripts(), provenance)
    assert {e['file_basis'] for e in origins['scripts']} == {'no_provenance_record'}
    assert origins['daemon_config']['file_provenance'] == 'not_observed'
    assert origins['complete'] is False


def test_package_records_must_match_owners():
    wrong = {'stdout': PACKAGES['stdout'].replace('gdm3\t', 'gdm\t', 1), 'returncode': 0}
    result = gp.evaluate(STOCK, SEARCH, wrong)
    assert result['complete'] is False
    assert {record['provenance'] for record in result['records']} == {'unknown'}


def test_inputs_are_not_mutated():
    files, evaluation = copy.deepcopy(STOCK), scripts()
    snapshot = copy.deepcopy(evaluation)
    provenance = gp.evaluate(files, SEARCH, PACKAGES)
    provenance_snapshot = copy.deepcopy(provenance)
    gp.script_origins(evaluation, provenance)
    assert files == STOCK and evaluation == snapshot and provenance == provenance_snapshot


def test_daemon_config_is_never_reported_as_a_script_origin():
    evaluation = scripts()
    evaluation['phases'][2]['scripts'][0]['path'] = CUSTOM_CONF
    evaluation['phases'][2]['scripts'][0]['sha256'] = SHA[CUSTOM_CONF]
    origins = gp.script_origins(evaluation, gp.evaluate(STOCK, SEARCH, PACKAGES))
    entry = next(e for e in origins['scripts'] if e['path'] == CUSTOM_CONF)
    assert (entry['file_provenance'], entry['file_basis']) == ('unknown', 'outside_contract_scope')
    assert origins['complete'] is False


def test_init_origin_reports_legacy_xorg_only_applicability():
    """#2316: GDM 46.2 runs Init only for legacy Xorg displays, never for XDMCP or remote-login ones."""
    origins = gp.script_origins(scripts(), gp.evaluate(STOCK, SEARCH, PACKAGES))
    by_script = {entry['path']: entry for entry in origins['scripts']}
    assert by_script[INIT]['phase'] == 'Init'
    assert by_script[INIT]['applies_to'] == 'legacy_xorg_displays'
    assert 'xdmcp' not in by_script[INIT]['applies_to']
    for path in (POSTLOGIN_SAMPLE, PRESESSION, POSTSESSION):
        assert by_script[path]['applies_to'] == 'user_sessions'
