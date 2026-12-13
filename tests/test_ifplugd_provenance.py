"""Package provenance of ifplugd's root action programs (#1377 increment 9).

The dpkg-query output, exit statuses and digests below were captured natively on Ubuntu 24.04
(dpkg 1.22.6) with ifplugd 0.28-19.7 installed from noble/universe (service start blocked by
``policy-rc.d``). The custom case added an executable ``/etc/ifplugd/action.d/zz-custom`` containing
``#!/bin/sh\\necho hi\\n``. The modified case appended ``# edit`` to ``action.d/ifupdown``. The diversion
case ran ``dpkg-divert --local --rename --add /etc/ifplugd/ifplugd.action``.
"""
import copy
import hashlib

import pytest

from app import dpkg_provenance, ifplugd_actions, ifplugd_provenance as ip

ACTION = '/etc/ifplugd/ifplugd.action'
IFUPDOWN = '/etc/ifplugd/action.d/ifupdown'
CUSTOM = '/etc/ifplugd/action.d/zz-custom'
DEFAULTS = '/etc/default/ifplugd'
CONF = '/etc/ifplugd/ifplugd.conf'
INIT = '/etc/init.d/ifplugd'

ACTION_SHA = '8a8c53c4b7daeaa6f386d073d57572bcc24c8064c593c32dfad2832f0f1d26a4'
IFUPDOWN_SHA = 'b17df7e987213cbe9af555e4db35d9746812be119e83b7a70fbdca07fa37a8cf'
CUSTOM_SHA = '299001868fb8c02fd431c336c6d058f5558c5dff5b5af5e6fe04b870a6a9cbba'
EDITED_IFUPDOWN_SHA = '0334fb01055c8083f4e94c30897de4b1701093ca77c87ac95933f123efc3906a'

STOCK = [
    {'path': ACTION, 'sha256': ACTION_SHA, 'md5': '1898254209035f7a9c36829d315e91fc'},
    {'path': IFUPDOWN, 'sha256': IFUPDOWN_SHA, 'md5': '7fea8ced4dffc16470aea54de42ae0de'},
    {'path': DEFAULTS, 'sha256': '57e088233b3d23ae971f360ca3532bb009cd0fd16de0900e1e3018e8b7d611b0', 'md5': 'c74738c1ec3fe74eff663fbc003e3f2a'},
    {'path': CONF, 'sha256': '9414ff7cc9b876c48ba18149348eecbaa72de6873c2d80685fd672932d4b11dc', 'md5': '03eac1dcdb4254be0c96c29295fcbacb'},
    {'path': INIT, 'sha256': '989d13b70f1b6d37e08b0cd25db5d44512597d7cdb302f26fb3b65972918e323', 'md5': 'b7ca12521dfa63e8da61bee98a086d22'},
]
CUSTOM_FILE = {'path': CUSTOM, 'sha256': CUSTOM_SHA, 'md5': '46bbbe8aa98cc0714426e948474eaaf4'}
EDITED_IFUPDOWN = {'path': IFUPDOWN, 'sha256': EDITED_IFUPDOWN_SHA, 'md5': '9b1fa19c7ea55cf8abe1602bdae3c5ab'}

OWNED = 'ifplugd: /etc/ifplugd/ifplugd.action\nifplugd: /etc/ifplugd/action.d/ifupdown\nifplugd: /etc/init.d/ifplugd\n'
UNOWNED = ('dpkg-query: no path found matching pattern /etc/default/ifplugd\n'
           'dpkg-query: no path found matching pattern /etc/ifplugd/ifplugd.conf\n')
SEARCH = {'stdout': OWNED, 'stderr': UNOWNED, 'returncode': 1}
SEARCH_CUSTOM = {'stdout': OWNED,
                 'stderr': 'dpkg-query: no path found matching pattern /etc/ifplugd/action.d/zz-custom\n' + UNOWNED,
                 'returncode': 1}
SEARCH_DIVERTED = {'stdout': ('local diversion from: /etc/ifplugd/ifplugd.action\n'
                              'local diversion to: /etc/ifplugd/ifplugd.action.distrib\n' + OWNED),
                   'stderr': UNOWNED, 'returncode': 1}
PACKAGES = {'stdout': ('ifplugd\t0.28-19.7\n'
                       ' /etc/apm/scripts.d/ifplugd 31657debc0bd3fabe459a6ac9d9091ab\n'
                       ' /etc/ifplugd/action.d/ifupdown 7fea8ced4dffc16470aea54de42ae0de\n'
                       ' /etc/ifplugd/ifplugd.action 1898254209035f7a9c36829d315e91fc\n'
                       ' /etc/init.d/ifplugd b7ca12521dfa63e8da61bee98a086d22\n'
                       ' /etc/pm/sleep.d/74ifplugd 31657debc0bd3fabe459a6ac9d9091ab\n'),
            'returncode': 0}


def by_path(result):
    return {record['path']: record for record in result['records']}


def resolve(entries=None, args='-q -f -u0 -d10 -w -I', run_sha=ACTION_SHA, extra_targets=None):
    if entries is None:
        entries = [{'name': 'ifupdown', 'kind': 'regular', 'executable': True, 'sha256': IFUPDOWN_SHA}]
    targets = {ACTION: {'state': 'present', 'kind': 'regular', 'executable': True, 'sha256': run_sha}}
    targets.update(extra_targets or {})
    return ifplugd_actions.resolve({'interface': 'eth0', 'args': {'state': 'known', 'value': args},
                                    'run_targets': targets,
                                    'action_d': {'state': 'listed', 'complete': True, 'entries': entries}})


def test_templates_are_the_postinst_output():
    assert ip.TEMPLATE_SHA256[CONF] == STOCK[3]['sha256']
    assert ip.TEMPLATE_SHA256[DEFAULTS] == STOCK[2]['sha256']
    assert hashlib.md5(ip.DEFAULTS_TEMPLATE.encode()).hexdigest() == STOCK[2]['md5']
    assert ip.ACTION == ifplugd_actions.DEFAULT_RUN and ip.ACTION_D == ifplugd_actions.ACTION_D


def test_stock_install_classifies_package_files_and_postinst_templates():
    result = ip.evaluate(STOCK, SEARCH, PACKAGES)
    assert result['complete'] is True
    assert result['safety'] == 'not_assessed' and result['authorizes_response'] is False
    records = by_path(result)
    for path in (ACTION, IFUPDOWN, INIT):
        assert records[path]['provenance'] == 'unverifiable'
        assert records[path]['basis'] == 'package_db_digest_match'
    for path in (DEFAULTS, CONF):
        assert records[path]['provenance'] == 'unverifiable'
        assert records[path]['basis'] == 'maintainer_script_template'
        assert records[path]['generated_by'] == {'package': 'ifplugd', 'script': 'postinst', 'versions': ['0.28-19.7']}
        assert 'maintainer_script_template' in [gap['code'] for gap in records[path]['gaps']]
    assert {path: record['ifplugd_file'] for path, record in records.items()} == {
        ACTION: 'action_program', IFUPDOWN: 'action_d_entry', DEFAULTS: 'service_defaults',
        CONF: 'deprecated_config', INIT: 'init_script'}
    assert all(record['provenance'] != 'verified_default' for record in result['records'])


def test_custom_hook_and_edited_conffile():
    files = [STOCK[0], EDITED_IFUPDOWN, CUSTOM_FILE] + STOCK[2:]
    result = ip.evaluate(files, SEARCH_CUSTOM, PACKAGES)
    records = by_path(result)
    assert result['complete'] is True
    assert records[CUSTOM]['provenance'] == 'custom'
    assert records[CUSTOM]['basis'] == 'no_owning_package'
    assert records[IFUPDOWN]['provenance'] == 'modified'
    assert records[IFUPDOWN]['basis'] == 'package_db_digest_differs'
    # A custom action.d entry is never treated as a postinst template.
    assert 'generated_by' not in records[CUSTOM]


def test_reconfigured_defaults_stay_custom_with_disclosure():
    text = ip.DEFAULTS_TEMPLATE.replace('INTERFACES=""\n', 'INTERFACES="eth0"\n', 1)
    edited = {'path': DEFAULTS, 'sha256': hashlib.sha256(text.encode()).hexdigest(),
              'md5': hashlib.md5(text.encode()).hexdigest()}
    result = ip.evaluate([STOCK[0], edited], {'stdout': 'ifplugd: /etc/ifplugd/ifplugd.action\n',
                                             'stderr': 'dpkg-query: no path found matching pattern /etc/default/ifplugd\n',
                                             'returncode': 1}, PACKAGES)
    record = by_path(result)[DEFAULTS]
    assert record['provenance'] == 'custom' and record['basis'] == 'no_owning_package'
    assert 'maintainer_script_path' in [gap['code'] for gap in record['gaps']]
    assert 'generated_by' not in record


def test_template_bytes_at_another_path_are_not_a_template():
    swapped = [{'path': CONF, 'sha256': STOCK[2]['sha256'], 'md5': STOCK[2]['md5']},
               {'path': DEFAULTS, 'sha256': STOCK[3]['sha256'], 'md5': STOCK[3]['md5']}]
    result = ip.evaluate(swapped, {'stdout': '', 'stderr': UNOWNED, 'returncode': 1}, None)
    for record in result['records']:
        assert record['provenance'] == 'custom'
        assert record['basis'] == 'no_owning_package'


def test_template_never_applies_to_owned_diverted_or_incomplete_evidence():
    # Package-owned (a hypothetical future package shipping the file) uses the dpkg digest instead.
    owned = ip.evaluate([STOCK[3]], {'stdout': 'ifplugd: /etc/ifplugd/ifplugd.conf\n', 'stderr': '', 'returncode': 0},
                        {'stdout': 'ifplugd\t0.28-19.7\n', 'returncode': 0})
    assert by_path(owned)[CONF]['basis'] != 'maintainer_script_template'
    # An incomplete search (wrong exit status) stays unknown.
    incomplete = ip.evaluate([STOCK[2]], {'stdout': '', 'stderr': UNOWNED.splitlines(True)[0], 'returncode': 0}, None)
    assert by_path(incomplete)[DEFAULTS]['provenance'] == 'unknown'
    assert incomplete['complete'] is False
    boolean = ip.evaluate([STOCK[2]], {'stdout': '', 'stderr': UNOWNED.splitlines(True)[0], 'returncode': True}, None)
    assert by_path(boolean)[DEFAULTS]['provenance'] == 'unknown'


def test_diverted_action_is_unknown():
    result = ip.evaluate(STOCK, SEARCH_DIVERTED, PACKAGES)
    records = by_path(result)
    assert records[ACTION]['provenance'] == 'unknown'
    assert 'diverted' in [gap['code'] for gap in records[ACTION]['gaps']]
    assert records[IFUPDOWN]['provenance'] == 'unverifiable'
    assert result['complete'] is False


@pytest.mark.parametrize('path', [
    '/etc/ifplugd/action.d', '/etc/ifplugd/action.d/', '/etc/ifplugd/action.d/a/b', '/etc/ifplugd/action.d/..',
    '/etc/ifplugd/action.d/.', '/etc/ifplugd/other', '/etc/default/ifplugd.dpkg-old', '/lib/udev/another.agent',
    '/etc/ifplugd/action.d/x\ny', '/etc/ifplugd/action.d/x\x00', 'etc/ifplugd/ifplugd.action', None, 7,
    '/etc/ifplugd/action.d/' + 'a' * 256,
])
def test_refuses_paths_outside_the_contract(path):
    assert ip.ifplugd_path(path) is False
    result = ip.evaluate([{'path': path, 'sha256': ACTION_SHA, 'md5': '1898254209035f7a9c36829d315e91fc'}],
                         SEARCH, PACKAGES)
    assert result['records'] == [] and result['complete'] is False
    assert result['gaps'][0]['code'] == 'malformed_files'


def test_accepts_contract_paths():
    for path in (ACTION, IFUPDOWN, CUSTOM, DEFAULTS, CONF, INIT, ip.UDEV, '/etc/ifplugd/action.d/.hidden',
                 '/etc/ifplugd/action.d/x.dpkg-old'):
        assert ip.ifplugd_path(path) is True


def test_file_bound_and_duplicates():
    many = [{'path': f'/etc/ifplugd/action.d/h{index}', 'sha256': CUSTOM_SHA, 'md5': CUSTOM_FILE['md5']}
            for index in range(ip.MAX_FILES + 1)]
    assert ip.evaluate(many, SEARCH, PACKAGES)['gaps'][0]['code'] == 'malformed_files'
    assert ip.evaluate([STOCK[0], STOCK[0]], SEARCH, PACKAGES)['gaps'][0]['code'] == 'malformed_files'
    assert ip.evaluate([], SEARCH, PACKAGES)['gaps'][0]['code'] == 'malformed_files'


def test_program_origins_for_stock_install():
    provenance = ip.evaluate(STOCK, SEARCH, PACKAGES)
    origins = ip.program_origins(resolve(), provenance)
    assert origins['complete'] is True
    assert origins['interface'] == 'eth0'
    assert origins['programs'] == [
        {'path': ACTION, 'role': 'action_program', 'events': ['up', 'down'],
         'file_provenance': 'unverifiable', 'file_basis': 'package_db_digest_match'},
        {'path': IFUPDOWN, 'role': 'action_d_program', 'events': ['up', 'down'],
         'file_provenance': 'unverifiable', 'file_basis': 'package_db_digest_match'},
    ]
    assert origins['service_defaults'] == {'path': DEFAULTS, 'file_provenance': 'unverifiable',
                                           'file_basis': 'maintainer_script_template'}
    # Unverifiable bytes are never shown to match an authenticated artifact, so they stay reviewable.
    assert origins['review'] == [ACTION, IFUPDOWN, DEFAULTS]
    assert origins['safety'] == 'not_assessed' and origins['authorizes_response'] is False


def test_program_origins_lists_custom_hook_and_skipped_entries_are_not_programs():
    entries = [{'name': 'ifupdown', 'kind': 'regular', 'executable': True, 'sha256': IFUPDOWN_SHA},
               {'name': 'zz-custom', 'kind': 'regular', 'executable': True, 'sha256': CUSTOM_SHA},
               {'name': 'off', 'kind': 'regular', 'executable': False, 'sha256': CUSTOM_SHA},
               {'name': 'x.dpkg-old', 'kind': 'regular', 'executable': True, 'sha256': CUSTOM_SHA}]
    provenance = ip.evaluate(STOCK + [CUSTOM_FILE], SEARCH_CUSTOM, PACKAGES)
    origins = ip.program_origins(resolve(entries), provenance)
    by = {item['path']: item for item in origins['programs']}
    assert set(by) == {ACTION, IFUPDOWN, CUSTOM}
    assert by[CUSTOM]['file_provenance'] == 'custom' and by[CUSTOM]['events'] == ['up', 'down']
    assert CUSTOM in origins['review']
    assert origins['complete'] is True


def test_program_without_a_record_is_unclassified():
    entries = [{'name': 'ifupdown', 'kind': 'regular', 'executable': True, 'sha256': IFUPDOWN_SHA},
               {'name': 'zz-custom', 'kind': 'regular', 'executable': True, 'sha256': CUSTOM_SHA}]
    origins = ip.program_origins(resolve(entries), ip.evaluate(STOCK, SEARCH, PACKAGES))
    by = {item['path']: item for item in origins['programs']}
    assert by[CUSTOM] == {'path': CUSTOM, 'role': 'action_d_program', 'events': ['up', 'down'],
                          'file_provenance': 'unknown', 'file_basis': 'no_provenance_record'}
    assert CUSTOM in origins['review']
    assert origins['complete'] is False
    assert 'program_file_unclassified' in [gap['code'] for gap in origins['gaps']]


def test_run_target_outside_etc_ifplugd_is_outside_scope():
    other = '/usr/local/sbin/link-hook'
    resolution = resolve(args=f'-q -r {other}', extra_targets={
        other: {'state': 'present', 'kind': 'regular', 'executable': True, 'sha256': CUSTOM_SHA}})
    origins = ip.program_origins(resolution, ip.evaluate(STOCK, SEARCH, PACKAGES))
    assert origins['programs'] == [{'path': other, 'role': 'action_program', 'events': ['up', 'down'],
                                    'file_provenance': 'unknown', 'file_basis': 'outside_contract_scope'}]
    assert other in origins['review']
    assert origins['complete'] is False


def test_custom_run_target_inside_scope_is_still_classified():
    # The stock path with edited bytes: resolve() reports a custom program, provenance says modified.
    edited = {'path': ACTION, 'sha256': CUSTOM_SHA, 'md5': CUSTOM_FILE['md5']}
    provenance = ip.evaluate([edited] + STOCK[1:], SEARCH, PACKAGES)
    origins = ip.program_origins(resolve(run_sha=CUSTOM_SHA), provenance)
    assert origins['programs'] == [{'path': ACTION, 'role': 'action_program', 'events': ['up', 'down'],
                                    'file_provenance': 'modified', 'file_basis': 'package_db_digest_differs'}]
    # The resolution itself has a run_target_not_modelled gap, so the join is not complete.
    assert origins['complete'] is False


def test_daemon_that_never_starts_has_no_programs():
    origins = ip.program_origins(resolve(args='-k'), ip.evaluate(STOCK, SEARCH, PACKAGES))
    assert origins['programs'] == []
    assert origins['complete'] is True


def test_defaults_not_observed():
    provenance = ip.evaluate([STOCK[0], STOCK[1]], {'stdout': OWNED.split('ifplugd: /etc/init.d')[0], 'stderr': '',
                                                    'returncode': 0},
                             {'stdout': PACKAGES['stdout'], 'returncode': 0})
    origins = ip.program_origins(resolve(), provenance)
    assert origins['service_defaults'] == {'path': DEFAULTS, 'file_provenance': 'not_observed', 'file_basis': None}
    assert origins['complete'] is True


@pytest.mark.parametrize('resolution', [None, {}, {'contract_version': 99, 'events': {}},
                                        {'contract_version': 1, 'events': []}])
def test_malformed_resolution_fails_closed(resolution):
    origins = ip.program_origins(resolution, ip.evaluate(STOCK, SEARCH, PACKAGES))
    assert origins['complete'] is False and origins['programs'] == []
    assert origins['gaps'][0]['code'] == 'malformed_resolution'


@pytest.mark.parametrize('mutate', [
    lambda r: r['events']['up'].__setitem__('argv', []),
    lambda r: r['events']['up'].__setitem__('argv', ['relative']),
    lambda r: r['events']['up']['run_parts'].__setitem__('programs', None),
    lambda r: r['events']['up']['run_parts']['programs'].append({'path': 3}),
    lambda r: r['events'].__setitem__('down', 'x'),
])
def test_malformed_events_fail_closed(mutate):
    resolution = copy.deepcopy(resolve())
    mutate(resolution)
    origins = ip.program_origins(resolution, ip.evaluate(STOCK, SEARCH, PACKAGES))
    assert origins['complete'] is False
    assert [gap['code'] for gap in origins['gaps']] == ['malformed_resolution']


@pytest.mark.parametrize('provenance', [None, {}, {'schema': 'other', 'records': []},
                                        {'schema': ip.SCHEMA, 'records': 'x'}])
def test_missing_provenance_fails_closed(provenance):
    origins = ip.program_origins(resolve(), provenance)
    assert origins['complete'] is False
    codes = [gap['code'] for gap in origins['gaps']]
    assert codes[0] == 'malformed_provenance' and 'program_file_unclassified' in codes
    assert all(item['file_provenance'] == 'unknown' for item in origins['programs'])


def test_incomplete_provenance_is_not_complete():
    provenance = ip.evaluate(STOCK, SEARCH, PACKAGES)
    provenance['complete'] = False
    assert ip.program_origins(resolve(), provenance)['complete'] is False


def test_shares_dpkg_reducers():
    assert ip.dpkg_provenance is dpkg_provenance
