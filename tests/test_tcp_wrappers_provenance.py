"""Package provenance of the TCP wrappers access tables (#1390 increment 5).

The dpkg-query output, exit statuses and digests below were captured natively on Ubuntu 24.04
(dpkg 1.22.6) after ``apt-get install tcpd`` (tcpd and libwrap0 7.6.q-33). Neither table is owned by
any package; libwrap0's postinst wrote both from the here-documents reproduced in ``ALLOW_TEMPLATE``
and ``DENY_TEMPLATE``. The custom case appended ``sshd: ALL : spawn /usr/bin/logger -t wrap %h`` to
hosts.allow. The diversion case ran ``dpkg-divert --local --rename --add /etc/hosts.deny``.
"""
import copy
import hashlib

from app import tcp_wrappers, tcp_wrappers_provenance as tp

ALLOW = '/etc/hosts.allow'
DENY = '/etc/hosts.deny'

ALLOW_TEMPLATE = (
    '# /etc/hosts.allow: list of hosts that are allowed to access the system.\n'
    '#                   See the manual pages hosts_access(5) and hosts_options(5).\n'
    '#\n'
    '# Example:    ALL: LOCAL @some_netgroup\n'
    '#             ALL: .foobar.edu EXCEPT terminalserver.foobar.edu\n'
    '#\n'
    '# If you\'re going to protect the portmapper use the name "rpcbind" for the\n'
    '# daemon name. See rpcbind(8) and rpc.mountd(8) for further information.\n'
    '#\n'
    '\n')
DENY_TEMPLATE = (
    '# /etc/hosts.deny: list of hosts that are _not_ allowed to access the system.\n'
    '#                  See the manual pages hosts_access(5) and hosts_options(5).\n'
    '#\n'
    '# Example:    ALL: some.host.name, .some.domain\n'
    '#             ALL EXCEPT in.fingerd: other.host.name, .other.domain\n'
    '#\n'
    '# If you\'re going to protect the portmapper use the name "rpcbind" for the\n'
    '# daemon name. See rpcbind(8) and rpc.mountd(8) for further information.\n'
    '#\n'
    '# The PARANOID wildcard matches any host whose name does not match its\n'
    '# address.\n'
    '#\n'
    '# You may wish to enable this to ensure any programs that don\'t\n'
    '# validate looked up hostnames still leave understandable logs. In past\n'
    '# versions of Debian this has been the default.\n'
    '# ALL: PARANOID\n'
    '\n')
CUSTOM_ALLOW = ALLOW_TEMPLATE + 'sshd: ALL : spawn /usr/bin/logger -t wrap %h\n'

STOCK = [
    {'path': ALLOW, 'sha256': '9eadbcd7ec16f4e5961ad2035c0228de7c22b2ba0f6761df63b1b3d9bad9d0a7', 'md5': 'd0cfb796d371b0182cd39d589b1c1ce3'},
    {'path': DENY, 'sha256': '1d0a326106184ef6c389d685e061ba7737de6f7f60c600ec66b19682c53c08d1', 'md5': '208d7a7756d6daa71111bb0296f4ce6a'},
]
CUSTOM = {'path': ALLOW, 'sha256': '55febcb567fcf01409454030813f9485307d651786d1a27187c3daec3b798318', 'md5': '6484925676ff33fabf9d1f8c94e6a27d'}

UNOWNED = {'stdout': '', 'stderr': ('dpkg-query: no path found matching pattern /etc/hosts.allow\n'
                                    'dpkg-query: no path found matching pattern /etc/hosts.deny\n'), 'returncode': 1}
ALLOW_ONLY = {'stdout': '', 'stderr': 'dpkg-query: no path found matching pattern /etc/hosts.allow\n', 'returncode': 1}
DIVERTED = {'stdout': 'local diversion from: /etc/hosts.deny\nlocal diversion to: /etc/hosts.deny.distrib\n',
            'stderr': 'dpkg-query: no path found matching pattern /etc/hosts.allow\n', 'returncode': 1}


def _by_path(result):
    return {record['path']: record for record in result['records']}


def _resolve(allow, deny=DENY_TEMPLATE):
    return tcp_wrappers.resolve({'hosts_allow': {'state': 'regular', 'text': allow},
                                 'hosts_deny': {'state': 'regular', 'text': deny}})


def test_template_digests_are_the_postinst_bytes():
    assert hashlib.sha256(ALLOW_TEMPLATE.encode()).hexdigest() == STOCK[0]['sha256']
    assert hashlib.md5(ALLOW_TEMPLATE.encode()).hexdigest() == STOCK[0]['md5']
    assert hashlib.sha256(DENY_TEMPLATE.encode()).hexdigest() == STOCK[1]['sha256']
    assert hashlib.sha256(CUSTOM_ALLOW.encode()).hexdigest() == CUSTOM['sha256']
    assert set(tp.POSTINST_TEMPLATES[ALLOW]) == {STOCK[0]['sha256']}
    assert set(tp.POSTINST_TEMPLATES[DENY]) == {STOCK[1]['sha256']}
    # The templates are comment-only, so they name no command.
    assert _resolve(ALLOW_TEMPLATE)['commands'] == []


def test_stock_unowned_tables_are_postinst_templates_not_custom():
    result = tp.evaluate(copy.deepcopy(STOCK), UNOWNED, None)
    assert result['complete'] is True and result['gaps'] == []
    assert result['safety'] == 'not_assessed' and result['authorizes_response'] is False
    records = _by_path(result)
    for path, table in ((ALLOW, 'hosts_allow'), (DENY, 'hosts_deny')):
        record = records[path]
        assert record['table'] == table
        assert record['provenance'] == 'unverifiable'
        assert record['basis'] == 'maintainer_script_template'
        assert record['verification'] == 'none'
        assert record['generated_by'] == {'package': 'libwrap0', 'script': 'postinst', 'versions': ['7.6.q-33']}
        assert [gap['code'] for gap in record['gaps']] == ['maintainer_script_template']
        assert record['safety'] == 'not_assessed'


def test_edited_unowned_table_is_custom():
    result = tp.evaluate([CUSTOM, STOCK[1]], UNOWNED, None)
    records = _by_path(result)
    assert records[ALLOW]['provenance'] == 'custom'
    assert records[ALLOW]['basis'] == 'no_owning_package'
    assert 'generated_by' not in records[ALLOW]
    assert records[DENY]['provenance'] == 'unverifiable'
    assert result['complete'] is True


def test_template_bytes_at_the_other_path_are_not_a_template():
    swapped = [{'path': ALLOW, 'sha256': STOCK[1]['sha256'], 'md5': STOCK[1]['md5']}]
    record = _by_path(tp.evaluate(swapped, ALLOW_ONLY, None))[ALLOW]
    assert record['provenance'] == 'custom'


def test_absent_table_is_simply_not_listed():
    result = tp.evaluate([STOCK[0]], ALLOW_ONLY, None)
    assert list(_by_path(result)) == [ALLOW]
    assert result['complete'] is True


def test_diverted_table_stays_unknown_even_with_template_bytes():
    result = tp.evaluate(copy.deepcopy(STOCK), DIVERTED, None)
    records = _by_path(result)
    assert records[ALLOW]['provenance'] == 'unverifiable'
    assert records[DENY]['provenance'] == 'unknown' and 'generated_by' not in records[DENY]
    assert result['complete'] is False


def test_incomplete_or_malformed_search_never_becomes_a_template():
    for search in ({'stdout': '', 'stderr': '', 'returncode': 1},
                   {'stdout': '', 'stderr': UNOWNED['stderr'], 'returncode': True},
                   {'stdout': 'surprise\n', 'stderr': UNOWNED['stderr'], 'returncode': 1},
                   None):
        result = tp.evaluate(copy.deepcopy(STOCK), search, None)
        assert result['complete'] is False
        for record in result['records']:
            assert record['provenance'] == 'unknown'
            assert 'generated_by' not in record


def test_package_owned_table_uses_dpkg_digests():
    search = {'stdout': 'tcpd: /etc/hosts.allow\n', 'stderr': '', 'returncode': 0}
    packages = {'stdout': 'tcpd\t7.6.q-34\n /etc/hosts.allow d0cfb796d371b0182cd39d589b1c1ce3\n', 'returncode': 0}
    record = _by_path(tp.evaluate([STOCK[0]], search, packages))[ALLOW]
    assert record['provenance'] == 'unverifiable'
    assert record['basis'] == 'package_db_digest_match'
    assert 'generated_by' not in record
    edited = _by_path(tp.evaluate([dict(CUSTOM)], search, packages))[ALLOW]
    assert edited['provenance'] == 'modified'


def test_other_paths_and_bad_files_are_refused():
    for files in ([{'path': '/etc/hosts', 'sha256': STOCK[0]['sha256'], 'md5': STOCK[0]['md5']}],
                  [{'path': '/etc/./hosts.allow', 'sha256': STOCK[0]['sha256'], 'md5': STOCK[0]['md5']}],
                  [STOCK[0], STOCK[0]],
                  [STOCK[0], STOCK[1], CUSTOM],
                  [{'path': ALLOW, 'sha256': STOCK[0]['sha256'].upper(), 'md5': STOCK[0]['md5']}],
                  [], None, 'x'):
        result = tp.evaluate(files, UNOWNED, None)
        assert result['records'] == [] and result['complete'] is False
        assert result['gaps'][0]['code'] == 'malformed_files'
    assert not tp.table_path(None) and not tp.table_path(ALLOW + '\n')


def test_command_origins_lists_reachable_commands_from_custom_tables():
    provenance = tp.evaluate([CUSTOM, STOCK[1]], UNOWNED, None)
    origins = tp.command_origins(_resolve(CUSTOM_ALLOW), provenance)
    assert origins['complete'] is True and origins['gaps'] == []
    assert origins['authorizes_response'] is False and origins['safety'] == 'not_assessed'
    assert origins['commands'] == [{
        'path': ALLOW, 'line': 11, 'option': 'spawn', 'command': '/usr/bin/logger -t wrap %h',
        'reachable': True, 'file_provenance': 'custom', 'file_basis': 'no_owning_package'}]
    assert origins['review'] == [{'path': ALLOW, 'line': 11, 'option': 'spawn'}]


def test_command_origins_skips_unreachable_commands_in_review():
    deny = DENY_TEMPLATE + 'ALL: ALL : spawn /bin/true\n'
    allow = ALLOW_TEMPLATE + 'ALL: ALL\n'
    deny_record = {'path': DENY, 'sha256': hashlib.sha256(deny.encode()).hexdigest(), 'md5': hashlib.md5(deny.encode()).hexdigest()}
    allow_record = {'path': ALLOW, 'sha256': hashlib.sha256(allow.encode()).hexdigest(), 'md5': hashlib.md5(allow.encode()).hexdigest()}
    provenance = tp.evaluate([allow_record, deny_record], UNOWNED, None)
    origins = tp.command_origins(_resolve(allow, deny), provenance)
    assert [item['reachable'] for item in origins['commands']] == [False]
    assert origins['commands'][0]['file_provenance'] == 'custom'
    assert origins['review'] == []


def test_command_origins_fails_closed_without_provenance():
    resolution = _resolve(CUSTOM_ALLOW)
    for provenance in (None, {'schema': 'other', 'records': []}, {'schema': tp.SCHEMA, 'records': [], 'complete': True}):
        origins = tp.command_origins(resolution, provenance)
        assert origins['complete'] is False
        assert origins['commands'][0]['file_provenance'] == 'unknown'
        assert origins['commands'][0]['file_basis'] == 'no_provenance_record'
        assert origins['review'] == [{'path': ALLOW, 'line': 11, 'option': 'spawn'}]
    incomplete = tp.evaluate([CUSTOM], {'stdout': '', 'stderr': '', 'returncode': 1}, None)
    origins = tp.command_origins(resolution, incomplete)
    assert origins['complete'] is False and origins['commands'][0]['file_provenance'] == 'unknown'


def test_command_origins_rejects_malformed_resolution():
    provenance = tp.evaluate([CUSTOM], ALLOW_ONLY, None)
    good = _resolve(CUSTOM_ALLOW)
    bad_entries = [None, {**good['commands'][0], 'path': '/etc/hosts'}, {**good['commands'][0], 'option': 'allow'},
                   {**good['commands'][0], 'line': True}, {**good['commands'][0], 'reachable': 1},
                   {**good['commands'][0], 'command': None}]
    for entry in bad_entries:
        origins = tp.command_origins({**good, 'commands': [good['commands'][0], entry]}, provenance)
        assert origins['commands'] == [] and origins['review'] == [] and origins['complete'] is False
        assert origins['gaps'][0]['code'] == 'malformed_resolution'
    for resolution in (None, {}, {**good, 'contract_version': 99}, {**good, 'commands': None}):
        origins = tp.command_origins(resolution, provenance)
        assert origins['complete'] is False and origins['gaps'][0]['code'] == 'malformed_resolution'


def test_incomplete_resolution_is_incomplete():
    provenance = tp.evaluate([CUSTOM, STOCK[1]], UNOWNED, None)
    resolution = tcp_wrappers.resolve({'hosts_allow': {'state': 'regular', 'text': CUSTOM_ALLOW},
                                       'hosts_deny': {'state': 'unknown'}})
    assert resolution['complete'] is False
    assert tp.command_origins(resolution, provenance)['complete'] is False
