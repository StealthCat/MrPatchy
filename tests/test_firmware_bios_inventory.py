"""Contract tests for the pure fwupd BIOS settings inventory normalizer (#2318)."""
import json
from pathlib import Path

import pytest

from app import firmware_bios_inventory as inv
from app import firmware_bios_settings as bios

NOW = 1_800_000_000.0
FIXTURE = (Path(__file__).parent / 'fixtures' / 'fwupd_bios_settings.json').read_text()


def result(output=FIXTURE, **kw):
    r = {'tool_present': True, 'exit_code': 0, 'output': output, 'observed_at': NOW - 60}
    r.update(kw)
    return r


def classify(r, **kw):
    return inv.classify_collection(r, now=NOW, **kw)


def by_id(report):
    return {s['id']: s for s in report['settings']}


def one(**raw):
    base = {'Name': 'X', 'BiosSettingReadOnly': False}
    base.update(raw)
    return json.dumps({'BiosSettings': [base]})


def test_fixture_normalizes_types_bounds_and_reboot_pending():
    report = classify(result())
    assert report['status'] == 'reported' and report['authorization'] is False
    assert report['reboot_pending'] is True
    s = by_id(report)
    assert 'pending_reboot' not in s
    assert s['WakeOnLan']['type'] == 'enumeration'
    assert s['WakeOnLan']['allowed'] == ['Disable', 'Enable', 'Primary']
    assert s['WakeOnLan']['current'] == 'Enable' and not s['WakeOnLan']['locked']
    assert s['BootDelay'] == {**s['BootDelay'], 'type': 'integer', 'current': 5,
                              'min': 0, 'max': 30, 'step': 1, 'locked': False}
    assert s['AssetTag']['min_length'] == 1 and s['AssetTag']['max_length'] == 64
    assert s['SecureBoot']['read_only'] is True and s['SecureBoot']['locked']
    assert s['SecureBoot']['appstream_id'] == 'org.fwupd.hsi.Uefi.SecureBoot'


def test_sensitive_value_never_leaves_the_contract():
    report = classify(result())
    assert 'hunter2-secret' not in json.dumps(report)
    secret = by_id(report)['AdminPassword']
    assert secret['sensitive'] and secret['redacted'] and secret['locked']
    assert 'current' not in secret and 'allowed' not in secret
    assert bios.preview(secret, 'new-pass-123', privileged=True)['state'] == 'blocked'
    assert bios.drift(report['settings'], {'AdminPassword': 'x'}) == [
        {'id': 'AdminPassword', 'state': 'unknown'}]


@pytest.mark.parametrize('field', ['Name', 'BiosSettingId', 'AppstreamId'])
def test_sensitive_by_any_identifier_including_enumeration_values(field):
    raw = {'Name': 'Opt', 'BiosSettingType': 1, 'BiosSettingCurrentValue': 'tok-123',
           'BiosSettingPossibleValues': ['tok-123', 'tok-456']}
    raw[field] = 'SetupPassword' if field == 'Name' else 'com.vendor.RecoveryKey'
    report = classify(result(one(**raw)))
    text = json.dumps(report)
    assert 'tok-123' not in text and 'tok-456' not in text
    assert report['settings'][0]['sensitive']


def test_records_feed_existing_contract_without_adaptation():
    settings = classify(result())['settings']
    s = {x['id']: x for x in settings}
    assert bios.validate_value(s['BootDelay'], 31) == 'out_of_range'
    assert bios.validate_value(s['BootDelay'], 10) is None
    assert bios.validate_value(s['WakeOnLan'], 'Sometimes') == 'not_allowed_value'
    assert bios.validate_value(s['AssetTag'], '') == 'out_of_range'
    assert bios.validate_value(s['AssetTag'], 'x' * 65) == 'out_of_range'
    assert bios.preview(s['WakeOnLan'], 'Disable', privileged=True)['state'] == 'ready'
    assert 'setting_locked' in bios.preview(s['SecureBoot'], 'Disable', privileged=True)['reasons']
    rows = {r['id']: r for r in bios.drift(settings, {'WakeOnLan': 'Disable', 'BootDelay': 5,
                                                      'Missing': 'x'})}
    assert rows['WakeOnLan']['state'] == 'drifted'
    assert rows['BootDelay']['state'] == 'ok'
    assert rows['Missing']['state'] == 'unknown'


@pytest.mark.parametrize('read_only', [None, 'false', 0])
def test_missing_or_malformed_read_only_locks_the_setting(read_only):
    raw = {'BiosSettingType': 1, 'BiosSettingCurrentValue': 'A',
           'BiosSettingPossibleValues': ['A', 'B'], 'BiosSettingReadOnly': read_only}
    setting = classify(result(one(**raw)))['settings'][0]
    assert setting['read_only'] is None and setting['locked']
    assert 'read_only_unknown' in setting['reasons']
    assert bios.preview(setting, 'B', privileged=True)['state'] == 'blocked'


@pytest.mark.parametrize('raw, reason', [
    ({'BiosSettingType': 0, 'BiosSettingCurrentValue': 'A'}, 'unsupported_type'),
    ({'BiosSettingType': 9, 'BiosSettingCurrentValue': 'A'}, 'unsupported_type'),
    ({'BiosSettingType': True, 'BiosSettingCurrentValue': 'A'}, 'unsupported_type'),
    ({'BiosSettingType': 2, 'BiosSettingCurrentValue': '-1',
      'BiosSettingLowerBound': 0, 'BiosSettingUpperBound': 9}, 'malformed_value'),
    ({'BiosSettingType': 2, 'BiosSettingCurrentValue': '0x',
      'BiosSettingLowerBound': 0, 'BiosSettingUpperBound': 9}, 'malformed_value'),
    ({'BiosSettingType': 2, 'BiosSettingCurrentValue': '1.5',
      'BiosSettingLowerBound': 0, 'BiosSettingUpperBound': 9}, 'malformed_value'),
    ({'BiosSettingType': 2, 'BiosSettingCurrentValue': '3',
      'BiosSettingLowerBound': 9, 'BiosSettingUpperBound': 1}, 'malformed_bounds'),
    ({'BiosSettingType': 2, 'BiosSettingCurrentValue': '3'}, 'malformed_bounds'),
    ({'BiosSettingType': 3, 'BiosSettingCurrentValue': 'a',
      'BiosSettingLowerBound': '1', 'BiosSettingUpperBound': 9}, 'malformed_bounds'),
    ({'BiosSettingType': 1, 'BiosSettingCurrentValue': 'A'}, 'no_possible_values'),
    ({'BiosSettingType': 1, 'BiosSettingCurrentValue': 'A',
      'BiosSettingPossibleValues': ['A', 3]}, 'malformed_bounds'),
    ({'BiosSettingType': 1, 'BiosSettingCurrentValue': 7,
      'BiosSettingPossibleValues': ['A']}, 'malformed_value'),
])
def test_malformed_evidence_is_flagged_and_locked(raw, reason):
    setting = classify(result(one(**raw)))['settings'][0]
    assert reason in setting['reasons'] and setting['locked']
    assert bios.preview(setting, 'A', privileged=True)['state'] == 'blocked'


def test_malformed_value_is_not_coerced_and_drift_is_unknown():
    raw = {'BiosSettingType': 2, 'BiosSettingCurrentValue': 'ten',
           'BiosSettingLowerBound': 0, 'BiosSettingUpperBound': 20}
    settings = classify(result(one(**raw)))['settings']
    assert 'current' not in settings[0]
    assert bios.drift(settings, {'X': 10}) == [{'id': 'X', 'state': 'unknown'}]


def test_current_outside_declared_values_is_flagged_not_hidden():
    enum = classify(result(one(BiosSettingType=1, BiosSettingCurrentValue='Weird',
                               BiosSettingPossibleValues=['A', 'B'])))['settings'][0]
    assert enum['current'] == 'Weird' and 'current_not_allowed' in enum['reasons']
    integer = classify(result(one(BiosSettingType=2, BiosSettingCurrentValue='50',
                                  BiosSettingLowerBound=0, BiosSettingUpperBound=9)))
    assert 'current_out_of_range' in integer['settings'][0]['reasons']


def test_duplicate_names_keep_neither_value():
    dup = json.dumps({'BiosSettings': [
        {'Name': 'D', 'BiosSettingType': 1, 'BiosSettingReadOnly': False,
         'BiosSettingCurrentValue': 'A', 'BiosSettingPossibleValues': ['A', 'B']},
        {'Name': 'D', 'BiosSettingType': 1, 'BiosSettingReadOnly': False,
         'BiosSettingCurrentValue': 'B', 'BiosSettingPossibleValues': ['A', 'B']}]})
    settings = classify(result(dup))['settings']
    assert len(settings) == 2 and all(s['locked'] and 'current' not in s for s in settings)
    assert bios.drift(settings, {'D': 'A'}) == [{'id': 'D', 'state': 'unknown'}]


def test_hex_and_trailing_newline_parse_like_fwupd():
    assert inv.parse_integer('0x1F') == 31
    assert inv.parse_integer('12\n') == 12
    for bad in ('', ' 1', '+1', '0X1F', '1e3', None, 5, '9' * 40):
        assert inv.parse_integer(bad) is None


@pytest.mark.parametrize('value, expected', [('0', False), ('1', True), ('2', None),
                                             (None, None)])
def test_pending_reboot_values(value, expected):
    payload = json.dumps({'BiosSettings': [
        {'Name': 'pending_reboot', 'BiosSettingCurrentValue': value},
        {'Name': 'A', 'BiosSettingType': 1, 'BiosSettingReadOnly': False,
         'BiosSettingCurrentValue': 'x', 'BiosSettingPossibleValues': ['x']}]})
    assert classify(result(payload))['reboot_pending'] is expected


def test_absent_pending_reboot_is_unknown():
    assert classify(result(one(BiosSettingType=1, BiosSettingCurrentValue='A',
                               BiosSettingPossibleValues=['A'])))['reboot_pending'] is None


@pytest.mark.parametrize('r, status', [
    (result(tool_present=False), 'missing_tool'),
    (result(permission_denied=True), 'permission_denied'),
    (result(exit_code=1, error='Error: Polkit authentication is required'), 'permission_denied'),
    (result(exit_code=1, error="This system doesn't support firmware settings"), 'unsupported'),
    (result(json.dumps({'BiosSettings': []})), 'unsupported'),
    (result(exit_code=2, error='boom'), 'collection_failed'),
    (result(exit_code=None), 'collection_failed'),
    (result(exit_code=False), 'collection_failed'),
    (result(''), 'empty_output'),
    (result(None), 'empty_output'),
    (result('not json'), 'invalid_output'),
    (result(b'\xff\xfe'), 'invalid_output'),
    (result(json.dumps({'Devices': []})), 'invalid_output'),
    (result(json.dumps({'BiosSettings': {}})), 'invalid_output'),
    (result(json.dumps([])), 'invalid_output'),
    (result('[' * 100000 + ']' * 100000), 'invalid_output'),
    (result('x' * (inv.MAX_OUTPUT_BYTES + 1)), 'too_large'),
    (result(json.dumps({'BiosSettings': [{'Name': ''}, 5]})), 'empty_output'),
    ('nope', 'collection_failed'),
])
def test_failed_collections_carry_no_settings(r, status):
    report = classify(r)
    assert report['status'] == status
    assert report['settings'] == [] and report['authorization'] is False
    assert bios.drift(report['settings'], {'WakeOnLan': 'Enable'})[0]['state'] == 'unknown'


@pytest.mark.parametrize('observed', [NOW - inv.DEFAULT_MAX_AGE - 1, NOW + 60, None, True])
def test_stale_or_untimed_evidence_withholds_settings(observed):
    report = classify(result(observed_at=observed))
    assert report['status'] == 'stale' and report['settings'] == []
    assert report['withheld'] == 5 and report['reboot_pending'] is None


def test_bounded_inputs():
    many = json.dumps({'BiosSettings': [
        {'Name': f'S{i}', 'BiosSettingType': 1, 'BiosSettingReadOnly': False,
         'BiosSettingCurrentValue': 'A', 'BiosSettingPossibleValues': ['A']}
        for i in range(inv.MAX_SETTINGS + 3)]})
    report = classify(result(many))
    assert report['truncated'] and len(report['settings']) == inv.MAX_SETTINGS
    long_desc = classify(result(one(Description='d' * 999, BiosSettingType=1,
                                    BiosSettingCurrentValue='A',
                                    BiosSettingPossibleValues=['A'])))
    assert len(long_desc['settings'][0]['description']) == inv.MAX_TEXT
    big_list = classify(result(one(BiosSettingType=1, BiosSettingCurrentValue='A',
                                   BiosSettingPossibleValues=['A'] * 200)))
    assert 'malformed_bounds' in big_list['settings'][0]['reasons']


def test_summary_counts_reasons():
    summary = classify(result())['summary']
    assert summary['total'] == 5 and summary['sensitive'] == 1
    assert summary['locked'] == 2 and summary['reasons']['read_only'] == 1
    assert 'not known to be unset' in summary['disclaimer']


# --- #2322: malformed entries and conflicting pending_reboot evidence ---

OK = {'Name': 'WakeOnLan', 'BiosSettingType': 1, 'BiosSettingReadOnly': False,
      'BiosSettingCurrentValue': 'Enable', 'BiosSettingPossibleValues': ['Disable', 'Enable']}


def reboot(value):
    return {'Name': 'pending_reboot', 'BiosSettingCurrentValue': value}


def listing(*entries):
    return json.dumps({'BiosSettings': list(entries)})


def test_valid_collection_reports_no_evidence_gap():
    report = classify(result())
    assert report['reason'] is None and report['malformed_entries'] == 0
    assert report['summary']['malformed_entries'] == 0
    assert report['reboot_pending_conflict'] is False


@pytest.mark.parametrize('bad', [None, 5, 'WakeOnLan', [], {'BiosSettingType': 1},
                                 {'Name': ''}, {'Name': '   '}, {'Name': 7}])
def test_malformed_entry_is_counted_and_disclosed(bad):
    report = classify(result(listing(OK, bad)))
    assert report['status'] == 'reported' and report['authorization'] is False
    assert [s['id'] for s in report['settings']] == ['WakeOnLan']
    assert not report['settings'][0]['locked']
    assert report['malformed_entries'] == 1
    assert report['summary']['malformed_entries'] == 1 and report['summary']['total'] == 1
    assert report['reason'] == '1 malformed BIOS settings entry was not reported'


def test_several_malformed_entries_are_all_counted():
    report = classify(result(listing(None, OK, {'BiosSettingType': 1}, 3)))
    assert report['malformed_entries'] == 3
    assert report['reason'] == '3 malformed BIOS settings entries were not reported'


def test_only_malformed_entries_is_empty_output_with_count():
    report = classify(result(listing(None, {'Name': ''})))
    assert report['status'] == 'empty_output' and report['settings'] == []
    assert report['malformed_entries'] == 2
    assert '2 malformed BIOS settings entries' in report['reason']


def test_stale_collection_still_discloses_malformed_entries():
    report = classify(result(listing(OK, None), observed_at=None))
    assert report['status'] == 'stale' and report['withheld'] == 1
    assert report['malformed_entries'] == 1


@pytest.mark.parametrize('values', [('1', '0'), ('0', '1'), ('0', 'garbage'),
                                    ('garbage', '1'), ('1', None), ('1', '1', '0'),
                                    ('garbage', 'garbage'), (None, None), ('2', '2', '2')])
def test_conflicting_or_unparseable_pending_reboot_is_unknown(values):
    report = classify(result(listing(OK, *[reboot(v) for v in values])))
    assert report['status'] == 'reported'
    assert report['reboot_pending'] is None and report['reboot_pending_conflict'] is True
    assert report['reason'] == 'pending_reboot entries conflict or do not parse'


@pytest.mark.parametrize('value, expected', [('1', True), ('0', False)])
def test_matching_duplicate_pending_reboot_keeps_value(value, expected):
    report = classify(result(listing(OK, reboot(value), reboot(value))))
    assert report['reboot_pending'] is expected
    assert report['reboot_pending_conflict'] is False and report['reason'] is None


def test_malformed_entry_and_reboot_conflict_are_both_disclosed():
    report = classify(result(listing(OK, None, reboot('1'), reboot('0'))))
    assert report['reboot_pending'] is None and report['malformed_entries'] == 1
    assert report['reason'] == ('1 malformed BIOS settings entry was not reported; '
                                'pending_reboot entries conflict or do not parse')
