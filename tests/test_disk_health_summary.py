"""Tests for the pure SMART/NVMe disk health summary contract (#2351)."""
from __future__ import annotations

import copy
import json

import pytest

from app import disk_health_summary as dhs

NOW = 1_765_000_000.0


def ata_report(*, exit_status=0, passed=True, table=None, support=True, protocol='ATA'):
    """A report shaped like smartmontools 7.4 ``smartctl --json=c -a`` on a SATA disk."""
    report = {
        'json_format_version': [1, 0],
        'smartctl': {'version': [7, 4], 'exit_status': exit_status},
        'device': {'name': '/dev/sda', 'info_name': '/dev/sda [SAT]', 'type': 'sat', 'protocol': protocol},
        'model_name': 'EXAMPLE SSD 1TB',
        'serial_number': 'SERIAL-SHOULD-NOT-LEAK',
        'wwn': {'naa': 5, 'oui': 9528, 'id': 123456},
        'smart_support': {'available': support, 'enabled': support},
        'ata_smart_attributes': {'revision': 16, 'table': table if table is not None else [
            attr(5, 'Reallocated_Sector_Ct', raw=0, prefailure=True),
            attr(9, 'Power_On_Hours', raw=1234),
            attr(197, 'Current_Pending_Sector', raw=0),
            attr(198, 'Offline_Uncorrectable', raw=0),
        ]},
        'temperature': {'current': 35},
    }
    if passed is not None:
        report['smart_status'] = {'passed': passed}
    return report


def attr(attr_id, name, *, raw=0, when_failed='', prefailure=False, thresh=10):
    return {'id': attr_id, 'name': name, 'value': 100, 'worst': 100, 'thresh': thresh, 'when_failed': when_failed,
            'flags': {'value': 51 if prefailure else 50, 'string': 'PO--CK ' if prefailure else '-O--CK ',
                      'prefailure': prefailure, 'updated_online': True, 'performance': False,
                      'error_rate': False, 'event_count': False, 'auto_keep': True},
            'raw': {'value': raw, 'string': str(raw)}}


def nvme_report(*, exit_status=0, warning=0, spare=100, spare_threshold=10, used=3, media_errors=0):
    """A report shaped like smartmontools 7.4 ``nvmeprint.cpp`` output."""
    return {
        'json_format_version': [1, 0],
        'smartctl': {'version': [7, 4], 'exit_status': exit_status},
        'device': {'name': '/dev/nvme0', 'info_name': '/dev/nvme0', 'type': 'nvme', 'protocol': 'NVMe'},
        'serial_number': 'SERIAL-SHOULD-NOT-LEAK',
        'smart_support': {'available': True, 'enabled': True},
        'smart_status': {'passed': not warning, 'nvme': {'value': warning}},
        'nvme_smart_health_information_log': {
            'critical_warning': warning, 'temperature': 40, 'available_spare': spare,
            'available_spare_threshold': spare_threshold, 'percentage_used': used,
            'data_units_read': 1000, 'data_units_written': 2000, 'power_on_hours': 500,
            'unsafe_shutdowns': 2, 'media_errors': media_errors, 'num_err_log_entries': 0,
        },
        'temperature': {'current': 40},
    }


def entry(report, device='/dev/sda'):
    return {'device': device, 'output': json.dumps(report) if not isinstance(report, str) else report}


def collection(*entries, **overrides):
    base = {'source': 'smartctl_json', 'collected_at': NOW - 60, 'error': None, 'truncated': False,
            'devices': list(entries)}
    base.update(overrides)
    return base


def codes(device):
    return [f['code'] for f in device['findings']]


def gap_codes(result):
    return [g['code'] for g in result['gaps']]


# --- healthy and overall status -------------------------------------------------------------

def test_healthy_ata_and_nvme_are_clear_and_complete():
    result = dhs.summarise(collection(entry(ata_report()), entry(nvme_report(), '/dev/nvme0')), now=NOW)
    assert result['status'] == 'clear'
    assert result['complete'] is True
    assert result['gaps'] == []
    assert [d['status'] for d in result['devices']] == ['healthy', 'healthy']
    assert [d['protocol'] for d in result['devices']] == ['ATA', 'NVMe']
    assert result['totals'] == {'devices_listed': 2, 'devices_read': 2, 'failing': 0, 'attention': 0,
                                'healthy': 2, 'unknown': 0}
    assert result['authorization'] is False
    assert result['remediation'] is None
    assert result['contract_version'] == 1
    assert result['collection_command'] == 'smartctl --json=c -a <device>'


def test_identifiers_are_not_copied():
    result = dhs.summarise(collection(entry(ata_report(passed=False, exit_status=0x08))), now=NOW)
    text = json.dumps(result)
    assert 'SERIAL-SHOULD-NOT-LEAK' not in text
    assert 'EXAMPLE SSD' not in text
    assert 'wwn' not in text


def test_values_report_sector_and_nvme_counters():
    ata = dhs.summarise_device(entry(ata_report()))
    assert ata['values'] == {'offline_uncorrectable': 0, 'pending_sectors': 0, 'reallocated_sectors': 0}
    nvme = dhs.summarise_device(entry(nvme_report(), '/dev/nvme0'))
    assert nvme['values'] == {'nvme_available_spare': 100, 'nvme_available_spare_threshold': 10,
                              'nvme_critical_warning': 0, 'nvme_media_errors': 0, 'nvme_percentage_used': 3}


# --- ATA findings ---------------------------------------------------------------------------

def test_overall_status_failed_is_failing():
    device = dhs.summarise_device(entry(ata_report(passed=False, exit_status=0x08)))
    assert device['status'] == 'failing'
    assert codes(device) == ['smart_status_failed']
    assert device['findings'][0]['severity'] == 'high'


def test_exit_bit3_alone_is_failing():
    device = dhs.summarise_device(entry(ata_report(exit_status=0x08)))
    assert codes(device) == ['smart_status_failed']


def test_prefail_attribute_failing_now():
    table = [attr(5, 'Reallocated_Sector_Ct', raw=3000, when_failed='now', prefailure=True)]
    device = dhs.summarise_device(entry(ata_report(exit_status=0x10, table=table)))
    assert device['status'] == 'failing'
    assert codes(device) == ['prefail_attribute_failing', 'reallocated_sectors']


def test_exit_bit4_without_table_is_failing():
    report = ata_report(exit_status=0x10)
    del report['ata_smart_attributes']
    assert codes(dhs.summarise_device(entry(report))) == ['prefail_attribute_failing']


def test_usage_attribute_failing_now_drops_past_from_shared_bit5():
    table = [attr(177, 'Wear_Leveling_Count', raw=9, when_failed='now', prefailure=False)]
    device = dhs.summarise_device(entry(ata_report(exit_status=0x20, table=table)))
    assert device['status'] == 'attention'
    assert codes(device) == ['usage_attribute_failing']


def test_usage_now_and_another_past_keeps_both():
    table = [attr(177, 'Wear_Leveling_Count', when_failed='now'),
             attr(1, 'Raw_Read_Error_Rate', when_failed='past', prefailure=True)]
    device = dhs.summarise_device(entry(ata_report(exit_status=0x20, table=table)))
    assert codes(device) == ['usage_attribute_failing', 'attribute_failed_in_past']


def test_attribute_failed_in_past():
    table = [attr(1, 'Raw_Read_Error_Rate', when_failed='past', prefailure=True)]
    device = dhs.summarise_device(entry(ata_report(exit_status=0x20, table=table)))
    assert device['status'] == 'attention'
    assert codes(device) == ['attribute_failed_in_past']


def test_exit_bit5_without_table_reports_past():
    report = ata_report(exit_status=0x20)
    del report['ata_smart_attributes']
    assert codes(dhs.summarise_device(entry(report))) == ['attribute_failed_in_past']


@pytest.mark.parametrize('attr_id,code,severity', [
    (5, 'reallocated_sectors', 'medium'),
    (197, 'pending_sectors', 'high'),
    (198, 'offline_uncorrectable', 'high'),
])
def test_sector_counters(attr_id, code, severity):
    table = [attr(attr_id, 'x', raw=8)]
    device = dhs.summarise_device(entry(ata_report(table=table)))
    assert device['status'] == 'attention'
    assert codes(device) == [code]
    assert device['findings'][0]['severity'] == severity
    assert device['values'] == {code: 8}


def test_other_attribute_raw_values_are_ignored():
    device = dhs.summarise_device(entry(ata_report(table=[attr(9, 'Power_On_Hours', raw=99999),
                                                          attr(194, 'Temperature_Celsius', raw=60)])))
    assert device['status'] == 'healthy'
    assert device['values'] == {}


def test_attribute_without_raw_is_skipped():
    a = attr(197, 'Current_Pending_Sector')
    del a['raw']
    device = dhs.summarise_device(entry(ata_report(table=[a])))
    assert device['status'] == 'healthy'
    assert device['values'] == {}


def test_error_log_and_self_test_bits():
    device = dhs.summarise_device(entry(ata_report(exit_status=0x40 | 0x80)))
    assert device['status'] == 'attention'
    assert codes(device) == ['self_test_errors', 'error_log_entries']
    assert [f['severity'] for f in device['findings']] == ['high', 'low']


def test_scsi_uses_overall_status_only():
    report = ata_report(protocol='SCSI')
    del report['ata_smart_attributes']
    device = dhs.summarise_device(entry(report))
    assert device['protocol'] == 'SCSI'
    assert device['status'] == 'healthy'


def test_unknown_protocol_is_none():
    device = dhs.summarise_device(entry(ata_report(protocol='Unknown')))
    assert device['protocol'] is None


# --- NVMe findings --------------------------------------------------------------------------

@pytest.mark.parametrize('bit,code,status', [
    (0x01, 'nvme_spare_below_threshold', 'attention'),
    (0x02, 'nvme_temperature_warning', 'attention'),
    (0x04, 'nvme_reliability_degraded', 'failing'),
    (0x08, 'nvme_media_read_only', 'failing'),
    (0x10, 'nvme_volatile_backup_failed', 'failing'),
    (0x20, 'nvme_pmr_unreliable', 'failing'),
    (0x40, 'nvme_other_warning', 'attention'),
])
def test_nvme_critical_warning_bits(bit, code, status):
    # smartctl sets smart_status.passed = !critical_warning and exit bit 3 when it fails.
    report = nvme_report(warning=bit, exit_status=0x08)
    device = dhs.summarise_device(entry(report, '/dev/nvme0'))
    assert device['status'] == 'failing'  # the failed overall status always fails
    assert code in codes(device)
    assert dhs._FINDING[code][1] == status


def test_nvme_warning_bits_without_overall_failure_keep_their_own_status():
    report = nvme_report(warning=0x02)
    report['smart_status']['passed'] = True  # inconsistent input; the bit still counts
    device = dhs.summarise_device(entry(report, '/dev/nvme0'))
    assert device['status'] == 'attention'
    assert codes(device) == ['nvme_temperature_warning']


def test_nvme_spare_below_threshold_from_values():
    device = dhs.summarise_device(entry(nvme_report(spare=5, spare_threshold=10), '/dev/nvme0'))
    assert codes(device) == ['nvme_spare_below_threshold']
    assert device['status'] == 'attention'


def test_nvme_spare_equal_threshold_is_not_below():
    device = dhs.summarise_device(entry(nvme_report(spare=10, spare_threshold=10), '/dev/nvme0'))
    assert device['status'] == 'healthy'


@pytest.mark.parametrize('used,expected', [(99, []), (100, ['nvme_endurance_used']), (255, ['nvme_endurance_used'])])
def test_nvme_endurance(used, expected):
    assert codes(dhs.summarise_device(entry(nvme_report(used=used), '/dev/nvme0'))) == expected


def test_nvme_media_errors():
    device = dhs.summarise_device(entry(nvme_report(media_errors=2), '/dev/nvme0'))
    assert codes(device) == ['nvme_media_errors']
    assert device['values']['nvme_media_errors'] == 2


def test_nvme_invalid_field_is_a_gap():
    report = nvme_report()
    report['nvme_smart_health_information_log']['media_errors'] = '2'
    device = dhs.summarise_device(entry(report, '/dev/nvme0'))
    assert device['status'] == 'unknown'
    assert [g['code'] for g in device['gaps']] == ['invalid_fields']


def test_nvme_log_not_a_mapping_is_a_gap():
    report = nvme_report()
    report['nvme_smart_health_information_log'] = [1]
    assert [g['code'] for g in dhs.summarise_device(entry(report, '/dev/nvme0'))['gaps']] == ['invalid_fields']


# --- device gaps ----------------------------------------------------------------------------

@pytest.mark.parametrize('bit,gap', [
    (0x01, 'command_failed'),
    (0x02, 'device_open_failed'),
    (0x04, 'smart_command_failed'),
])
def test_exit_gap_bits(bit, gap):
    device = dhs.summarise_device(entry(ata_report(exit_status=bit)))
    assert device['status'] == 'unknown'
    assert device['complete'] is False
    assert [g['code'] for g in device['gaps']] == [gap]


def test_open_failure_without_status():
    report = {'smartctl': {'exit_status': 2, 'messages': [{'string': 'Smartctl open device: /dev/sdz failed',
                                                           'severity': 'error'}]},
              'device': {'name': '/dev/sdz', 'protocol': 'ATA'}}
    device = dhs.summarise_device(entry(report, '/dev/sdz'))
    assert device['status'] == 'unknown'
    assert [g['code'] for g in device['gaps']] == ['device_open_failed', 'missing_overall_status']


def test_findings_with_gap_stay_findings():
    device = dhs.summarise_device(entry(ata_report(exit_status=0x04 | 0x08, passed=False)))
    assert device['status'] == 'failing'
    assert device['complete'] is False


@pytest.mark.parametrize('support', [{'available': False}, {'available': True, 'enabled': False}])
def test_smart_unavailable(support):
    report = ata_report(passed=None)
    report['smart_support'] = support
    device = dhs.summarise_device(entry(report))
    assert [g['code'] for g in device['gaps']] == ['smart_unavailable', 'missing_overall_status']
    assert device['status'] == 'unknown'


@pytest.mark.parametrize('passed', [None, 'true', 1])
def test_missing_or_invalid_overall_status(passed):
    report = ata_report()
    if passed is None:
        del report['smart_status']
    else:
        report['smart_status'] = {'passed': passed}
    device = dhs.summarise_device(entry(report))
    assert [g['code'] for g in device['gaps']] == ['missing_overall_status']


@pytest.mark.parametrize('output', ['not json', '[]', '{}', '{"smartctl": {}}', '{"smartctl": {"exit_status": -1}}',
                                    '{"smartctl": {"exit_status": 256}}', '{"smartctl": {"exit_status": true}}'])
def test_malformed_output(output):
    device = dhs.summarise_device({'device': '/dev/sda', 'output': output})
    assert device['status'] == 'unknown'
    assert [g['code'] for g in device['gaps']] == ['malformed_output']


def test_output_not_string():
    device = dhs.summarise_device({'device': '/dev/sda', 'output': {'smartctl': {'exit_status': 0}}})
    assert [g['code'] for g in device['gaps']] == ['malformed_output']


@pytest.mark.parametrize('name', [None, '', 'sda', '/dev/', '/dev/../etc/shadow', '/dev/sda/../../etc/shadow', '/dev/sda\n', '/tmp/x',
                                  '/dev/' + 'a' * 80, 7])
def test_invalid_device_name(name):
    device = dhs.summarise_device({'device': name, 'output': json.dumps(ata_report())})
    assert device['device'] is None
    assert [g['code'] for g in device['gaps']] == ['invalid_device']


@pytest.mark.parametrize('name', ['/dev/sda', '/dev/nvme0n1', '/dev/disk/by-id/ata-X_Y-1', '/dev/bus/0'])
def test_valid_device_names(name):
    assert dhs.summarise_device({'device': name, 'output': json.dumps(ata_report())})['device'] == name


def test_invalid_attribute_entries_are_gaps():
    table = [{'name': 'no id'}, attr(197, 'x', raw=-1), attr(5, 'y', when_failed='later')]
    device = dhs.summarise_device(entry(ata_report(table=table)))
    assert [g['code'] for g in device['gaps']] == ['invalid_fields']
    assert device['status'] == 'unknown'


def test_attribute_table_not_a_list():
    report = ata_report()
    report['ata_smart_attributes']['table'] = {}
    assert [g['code'] for g in dhs.summarise_device(entry(report))['gaps']] == ['invalid_fields']


# --- collection gaps ------------------------------------------------------------------------

@pytest.mark.parametrize('error', dhs.COLLECTOR_ERRORS)
def test_collector_errors(error):
    result = dhs.summarise(collection(entry(ata_report()), error=error), now=NOW)
    assert result['status'] == 'unknown'
    assert gap_codes(result) == [error]
    assert result['devices'] == []


def test_unknown_collector_error_is_invalid():
    assert gap_codes(dhs.summarise(collection(error='boom'), now=NOW)) == ['invalid_collection']


@pytest.mark.parametrize('value', [None, [], 'x', 3])
def test_non_mapping_collection(value):
    result = dhs.summarise(value, now=NOW)
    assert result['status'] == 'unknown'
    assert gap_codes(result) == ['invalid_collection']


def test_unsupported_source():
    result = dhs.summarise(collection(entry(ata_report()), source='journal'), now=NOW)
    assert gap_codes(result) == ['unsupported_source']
    assert result['status'] == 'unknown'


@pytest.mark.parametrize('when', [None, '', 'yesterday', '2026-12-01T00:00:00', -5, True])
def test_missing_collection_time(when):
    result = dhs.summarise(collection(entry(ata_report()), collected_at=when), now=NOW)
    assert gap_codes(result) == ['missing_collection_time']
    assert result['collected_at'] is None


def test_future_collection():
    result = dhs.summarise(collection(entry(ata_report()), collected_at=NOW + 301), now=NOW)
    assert gap_codes(result) == ['future_collection']
    assert result['status'] == 'unknown'


def test_small_clock_skew_is_tolerated():
    assert dhs.summarise(collection(entry(ata_report()), collected_at=NOW + 300), now=NOW)['status'] == 'clear'


def test_iso_collection_time():
    result = dhs.summarise(collection(entry(ata_report()), collected_at='2025-12-06T05:45:00+00:00'),
                           now=1_765_000_000.0)
    assert result['collected_at'] == '2025-12-06T05:45:00.000000Z'
    assert result['status'] == 'clear'


def test_stale_collection_keeps_findings_but_is_incomplete():
    old = NOW - dhs.DEFAULT_MAX_AGE_SECONDS - 1
    clean = dhs.summarise(collection(entry(ata_report()), collected_at=old), now=NOW)
    assert clean['status'] == 'unknown'
    assert gap_codes(clean) == ['stale']
    failing = dhs.summarise(collection(entry(ata_report(exit_status=0x08)), collected_at=old), now=NOW)
    assert failing['status'] == 'failing'
    assert failing['complete'] is False


def test_max_age_boundary():
    at_edge = dhs.summarise(collection(entry(ata_report()), collected_at=NOW - 3600), now=NOW, max_age_seconds=3600)
    assert at_edge['status'] == 'clear'


def test_truncated():
    result = dhs.summarise(collection(entry(ata_report()), truncated=True), now=NOW)
    assert gap_codes(result) == ['truncated']
    assert result['status'] == 'unknown'


def test_invalid_truncated_flag():
    assert gap_codes(dhs.summarise(collection(truncated='no'), now=NOW)) == ['invalid_collection']


def test_devices_not_a_list():
    assert gap_codes(dhs.summarise(collection(devices={}), now=NOW)) == ['invalid_collection']


def test_no_devices():
    result = dhs.summarise(collection(), now=NOW)
    assert gap_codes(result) == ['no_devices']
    assert result['status'] == 'unknown'


def test_too_many_devices():
    entries = [entry(ata_report(), f'/dev/sd{i}') for i in range(dhs.MAX_DEVICES + 2)]
    result = dhs.summarise(collection(*entries), now=NOW)
    assert gap_codes(result) == ['too_many_devices']
    assert result['totals']['devices_listed'] == dhs.MAX_DEVICES + 2
    assert result['totals']['devices_read'] == dhs.MAX_DEVICES


def test_oversized_device_output_is_skipped():
    big = ata_report()
    big['padding'] = 'x' * dhs.MAX_DEVICE_OUTPUT_BYTES
    result = dhs.summarise(collection(entry(big), entry(nvme_report(), '/dev/nvme0')), now=NOW)
    assert gap_codes(result) == ['output_too_large']
    assert [d['device'] for d in result['devices']] == ['/dev/nvme0']
    assert result['status'] == 'unknown'


def test_total_output_bound(monkeypatch):
    monkeypatch.setattr(dhs, 'MAX_TOTAL_OUTPUT_BYTES', len(json.dumps(ata_report())) + 10)
    result = dhs.summarise(collection(entry(ata_report()), entry(ata_report(), '/dev/sdb')), now=NOW)
    assert gap_codes(result) == ['output_too_large']
    assert result['totals']['devices_read'] == 1


def test_duplicate_device_reads_first_only():
    result = dhs.summarise(collection(entry(ata_report()), entry(ata_report(exit_status=0x08))), now=NOW)
    assert gap_codes(result) == ['duplicate_device']
    assert result['status'] == 'unknown'
    assert result['totals']['devices_read'] == 1


def test_device_gap_marks_collection_incomplete():
    result = dhs.summarise(collection(entry(ata_report()), entry(ata_report(exit_status=0x02), '/dev/sdb')), now=NOW)
    assert gap_codes(result) == ['device_gaps']
    assert result['status'] == 'unknown'
    assert result['totals']['unknown'] == 1
    assert result['totals']['healthy'] == 1


def test_failing_beats_attention_and_gaps():
    result = dhs.summarise(collection(
        entry(ata_report(table=[attr(5, 'x', raw=1)])),
        entry(nvme_report(warning=0x08, exit_status=0x08), '/dev/nvme0'),
        entry('garbage', '/dev/sdc'),
    ), now=NOW)
    assert result['status'] == 'failing'
    assert result['complete'] is False
    assert result['totals'] == {'devices_listed': 3, 'devices_read': 3, 'failing': 1, 'attention': 1,
                                'healthy': 0, 'unknown': 1}


def test_attention_without_failing():
    result = dhs.summarise(collection(entry(ata_report(exit_status=0x40))), now=NOW)
    assert result['status'] == 'attention'
    assert result['complete'] is True


def test_gap_order_is_fixed():
    result = dhs.summarise(collection(truncated=True, collected_at=NOW - 10 ** 6), now=NOW)
    assert gap_codes(result) == ['stale', 'truncated', 'no_devices']


# --- determinism and purity -----------------------------------------------------------------

def test_deterministic_and_input_unchanged():
    col = collection(entry(ata_report(exit_status=0xc0, table=[attr(5, 'x', raw=2)])),
                     entry(nvme_report(warning=0x05, exit_status=0x08), '/dev/nvme0'))
    before = copy.deepcopy(col)
    first = dhs.summarise(col, now=NOW)
    second = dhs.summarise(col, now=NOW)
    assert first == second
    assert col == before
    assert json.loads(json.dumps(first)) == first


def test_every_result_denies_authorization():
    for col in (None, collection(), collection(entry(ata_report(exit_status=0x08))), collection(error='timeout')):
        result = dhs.summarise(col, now=NOW)
        assert result['authorization'] is False
        assert result['remediation'] is None


def test_finding_and_gap_tables_are_consistent():
    assert len({code for code, *_ in dhs.FINDINGS}) == len(dhs.FINDINGS)
    assert {status for _c, _s, status, _r in dhs.FINDINGS} == {'failing', 'attention'}
    assert {severity for _c, severity, _st, _r in dhs.FINDINGS} == {'high', 'medium', 'low'}
    for _bit, code in dhs.NVME_WARNING_BITS:
        assert code in dhs._FINDING
    for code in dhs.ATA_SECTOR_ATTRIBUTES.values():
        assert code in dhs._FINDING
