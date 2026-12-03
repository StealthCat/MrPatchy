"""Contract tests for the pure fwupd host security (HSI) normalizer (#1963)."""
import json
from pathlib import Path

import pytest

from app import firmware_hsi as hsi

NOW = 1_800_000_000.0
FIXTURES = Path(__file__).parent / 'fixtures'


def fixture(version):
    return (FIXTURES / f'fwupd_security_{version}.json').read_text()


def result(output, **kw):
    r = {'tool_present': True, 'exit_code': 0, 'output': output,
         'observed_at': NOW - 60, 'hsi': 'HSI:1! (v1.9.16)', 'fwupd_version': '1.9.16'}
    r.update(kw)
    return r


def classify(r, **kw):
    return hsi.classify_collection(r, now=NOW, **kw)


def by_id(report):
    return {a['appstream_id']: a for a in report['attributes']}


def test_fwupd_1_7_fixture_uses_host_security_attributes_key():
    report = classify(result(fixture('1.7.9'), hsi='HSI:1', fwupd_version='1.7.9'))
    assert report['status'] == 'reported'
    assert report['hsi'] == 'HSI:1' and report['fwupd_version'] == '1.7.9'
    attrs = by_id(report)
    assert attrs['org.fwupd.hsi.Spi.Bioswe']['status'] == 'passed'
    assert attrs['org.fwupd.hsi.Uefi.SecureBoot']['status'] == 'failed'
    assert attrs['org.fwupd.hsi.Tpm.Version20']['status'] == 'passed'
    assert attrs['org.fwupd.hsi.EncryptedRam']['status'] == 'unsupported'
    assert attrs['org.fwupd.hsi.Kernel.Tainted']['status'] == 'passed'
    assert attrs['org.fwupd.hsi.IntelBootguard.Enabled']['status'] == 'not_applicable'
    # Security events are history, never attributes.
    assert len(report['attributes']) == 6
    assert report['summary']['counts'] == {
        'passed': 3, 'failed': 1, 'not_applicable': 1, 'unsupported': 1,
        'unknown': 0, 'stale': 0}


def test_fwupd_1_9_fixture_records_every_required_field():
    report = classify(result(fixture('1.9.16')))
    assert report['status'] == 'reported' and report['contract_version'] == hsi.CONTRACT_VERSION
    attrs = by_id(report)
    boot = attrs['org.fwupd.hsi.Uefi.SecureBoot']
    assert boot == {
        'appstream_id': 'org.fwupd.hsi.Uefi.SecureBoot', 'name': 'UEFI secure boot',
        'hsi_level': 1, 'result': 'enabled', 'result_success': 'enabled',
        'flags': ['action-config-fw', 'success'], 'plugin': 'uefi_capsule',
        'created_at': 1712000000, 'collected_at': NOW - 60, 'status': 'passed'}
    assert attrs['org.fwupd.hsi.Iommu']['status'] == 'failed'
    assert attrs['org.fwupd.hsi.Tpm.ReconstructionPcr0']['status'] == 'unknown'
    assert attrs['org.fwupd.hsi.EncryptedRam']['status'] == 'unsupported'
    assert attrs['org.fwupd.hsi.Kernel.Lockdown']['status'] == 'failed'
    assert attrs['org.fwupd.hsi.SuspendToIdle']['status'] == 'passed'
    # Unknown provider fields (descriptions, BIOS/kernel values, GUIDs) are dropped.
    for attr in report['attributes']:
        assert set(attr) == {'appstream_id', 'name', 'hsi_level', 'result', 'result_success',
                             'flags', 'plugin', 'created_at', 'collected_at', 'status'}


def test_summary_states_hsi_is_not_proof_of_clean_or_attested_host():
    for report in (classify(result(fixture('1.9.16'))), classify({'tool_present': False})):
        text = report['summary']['disclaimer'].lower()
        assert 'not proof' in text and 'clean' in text and 'attested' in text
    assert 'status' not in classify(result(fixture('1.9.16')))['summary']


@pytest.mark.parametrize('collection, status', [
    ({'tool_present': False}, 'missing_tool'),
    (result(''), 'empty_output'),
    (result('   \n'), 'empty_output'),
    (result(None), 'empty_output'),
    (result('{"SecurityAttributes": []}'), 'empty_output'),
    (result('{"SecurityAttributes": [{"HsiLevel": 1}]}'), 'empty_output'),
    (result('not json'), 'invalid_output'),
    (result('[]'), 'invalid_output'),
    (result('{"Devices": []}'), 'invalid_output'),
    (result('{"SecurityAttributes": {"a": 1}}'), 'invalid_output'),
    (result(b'\xff\xfe'), 'invalid_output'),
    (result(12), 'invalid_output'),
    (result(fixture('1.9.16'), exit_code=1), 'collection_failed'),
    (result(fixture('1.9.16'), exit_code=None), 'collection_failed'),
    (result(fixture('1.9.16'), exit_code=True), 'collection_failed'),
    (result(fixture('1.9.16'), permission_denied=True), 'permission_denied'),
    (result('', exit_code=1, error='Failed to connect: Permission denied'), 'permission_denied'),
    (result('', exit_code=1, error='polkit authentication is required'), 'permission_denied'),
    ('junk', 'collection_failed'),
])
def test_failures_are_distinct_and_never_pass(collection, status):
    report = classify(collection)
    assert report['status'] == status
    assert report['attributes'] == []
    assert report['summary']['counts']['passed'] == 0
    assert report['reason']


def test_stale_or_untimed_evidence_marks_every_attribute_stale():
    for observed in (NOW - hsi.DEFAULT_MAX_AGE - 1, None, NOW + 3600, True):
        report = classify(result(fixture('1.9.16'), observed_at=observed))
        assert report['status'] == 'stale'
        assert {a['status'] for a in report['attributes']} == {'stale'}
        assert report['summary']['counts']['passed'] == 0
    report = classify(result(fixture('1.9.16'), observed_at=NOW - 7200), max_age=3600)
    assert report['status'] == 'stale'
    assert by_id(report)['org.fwupd.hsi.Uefi.SecureBoot']['reported_status'] == 'passed'


def test_unknown_result_values_and_malformed_fields_are_unknown_not_pass():
    attrs = [
        {'AppstreamId': 'a', 'HsiLevel': 1},
        {'AppstreamId': 'b', 'HsiLevel': 1, 'HsiResult': 'quantum-safe'},
        {'AppstreamId': 'c', 'HsiLevel': True, 'HsiResult': 7, 'Flags': 'success'},
        {'AppstreamId': 'd', 'HsiLevel': 99, 'HsiResult': 'NOT-ENABLED', 'Created': '1'},
        {'AppstreamId': 'e', 'HsiResult': 'enabled', 'Flags': ['SUCCESS', 3, None]},
        'not-an-object',
    ]
    report = classify(result(json.dumps({'SecurityAttributes': attrs})))
    got = by_id(report)
    assert [got[k]['status'] for k in 'abcde'] == ['unknown', 'unknown', 'unknown', 'failed', 'passed']
    assert got['c']['hsi_level'] is None and got['c']['flags'] == []
    assert got['d']['hsi_level'] is None and got['d']['created_at'] is None
    assert got['d']['result'] == 'not-enabled'
    assert got['e']['flags'] == ['success']


def test_input_and_attribute_count_are_bounded():
    big = ' ' * (hsi.MAX_OUTPUT_BYTES + 1)
    assert classify(result(big))['status'] == 'too_large'
    assert classify(result(big.encode()))['status'] == 'too_large'
    many = [{'AppstreamId': f'id{i}', 'HsiResult': 'enabled', 'Flags': ['success']}
            for i in range(hsi.MAX_ATTRIBUTES + 5)]
    report = classify(result(json.dumps({'SecurityAttributes': many})))
    assert len(report['attributes']) == hsi.MAX_ATTRIBUTES and report['truncated'] is True
    assert classify(result(fixture('1.9.16')))['truncated'] is False
    long_id = 'x' * 5000
    one = classify(result(json.dumps({'SecurityAttributes': [{'AppstreamId': long_id}]})))
    assert len(one['attributes'][0]['appstream_id']) == hsi.MAX_TEXT
    deep = '[' * 100_000 + ']' * 100_000
    assert classify(result(deep))['status'] == 'invalid_output'


def test_hsi_string_and_version_are_validated():
    assert hsi.parse_hsi('HSI:0') == 'HSI:0'
    assert hsi.parse_hsi('HSI:2! (v1.9.16)') == 'HSI:2! (v1.9.16)'
    assert hsi.parse_hsi('HSI:INVALID:chassis') == 'HSI:INVALID:chassis'
    for bad in ('HSI:9', 'hsi:1', 'HSI:1; rm -rf /', '', None, 3):
        assert hsi.parse_hsi(bad) is None
    report = classify(result(fixture('1.9.16'), hsi='<script>', fwupd_version='v1.9.16'))
    assert report['hsi'] is None and report['fwupd_version'] == '1.9.16'
    assert classify(result(fixture('1.9.16'), fwupd_version='latest'))['fwupd_version'] is None


def test_module_is_pure():
    source = Path(hsi.__file__).read_text()
    for forbidden in ('import subprocess', 'import os', 'sqlalchemy', 'requests', 'open('):
        assert forbidden not in source
