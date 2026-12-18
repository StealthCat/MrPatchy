"""Contract tests for the approved HSI baseline drift contract (#2310, part of #401)."""
import copy
import json
from pathlib import Path

import pytest

from app import firmware_hsi as hsi
from app import firmware_hsi_baseline as hb

NOW = 1_800_000_000.0
FIXTURES = Path(__file__).parent / 'fixtures'
BOOT = 'org.fwupd.hsi.Uefi.SecureBoot'
IOMMU = 'org.fwupd.hsi.Iommu'
PCR0 = 'org.fwupd.hsi.Tpm.ReconstructionPcr0'
RAM = 'org.fwupd.hsi.EncryptedRam'
LOCKDOWN = 'org.fwupd.hsi.Kernel.Lockdown'
IDLE = 'org.fwupd.hsi.SuspendToIdle'


def payload(version='1.9.16'):
    return json.loads((FIXTURES / f'fwupd_security_{version}.json').read_text())


def attr_list(data):
    return data['SecurityAttributes' if 'SecurityAttributes' in data else 'HostSecurityAttributes']


def report(data=None, *, observed_at=NOW - 60, hsi_id='HSI:1! (v1.9.16)', fwupd='1.9.16'):
    data = payload() if data is None else data
    return hsi.classify_collection({
        'tool_present': True, 'exit_code': 0, 'output': json.dumps(data),
        'observed_at': observed_at, 'hsi': hsi_id, 'fwupd_version': fwupd}, now=NOW)


def mutate(attr_id, *, flags=None, result=hsi, drop=False):
    data = payload()
    attrs = attr_list(data)
    for item in list(attrs):
        if item['AppstreamId'] == attr_id:
            if drop:
                attrs.remove(item)
            else:
                if flags is not None:
                    item['Flags'] = flags
                if result is not hsi:
                    item['HsiResult'] = result
    return data


def approve(rep=None, **kw):
    args = {'approved_by': 'admin', 'reason': 'reviewed platform state', 'approved_at': NOW}
    args.update(kw)
    return hb.create_baseline(report() if rep is None else rep, **args)


@pytest.fixture
def baseline():
    created = approve()
    assert created['accepted'] is True
    return created['baseline']


def by_id(result):
    return {c['appstream_id']: c for c in result['changes']}


# --- baseline creation -------------------------------------------------------

def test_baseline_binds_attributes_versions_approval_and_digest(baseline):
    assert baseline['contract_version'] == hb.CONTRACT_VERSION
    assert baseline['hsi_contract_version'] == hsi.CONTRACT_VERSION
    assert baseline['hsi'] == 'HSI:1! (v1.9.16)' and baseline['fwupd_version'] == '1.9.16'
    assert baseline['observed_at'] == NOW - 60
    assert baseline['approved_by'] == 'admin' and baseline['approved_at'] == NOW
    assert baseline['attributes'][BOOT] == {
        'status': 'passed', 'result': 'enabled', 'hsi_level': 1, 'plugin': 'uefi_capsule',
        'result_success': 'enabled', 'rule_version': None}
    assert {k: v['status'] for k, v in baseline['attributes'].items()} == {
        BOOT: 'passed', IOMMU: 'failed', PCR0: 'unknown', RAM: 'unsupported',
        LOCKDOWN: 'failed', IDLE: 'passed'}
    assert len(baseline['digest']) == 64 and hb.verify_baseline(baseline) is None


def test_baseline_digest_is_deterministic_and_ignores_approval_text():
    a = approve()['baseline']
    b = approve(approved_by='other', reason='another reason', approved_at=NOW + 5)['baseline']
    assert a['digest'] == b['digest']
    assert approve(report(hsi_id='HSI:2'))['baseline']['digest'] != a['digest']


def test_fwupd_1_7_reports_can_be_baselined():
    rep = hsi.classify_collection({
        'tool_present': True, 'exit_code': 0, 'output': json.dumps(payload('1.7.9')),
        'observed_at': NOW - 60, 'hsi': 'HSI:1', 'fwupd_version': '1.7.9'}, now=NOW)
    created = approve(rep)
    assert created['accepted'] and len(created['baseline']['attributes']) == 6


@pytest.mark.parametrize('collection, needle', [
    ({'tool_present': False}, 'missing_tool'),
    ({'tool_present': True, 'exit_code': 0, 'output': '', 'observed_at': NOW}, 'empty_output'),
    ({'tool_present': True, 'exit_code': 1, 'error': 'Permission denied',
      'observed_at': NOW}, 'permission_denied'),
    ({'tool_present': True, 'exit_code': 0, 'output': '{', 'observed_at': NOW}, 'invalid_output'),
    ({'tool_present': True, 'exit_code': 2, 'observed_at': NOW}, 'collection_failed'),
])
def test_failed_collections_are_never_baselined(collection, needle):
    created = approve(hsi.classify_collection(collection, now=NOW))
    assert created['accepted'] is False and created['baseline'] is None
    assert needle in created['reason'] and created['authorizes_change'] is False


def test_stale_and_truncated_reports_are_refused():
    stale = approve(report(observed_at=NOW - hsi.DEFAULT_MAX_AGE - 1))
    assert stale['accepted'] is False and 'stale' in stale['reason']
    truncated = dict(report(), truncated=True)
    assert approve(truncated)['reason'] == 'host security report was truncated'


@pytest.mark.parametrize('bad', [None, 'x', {}, {'contract_version': 99, 'status': 'reported'}])
def test_malformed_reports_are_refused(bad):
    created = hb.create_baseline(bad, approved_by='admin', reason='r', approved_at=NOW)
    assert created['accepted'] is False and created['baseline'] is None


def test_malformed_attribute_is_refused():
    rep = report()
    rep['attributes'][0] = dict(rep['attributes'][0], status='great')
    assert approve(rep)['reason'] == 'host security report has a malformed attribute'


@pytest.mark.parametrize('field, value', [
    ('approved_by', ''), ('approved_by', None), ('reason', '   '), ('reason', 5),
    ('approved_at', None), ('approved_at', True), ('approved_at', '2026'),
])
def test_explicit_approval_is_required(field, value):
    created = approve(**{field: value})
    assert created['accepted'] is False and 'required' in created['reason']


# --- comparison --------------------------------------------------------------

def test_identical_report_is_unchanged_and_needs_no_review(baseline):
    result = hb.compare(baseline, report())
    assert result['status'] == 'unchanged' and result['requires_review'] is False
    assert result['counts']['unchanged'] == 6 and result['baseline_digest'] == baseline['digest']
    assert result['hsi']['direction'] == 'same' and result['fwupd_version_changed'] is False
    assert result['authorizes_change'] is False and 'not proof' in result['disclaimer']


def test_compare_never_learns_or_mutates_the_baseline(baseline):
    before = copy.deepcopy(baseline)
    result = hb.compare(baseline, report(mutate(BOOT, flags=[], result='not-enabled')))
    assert baseline == before
    assert 'baseline' not in result and result['status'] == 'drifted'
    # Comparing again still reports the same drift: nothing was adopted.
    assert hb.compare(baseline, report(mutate(BOOT, flags=[], result='not-enabled')))['counts'] \
        == result['counts']


def test_passed_to_failed_is_a_regression(baseline):
    change = by_id(hb.compare(baseline, report(mutate(BOOT, flags=[], result='not-enabled'))))[BOOT]
    assert change['kind'] == 'regressed' and change['requires_review'] is True
    assert change['before']['status'] == 'passed' and change['after']['status'] == 'failed'
    assert change['result_changed'] is True


def test_unknown_to_failed_is_a_regression(baseline):
    change = by_id(hb.compare(baseline, report(mutate(PCR0, flags=[], result='not-valid'))))[PCR0]
    assert change['kind'] == 'regressed' and change['requires_review'] is True


def test_failed_to_passed_is_an_improvement_without_review(baseline):
    result = hb.compare(baseline, report(mutate(IOMMU, flags=['success'], result='enabled')))
    assert result['status'] == 'drifted' and result['requires_review'] is False
    assert by_id(result)[IOMMU]['kind'] == 'improved'


@pytest.mark.parametrize('attr, flags, result', [
    (BOOT, ['missing-data'], None),         # passed -> unknown
    (BOOT, [], 'not-supported'),            # passed -> unsupported
    (IOMMU, ['missing-data'], 'not-found'),  # failed -> unknown
])
def test_decisive_to_gap_is_coverage_loss_never_a_pass(baseline, attr, flags, result):
    out = hb.compare(baseline, report(mutate(attr, flags=flags, result=result)))
    change = by_id(out)[attr]
    assert change['kind'] == 'coverage_lost' and change['requires_review'] is True
    assert out['status'] == 'drifted' and out['requires_review'] is True


def test_removed_attribute_is_coverage_loss(baseline):
    change = by_id(hb.compare(baseline, report(mutate(IDLE, drop=True))))[IDLE]
    assert change['kind'] == 'coverage_lost' and change['after'] is None
    assert change['requires_review'] is True


def test_removed_obsoleted_attribute_is_not_a_loss():
    data = mutate(IDLE, flags=['obsoleted', 'success'])
    created = approve(report(data))['baseline']
    assert created['attributes'][IDLE]['status'] == 'not_applicable'
    result = hb.compare(created, report(mutate(IDLE, drop=True)))
    assert by_id(result)[IDLE]['kind'] == 'unchanged' and result['requires_review'] is False


def test_decisive_to_not_applicable_is_a_reviewed_change(baseline):
    change = by_id(hb.compare(baseline, report(mutate(BOOT, flags=['obsoleted']))))[BOOT]
    assert change['kind'] == 'changed' and change['requires_review'] is True


def test_gap_to_gap_is_a_change_without_review(baseline):
    change = by_id(hb.compare(baseline, report(mutate(PCR0, flags=[], result='not-supported'))))[PCR0]
    assert change['kind'] == 'changed' and change['requires_review'] is False


def test_added_attribute_needs_review_unless_it_passed(baseline):
    data = payload()
    attr_list(data).append({'AppstreamId': 'org.fwupd.hsi.New', 'HsiResult': 'not-locked',
                            'HsiLevel': 2, 'Flags': []})
    attr_list(data).append({'AppstreamId': 'org.fwupd.hsi.Good', 'HsiResult': 'locked',
                            'HsiLevel': 2, 'Flags': ['success']})
    changes = by_id(hb.compare(baseline, report(data)))
    assert changes['org.fwupd.hsi.New']['kind'] == 'added'
    assert changes['org.fwupd.hsi.New']['requires_review'] is True
    assert changes['org.fwupd.hsi.Good']['kind'] == 'added'
    assert changes['org.fwupd.hsi.Good']['requires_review'] is False


def test_result_change_within_the_same_status_is_drift_without_review(baseline):
    result = hb.compare(baseline, report(mutate(BOOT, result='locked')))
    change = by_id(result)[BOOT]
    assert change['kind'] == 'unchanged' and change['result_changed'] is True
    assert result['status'] == 'drifted' and result['requires_review'] is False


@pytest.mark.parametrize('after, direction, review', [
    ('HSI:0', 'lower', True), ('HSI:2', 'higher', False), ('HSI:1', 'same', False),
    ('HSI:INVALID', 'unknown', True), (None, 'unknown', True),
])
def test_hsi_level_direction(baseline, after, direction, review):
    result = hb.compare(baseline, report(hsi_id=after))
    assert result['hsi']['direction'] == direction
    assert result['requires_review'] is review
    # A missing HSI or changed suffix cannot be shown as a baseline match.
    assert result['status'] == 'drifted'


def test_fwupd_version_change_is_reported(baseline):
    result = hb.compare(baseline, report(fwupd='2.0.1'))
    assert result['fwupd_version_changed'] is True and result['status'] == 'drifted'


def test_stale_report_is_not_comparable_and_never_unchanged(baseline):
    result = hb.compare(baseline, report(observed_at=NOW - hsi.DEFAULT_MAX_AGE - 1))
    assert result['status'] == 'not_comparable' and 'stale' in result['reason']
    assert result['changes'] == [] and result['requires_review'] is True


@pytest.mark.parametrize('collection', [
    {'tool_present': False},
    {'tool_present': True, 'exit_code': 1, 'error': 'not authorized', 'observed_at': NOW},
    {'tool_present': True, 'exit_code': 0, 'output': '{"SecurityAttributes": []}',
     'observed_at': NOW},
])
def test_failed_collections_are_not_comparable(baseline, collection):
    result = hb.compare(baseline, hsi.classify_collection(collection, now=NOW))
    assert result['status'] == 'not_comparable' and result['requires_review'] is True


def test_truncated_report_is_incomplete_and_claims_no_removal(baseline):
    rep = dict(report(mutate(IDLE, drop=True)), truncated=True)
    result = hb.compare(baseline, rep)
    assert result['status'] == 'incomplete' and result['requires_review'] is True
    assert IDLE not in by_id(result)


def test_no_baseline():
    result = hb.compare(None, report())
    assert result['status'] == 'no_baseline' and result['requires_review'] is False


@pytest.mark.parametrize('tamper', [
    lambda b: b['attributes'][IOMMU].update(status='passed'),
    lambda b: b.update(hsi='HSI:5'),
    lambda b: b.update(observed_at=NOW),
    lambda b: b.update(digest='0' * 64),
    lambda b: b['attributes'].pop(IOMMU),
])
def test_tampered_baseline_fails_closed(baseline, tamper):
    tamper(baseline)
    result = hb.compare(baseline, report())
    assert result['status'] == 'invalid_baseline' and result['requires_review'] is True
    assert result['changes'] == [] and result['baseline_digest'] is None


@pytest.mark.parametrize('tamper, needle', [
    (lambda b: b.update(contract_version=hb.CONTRACT_VERSION + 1), 'contract version'),
    (lambda b: b.update(hsi_contract_version=2), 'host security contract'),
    (lambda b: b.update(attributes={}), 'no attributes'),
    (lambda b: b['attributes'][IOMMU].update(extra=1), 'malformed attribute'),
    (lambda b: b['attributes'][IOMMU].update(status='fine'), 'malformed attribute'),
    (lambda b: b.update(approved_by=''), 'approval'),
])
def test_baseline_verification_reasons(baseline, tamper, needle):
    tamper(baseline)
    assert needle in hb.verify_baseline(baseline)


@pytest.mark.parametrize('bad', ['x', [], {'contract_version': 1}])
def test_malformed_baseline_is_invalid(bad):
    assert hb.compare(bad, report())['status'] == 'invalid_baseline'


# --- reset -------------------------------------------------------------------

def test_reset_keeps_before_after_evidence_and_audit(baseline):
    rep = report(mutate(BOOT, flags=[], result='not-enabled'), hsi_id='HSI:0')
    out = hb.reset_baseline(baseline, rep, approved_by='admin2', reason='accepted after review',
                            approved_at=NOW + 10)
    assert out['accepted'] is True and out['replaces'] == baseline['digest']
    assert out['baseline']['digest'] != baseline['digest']
    assert out['baseline']['attributes'][BOOT]['status'] == 'failed'
    assert out['drift_at_reset']['status'] == 'drifted'
    assert by_id(out['drift_at_reset'])[BOOT]['kind'] == 'regressed'
    assert out['audit'] == {
        'action': 'firmware.hsi_baseline.reset', 'actor': 'admin2',
        'reason': 'accepted after review', 'at': NOW + 10,
        'digest': out['baseline']['digest'], 'replaces': baseline['digest'],
        'previous_status': 'drifted', 'previous_counts': out['drift_at_reset']['counts']}
    assert out['authorizes_change'] is False
    # The new baseline compares clean against the report it approved.
    assert hb.compare(out['baseline'], rep)['status'] == 'unchanged'


def test_first_baseline_audit_is_a_create():
    out = hb.reset_baseline(None, report(), approved_by='admin', reason='initial',
                            approved_at=NOW)
    assert out['accepted'] and out['replaces'] is None and out['drift_at_reset'] is None
    assert out['audit']['action'] == 'firmware.hsi_baseline.create'


def test_reset_over_an_invalid_baseline_does_not_claim_to_replace_it(baseline):
    baseline['digest'] = '0' * 64
    out = hb.reset_baseline(baseline, report(), approved_by='admin', reason='repair',
                            approved_at=NOW)
    assert out['accepted'] and out['replaces'] is None
    assert out['audit']['previous_status'] == 'invalid_baseline'


@pytest.mark.parametrize('kw', [{'approved_by': ''}, {'reason': ''}])
def test_reset_requires_explicit_approval(baseline, kw):
    args = {'approved_by': 'admin', 'reason': 'r', 'approved_at': NOW, **kw}
    out = hb.reset_baseline(baseline, report(), **args)
    assert out['accepted'] is False and out['audit'] is None and out['replaces'] is None


def test_reset_refuses_a_stale_report(baseline):
    out = hb.reset_baseline(baseline, report(observed_at=NOW - hsi.DEFAULT_MAX_AGE - 1),
                            approved_by='admin', reason='r', approved_at=NOW)
    assert out['accepted'] is False and 'stale' in out['reason']
