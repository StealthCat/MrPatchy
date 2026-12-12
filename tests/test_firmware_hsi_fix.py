"""Contract tests for the pure fwupd security-fix/undo preview (#2336, part of #401)."""
import copy
import json
from pathlib import Path

import pytest

from app import firmware_hsi as hsi
from app import firmware_hsi_fix as fix

NOW = 1_800_000_000.0
FIXTURES = Path(__file__).parent / 'fixtures'
IOMMU = 'org.fwupd.hsi.Iommu'
SECURE_BOOT = 'org.fwupd.hsi.Uefi.SecureBoot'


def raw(version='1.9.16'):
    return json.loads((FIXTURES / f'fwupd_security_{version}.json').read_text())


def collect(payload=None, **kw):
    r = {'tool_present': True, 'exit_code': 0,
         'output': json.dumps(raw() if payload is None else payload),
         'observed_at': NOW - 60, 'hsi': 'HSI:1! (v1.9.16)', 'fwupd_version': '1.9.16'}
    r.update(kw)
    return hsi.classify_collection(r, now=NOW)


def with_attr(appstream_id, **changes):
    payload = raw()
    for a in payload['SecurityAttributes']:
        if a['AppstreamId'] == appstream_id:
            a.update(changes)
    return payload


def fixed_iommu():
    """The IOMMU attribute after a successful fix, now able to undo."""
    return collect(with_attr(IOMMU, HsiResult='enabled', Flags=['success', 'can-undo']))


def preview(collection, appstream_id=IOMMU, action='fix', **kw):
    kw.setdefault('privileged', True)
    return fix.preview(collection, appstream_id, action, now=NOW, **kw)


def recheck(bound, collection, **kw):
    kw.setdefault('privileged', True)
    return fix.recheck(bound, collection, now=NOW, **kw)


def test_fix_on_failing_attribute_with_can_fix_is_ready_and_bound():
    result = preview(collect())
    assert result['state'] == 'ready' and result['reasons'] == []
    assert result['authorizes_change'] is False
    assert result['lowers_protection'] is False
    assert result['reboot_may_be_required'] is True
    assert result['verification'] == 'reread_after_reboot'
    assert result['high_impact'] is False
    binding = result['binding']
    assert binding['action'] == 'fix'
    assert binding['attribute'] == {'appstream_id': IOMMU, 'result': 'not-found',
                                    'flags': ['action-config-fw', 'can-fix'],
                                    'hsi_level': 3, 'plugin': 'iommu'}
    assert binding['hsi'] == 'HSI:1! (v1.9.16)' and binding['fwupd_version'] == '1.9.16'
    assert len(binding['binding_sha256']) == 64
    assert result['current']['status'] == 'failed'


def test_undo_lowers_protection_and_requires_can_undo():
    result = preview(fixed_iommu(), action='undo')
    assert result['state'] == 'ready'
    assert result['lowers_protection'] is True and result['authorizes_change'] is False
    assert 'action_not_supported' in preview(collect(), action='undo')['reasons']


@pytest.mark.parametrize('appstream_id,reason', [
    ('org.fwupd.hsi.Kernel.Lockdown', 'action_not_supported'),  # failed, no can-fix
    ('org.fwupd.hsi.SuspendToIdle', 'already_passing'),
    ('org.fwupd.hsi.Tpm.ReconstructionPcr0', 'attribute_unknown'),
    ('org.fwupd.hsi.EncryptedRam', 'attribute_unknown'),  # unsupported is not a failure to fix
    ('org.fwupd.hsi.Missing', 'attribute_not_reported'),
])
def test_ineligible_attributes_are_blocked(appstream_id, reason):
    result = preview(collect(), appstream_id)
    assert result['state'] == 'blocked' and reason in result['reasons']
    assert 'binding' not in result and result['authorizes_change'] is False


def test_undo_of_a_failing_attribute_has_nothing_to_undo():
    payload = with_attr(IOMMU, Flags=['can-undo'])
    assert 'nothing_to_undo' in preview(collect(payload), action='undo')['reasons']


def test_missing_privileges_block_and_reasons_accumulate():
    result = preview(collect(), 'org.fwupd.hsi.Kernel.Lockdown', privileged=False)
    assert result['reasons'] == ['action_not_supported', 'missing_privileges']
    assert 'missing_privileges' in preview(collect(), privileged='yes')['reasons']


def test_high_impact_attribute_needs_recovery_prerequisites():
    payload = with_attr(SECURE_BOOT, HsiResult='not-enabled', Flags=['can-fix'])
    blocked = preview(collect(payload), SECURE_BOOT)
    assert blocked['high_impact'] is True
    assert blocked['reasons'] == ['recovery_prerequisites_missing']
    assert preview(collect(payload), SECURE_BOOT, recovery_ready=True)['state'] == 'ready'
    for appstream_id in ('org.fwupd.hsi.Tpm.Version20', 'org.fwupd.hsi.Spi.Bioswe',
                         'org.fwupd.hsi.IntelBootguard.Enabled', 'org.fwupd.hsi.Mei.Version'):
        assert fix.is_high_impact(appstream_id)
    assert not fix.is_high_impact(IOMMU)


@pytest.mark.parametrize('kw,reason', [
    ({'tool_present': False}, 'evidence_unavailable'),
    ({'permission_denied': True}, 'evidence_unavailable'),
    ({'exit_code': 1}, 'evidence_unavailable'),
    ({'output': ''}, 'evidence_unavailable'),
    ({'observed_at': NOW - 30 * 86400}, 'evidence_stale'),
    ({'observed_at': None}, 'evidence_stale'),
])
def test_unavailable_or_stale_evidence_never_previews_ready(kw, reason):
    result = preview(collect(**kw))
    assert result['state'] == 'blocked' and reason in result['reasons']


def test_reported_collection_older_than_max_age_at_preview_time_is_stale():
    collection = collect()
    result = fix.preview(collection, IOMMU, 'fix', privileged=True, now=NOW + 8 * 86400)
    assert 'evidence_stale' in result['reasons']


@pytest.mark.parametrize('collection', [None, 'x', [], {'status': 'reported'}])
def test_malformed_collection_fails_closed(collection):
    assert preview(collection)['state'] == 'blocked'


def test_duplicate_attribute_ids_are_ambiguous():
    payload = raw()
    payload['SecurityAttributes'].append(copy.deepcopy(
        next(a for a in payload['SecurityAttributes'] if a['AppstreamId'] == IOMMU)))
    assert 'attribute_not_reported' in preview(collect(payload))['reasons']


@pytest.mark.parametrize('action', ['install', 'FIX', None, 'security-fix'])
def test_unknown_actions_fail_closed(action):
    result = preview(collect(), action=action)
    assert result['state'] == 'blocked' and 'unsupported_action' in result['reasons']
    assert result['action'] is None and result['lowers_protection'] is False


@pytest.mark.parametrize('appstream_id', [None, '', 5])
def test_missing_attribute_id_fails_closed(appstream_id):
    result = preview(collect(), appstream_id)
    assert result['state'] == 'blocked' and 'attribute_not_reported' in result['reasons']


def test_recheck_with_identical_fresh_reread_stays_ready():
    bound = preview(collect())
    reread = collect(observed_at=NOW - 5)  # a later collection time is not a change
    result = recheck(bound, reread)
    assert result['state'] == 'ready'
    assert result['binding'] == bound['binding'] and result['authorizes_change'] is False


@pytest.mark.parametrize('payload,kw', [
    (with_attr(IOMMU, HsiResult='not-enabled'), {}),
    (with_attr(IOMMU, Flags=['action-config-fw', 'can-fix', 'runtime-issue']), {}),
    (with_attr(IOMMU, HsiLevel=2), {}),
    (with_attr(IOMMU, Plugin='other'), {}),
    (None, {'hsi': 'HSI:2! (v1.9.16)'}),
    (None, {'fwupd_version': '1.9.17'}),
])
def test_recheck_requires_rereview_when_evidence_changed(payload, kw):
    bound = preview(collect())
    result = recheck(bound, collect(payload, **kw))
    assert result['state'] == 'rereview' and result['reasons'] == ['attribute_changed']
    assert 'binding' not in result


@pytest.mark.parametrize('payload,kw,reason', [
    (with_attr(IOMMU, HsiResult='enabled', Flags=['success', 'can-fix']), {}, 'already_passing'),
    (with_attr(IOMMU, Flags=['action-config-fw']), {}, 'action_not_supported'),
    (None, {'observed_at': NOW - 30 * 86400}, 'evidence_stale'),
    (None, {'permission_denied': True}, 'evidence_unavailable'),
])
def test_recheck_requires_rereview_when_no_longer_eligible(payload, kw, reason):
    bound = preview(collect())
    result = recheck(bound, collect(payload, **kw))
    assert result['state'] == 'rereview' and reason in result['reasons']


def test_recheck_requires_rereview_without_privileges_or_recovery():
    assert recheck(preview(collect()), collect(), privileged=False)['reasons'] == [
        'missing_privileges']
    payload = with_attr(SECURE_BOOT, HsiResult='not-enabled', Flags=['can-fix'])
    bound = preview(collect(payload), SECURE_BOOT, recovery_ready=True)
    assert recheck(bound, collect(payload))['reasons'] == ['recovery_prerequisites_missing']
    assert recheck(bound, collect(payload), recovery_ready=True)['state'] == 'ready'


@pytest.mark.parametrize('mutate', [
    lambda b: b['binding'].update(action='undo'),
    lambda b: b['binding']['attribute'].update(appstream_id='org.fwupd.hsi.Kernel.Lockdown'),
    lambda b: b['binding'].update(binding_sha256='0' * 64),
    lambda b: b.pop('binding'),
    lambda b: b.update(binding='x'),
])
def test_recheck_rejects_tampered_bindings(mutate):
    bound = copy.deepcopy(preview(collect()))
    mutate(bound)
    result = recheck(bound, collect())
    assert result['state'] == 'rereview' and result['reasons'] == ['binding_invalid']
    assert result['authorizes_change'] is False


@pytest.mark.parametrize('bound', [None, 'x', {}, {'binding': None}])
def test_recheck_rejects_malformed_previews(bound):
    assert recheck(bound, collect())['reasons'] == ['binding_invalid']


def test_blocked_preview_cannot_be_rechecked_into_ready():
    blocked = preview(collect(), privileged=False)
    assert recheck(blocked, collect())['reasons'] == ['binding_invalid']


def test_fwupd_1_7_attributes_without_can_flags_never_preview_ready():
    r = {'tool_present': True, 'exit_code': 0,
         'output': (FIXTURES / 'fwupd_security_1.7.9.json').read_text(),
         'observed_at': NOW - 60, 'hsi': 'HSI:1', 'fwupd_version': '1.7.9'}
    collection = hsi.classify_collection(r, now=NOW)
    for attribute in collection['attributes']:
        for action in fix.ACTIONS:
            result = preview(collection, attribute['appstream_id'], action, recovery_ready=True)
            assert result['state'] == 'blocked'


def test_every_reason_is_declared():
    seen = set()
    for appstream_id in ('org.fwupd.hsi.Kernel.Lockdown', 'org.fwupd.hsi.SuspendToIdle',
                         'org.fwupd.hsi.Tpm.ReconstructionPcr0', 'org.fwupd.hsi.Missing',
                         SECURE_BOOT, IOMMU):
        for action in (*fix.ACTIONS, 'bogus'):
            seen.update(preview(collect(), appstream_id, action, privileged=False)['reasons'])
    assert seen <= set(fix.REASONS)


def test_collection_status_is_trusted_over_a_recent_timestamp():
    for status in ('stale', 'collection_failed', None):
        collection = {**collect(), 'status': status}
        assert preview(collection)['state'] == 'blocked'
