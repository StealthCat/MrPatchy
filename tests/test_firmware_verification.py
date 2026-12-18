"""Firmware activation verification from fwupd evidence (#2308, part of #399)."""
import copy

from app import firmware_verification as fv

NOW = 1_800_000_000
SUBMITTED = NOW - 600
SHA1 = 'a' * 40
SHA256 = 'b' * 64
GUID = '2082b5e0-7a64-478a-b1b2-e3404fab6dad'


def before_device(**kw):
    raw = {'DeviceId': 'd' * 40, 'Guid': [GUID], 'Plugin': 'uefi_capsule',
           'Name': 'System Firmware', 'Version': '1.0', 'Flags': ['internal', 'updatable']}
    raw.update(kw)
    return raw


def operation(**kw):
    op = {'expected_version': '2.0', 'artifact_checksums': [SHA1, SHA256],
          'submitted_at': SUBMITTED, 'write_started': True, 'receipt_valid': True}
    op.update(kw)
    return op


def collection(devices, **kw):
    result = {'exit_code': 0, 'devices': {'Devices': devices}, 'observed_at': NOW - 60}
    result.update(kw)
    return result


def after_collection(**kw):
    return collection([before_device(Version='2.0', **kw)])


def history_row(**kw):
    """One row as ``fwupdmgr get-history --json`` serializes it."""
    row = {'DeviceId': 'd' * 40, 'Guid': [GUID], 'Plugin': 'uefi_capsule',
           'Name': 'System Firmware', 'Version': '1.0', 'Modified': SUBMITTED + 5,
           'Created': SUBMITTED - 86400,
           'UpdateState': 2, 'Flags': ['internal', 'updatable', 'historical'],
           'Releases': [{'Version': '2.0', 'Checksum': [SHA1]}]}
    release = kw.pop('release', None)
    row.update(kw)
    if release is not None:
        row['Releases'] = [dict(row['Releases'][0], **release)]
    return row


def verify(op=None, before=None, after=None, history=None, **kw):
    return fv.verify_activation(
        operation() if op is None else op,
        before_device() if before is None else before,
        after_collection() if after is None else after,
        collection([history_row()]) if history is None else history,
        now=NOW, **kw)


def test_matching_versions_do_not_prove_a_write():
    for value, status in [(False, 'failed'), (None, 'recovery_required'), (1, 'recovery_required')]:
        assert verify(op=operation(write_started=value))['outcome']['state'] == status


def test_native_id_cannot_override_conflicting_evidence():
    for fields in ({'Plugin': 'dfu'}, {'Guid': ['other']}):
        assert 'after_device_conflict' in verify(after=after_collection(**fields))['reasons']
        result = verify(history=collection([history_row(**fields)]))
        assert 'history_identity_conflict' in result['reasons']
        assert result['outcome']['state'] == 'recovery_required'
    assert 'history_timestamp_conflict' in verify(history=collection([history_row(Modified=NOW)]))['reasons']


def test_truncation_cannot_hide_pending_flags_or_duplicate_rows():
    for after in (after_collection(Flags=['internal'] * fv.MAX_FLAGS + ['needs-activation']),
                  collection([before_device(Version='2.0'), None]),
                  collection([before_device(Version='2.0')] * (fv.MAX_DEVICES + 1))):
        assert verify(after=after)['outcome']['state'] == 'recovery_required'


def test_fresh_history_success_and_running_version_verify():
    result = verify()
    assert result['outcome'] == {'state': 'succeeded', 'reason': 'verified'}
    assert result['reasons'] == []
    assert result['observation']['history_confirms'] is True
    evidence = result['evidence']
    assert evidence['after_match'] == 'device_id' and evidence['history_match'] == 'current'
    assert evidence['before']['version'] == '1.0' and evidence['after']['version'] == '2.0'
    assert evidence['history']['release_checksums'] == [SHA1]


def test_update_state_accepts_enum_integers_and_names_only():
    assert [fv.update_state(i) for i in range(6)] == list(fv.UPDATE_STATES)
    assert fv.update_state('Needs-Reboot') == 'needs-reboot'
    for bad in (6, -1, True, None, 'done', 2.0):
        assert fv.update_state(bad) is None


def test_history_needs_consistent_prior_version_time_status_and_digest():
    for row in (history_row(Version='0.9'), history_row(UpdateError='x' * 600),
                history_row(release={'Checksum': [SHA1, 'c' * 64]}),
                history_row(release={'Checksum': [SHA1] * (fv.MAX_CHECKSUMS + 1)})):
        result = verify(history=collection([row]))
        assert not result['observation']['history_confirms']
        assert result['outcome']['state'] == 'recovery_required'
    result = verify(history=collection([history_row(), history_row(Modified=None)]))
    assert 'history_time_unknown' in result['reasons']
    assert result['outcome']['state'] == 'recovery_required'


def test_earlier_install_of_same_version_does_not_confirm():
    result = verify(history=collection([history_row(Modified=SUBMITTED - 1)]))
    assert result['outcome']['state'] == 'recovery_required'
    assert 'history_entry_predates_submission' in result['reasons']
    assert result['observation']['history_confirms'] is False


def test_history_must_match_expected_version_and_artifact_checksum():
    wrong_version = verify(history=collection([history_row(release={'Version': '2.0.1'})]))
    assert 'history_version_mismatch' in wrong_version['reasons']
    assert wrong_version['outcome']['state'] == 'recovery_required'
    wrong_sum = verify(history=collection([history_row(release={'Checksum': ['c' * 40]})]))
    assert 'history_checksum_mismatch' in wrong_sum['reasons']
    assert wrong_sum['outcome']['state'] == 'recovery_required'
    no_sum = verify(history=collection([history_row(release={'Checksum': []})]))
    assert not no_sum['observation']['history_confirms']
    sha256_only = verify(op=operation(artifact_checksums=[SHA256]))
    assert sha256_only['outcome']['state'] == 'recovery_required'
    matched_256 = verify(op=operation(artifact_checksums=[SHA256]),
                         history=collection([history_row(release={'Checksum': [SHA256.upper()]})]))
    assert matched_256['outcome']['state'] == 'succeeded'


def test_pending_and_needs_reboot_history_is_pending_activation_not_success():
    for state in (1, 4, 'needs-reboot'):
        result = verify(history=collection([history_row(UpdateState=state)]),
                        after=collection([before_device()]))
        assert result['outcome']['state'] == 'pending_activation'
        assert result['observation']['history_confirms'] is False
        assert 'running_version_mismatch' not in result['reasons']


def test_needs_activation_flag_is_pending_even_with_history_success():
    result = verify(after=collection([before_device(Version='2.0',
                                                    Flags=['updatable', 'needs-activation'])]))
    assert result['outcome']['state'] == 'pending_activation'
    assert 'after_device_needs-activation' in result['reasons']


def test_apply_method_flags_do_not_hold_a_verified_capsule_update_pending():
    # UEFI capsule devices always carry needs-reboot; it says how firmware is
    # applied, not that this install still waits for a reboot.
    for flag in ('needs-reboot', 'needs-shutdown'):
        result = verify(after=collection([before_device(Version='2.0',
                                                        Flags=['internal', 'updatable', flag])]))
        assert result['outcome'] == {'state': 'succeeded', 'reason': 'verified'}, flag


def test_failed_history_after_write_requires_recovery_with_bounded_error():
    for state, name in ((3, 'failed'), (5, 'failed-transient')):
        result = verify(history=collection([history_row(UpdateState=state, UpdateError='AC power required')]),
                        after=collection([before_device()]))
        assert result['outcome']['state'] == 'recovery_required'
        assert f'history_{name}' in result['reasons']
        assert result['evidence']['history']['update_error'] == 'AC power required'
    overlong = verify(history=collection([history_row(UpdateState=3, UpdateError='x' * 600)]))
    assert overlong['evidence']['history']['update_error'] is None


def test_unknown_or_omitted_history_state_never_confirms():
    row = history_row()
    del row['UpdateState']
    result = verify(history=collection([row]))
    assert 'history_state_unknown' in result['reasons']
    assert result['outcome']['state'] == 'recovery_required'
    assert 'history_state_unknown' in verify(history=collection([history_row(UpdateState=9)]))['reasons']


def test_changed_device_id_matches_only_one_device_with_shared_guid_and_plugin():
    renamed = collection([before_device(DeviceId='e' * 40, Version='2.0')])
    result = verify(after=renamed, history=collection([history_row(DeviceId='e' * 40)]))
    assert result['outcome']['state'] == 'succeeded'
    assert result['evidence']['after_match'] == 'guid'
    assert result['evidence']['before']['device_id'] == 'd' * 40
    assert result['evidence']['after']['device_id'] == 'e' * 40

    other_plugin = collection([before_device(DeviceId='e' * 40, Version='2.0', Plugin='dfu')])
    missing = verify(after=other_plugin)
    assert missing['evidence']['after_match'] == 'missing'
    assert missing['outcome'] == {'state': 'recovery_required', 'reason': 'device_missing'}

    no_plugin_before = verify(before=before_device(Plugin=None), after=renamed)
    assert no_plugin_before['evidence']['after_match'] == 'missing'

    two = collection([before_device(DeviceId='e' * 40, Version='2.0'),
                      before_device(DeviceId='f' * 40, Version='2.0')])
    ambiguous = verify(after=two)
    assert ambiguous['evidence']['after_match'] == 'ambiguous'
    assert 'after_device_ambiguous' in ambiguous['reasons']
    assert ambiguous['outcome']['state'] == 'recovery_required'


def test_duplicate_native_id_is_ambiguous():
    result = verify(after=collection([before_device(Version='2.0'), before_device(Version='2.0')]))
    assert result['evidence']['after_match'] == 'ambiguous'
    assert result['outcome']['reason'] == 'device_missing'


def test_unreachable_device_is_not_present():
    result = verify(after=collection([before_device(Version='2.0', Flags=['updatable', 'unreachable'])]))
    assert result['observation']['device_present'] is False
    assert 'after_device_unreachable' in result['reasons']
    assert result['outcome'] == {'state': 'recovery_required', 'reason': 'device_missing'}


def test_ambiguous_current_history_rows_never_confirm():
    rows = [history_row(), history_row(DeviceId='e' * 40, UpdateState=3)]
    result = verify(history=collection(rows))
    assert 'history_ambiguous' in result['reasons']
    assert result['outcome']['state'] == 'recovery_required'


def test_history_for_another_device_is_missing():
    other = history_row(DeviceId='9' * 40, Guid=['00000000-0000-0000-0000-000000000000'])
    result = verify(history=collection([other]))
    assert 'history_entry_missing' in result['reasons']
    assert result['outcome']['state'] == 'recovery_required'


def test_running_version_must_match_expected():
    result = verify(after=collection([before_device(Version='1.0')]))
    assert 'running_version_mismatch' in result['reasons']
    assert result['outcome']['state'] == 'recovery_required'


def test_unusable_collections_are_named_and_never_verify():
    cases = {
        'missing': None,
        'failed': collection([], exit_code=1),
        'time_unknown': collection([], observed_at=None),
        'predates_submission': collection([], observed_at=SUBMITTED - 1),
        'stale': collection([], observed_at=NOW - fv.DEFAULT_MAX_AGE - 1),
        'malformed': {'exit_code': 0, 'devices': {'Devices': 'x'}, 'observed_at': NOW},
    }
    for problem, bad in cases.items():
        for which in ('after', 'history'):
            kwargs = {which: bad if bad is not None else 'absent'}
            if problem == 'stale':
                # Submitted long ago, so staleness is not also pre-submission.
                kwargs['op'] = operation(submitted_at=NOW - 2 * fv.DEFAULT_MAX_AGE)
            result = verify(**kwargs)
            assert f'{which}_collection_{problem}' in result['reasons'], (which, problem)
            assert result['outcome']['state'] == 'recovery_required', (which, problem)
    future = verify(after=collection([before_device(Version='2.0')], observed_at=NOW + 5))
    assert 'after_collection_stale' in future['reasons']
    boolean_exit = verify(history=collection([history_row()], exit_code=False))
    assert 'history_collection_failed' in boolean_exit['reasons']


def test_unverified_operation_without_a_started_write_is_not_executed():
    result = verify(op=operation(write_started=False), after=collection([before_device()]),
                    history=collection([]))
    assert result['outcome'] == {'state': 'failed', 'reason': 'not_executed'}


def test_unknown_write_state_is_treated_as_started():
    result = verify(op=operation(write_started=None), after=collection([before_device()]),
                    history=collection([]))
    assert 'write_started_unknown' in result['reasons']
    assert result['outcome']['state'] == 'recovery_required'


def test_missing_receipt_blocks_success():
    result = verify(op=operation(receipt_valid=None))
    assert 'receipt_missing_or_malformed' in result['reasons']
    assert result['outcome']['state'] == 'recovery_required'


def test_malformed_operation_and_before_device():
    assert verify(op='x')['outcome']['state'] == 'recovery_required'
    bad = verify(op=operation(expected_version=' ', artifact_checksums=['zz'], submitted_at=True))
    assert {'expected_version_missing', 'artifact_checksum_missing',
            'submitted_at_missing'} <= set(bad['reasons'])
    assert bad['outcome']['state'] == 'recovery_required'
    no_before = verify(before={'Name': 'no identity'})
    assert 'before_device_malformed' in no_before['reasons']
    assert no_before['outcome']['state'] == 'recovery_required'


def test_overlong_version_is_never_truncated_into_a_match():
    long_version = '2.0' + 'x' * fv.MAX_TEXT
    result = verify(op=operation(expected_version=long_version),
                    after=collection([before_device(Version=long_version)]),
                    history=collection([history_row(release={'Version': long_version})]))
    assert result['outcome']['state'] == 'recovery_required'
    assert 'expected_version_missing' in result['reasons']


def test_inputs_are_not_mutated():
    op, before, after, history = (operation(), before_device(), after_collection(),
                                  collection([history_row()]))
    snapshot = copy.deepcopy((op, before, after, history))
    fv.verify_activation(op, before, after, history, now=NOW)
    assert (op, before, after, history) == snapshot
