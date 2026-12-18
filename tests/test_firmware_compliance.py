"""Firmware compliance report contract (#2304, part of #400)."""
from app import firmware_compliance as fc
from app import firmware_inventory as fw
from app import firmware_policy as fp

NOW = 2_000_000.0
DAY = 24 * 3600


def dev(device_id, version, *, flags=('updatable',), releases=(), state=None, name=None):
    raw = {'DeviceId': device_id, 'Name': name or device_id, 'Version': version,
           'Flags': list(flags), 'Releases': [{'Version': v} for v in releases]}
    if state is not None:
        raw['UpdateState'] = state
    return raw


def collect(*devices, updates=(), observed=NOW - 60, refreshed=NOW - 60, **extra):
    result = {'tool_present': True, 'exit_code': 0,
              'devices': {'Devices': list(devices)},
              'updates': None if updates is None else {'Devices': list(updates)},
              'observed_at': observed, 'catalog_refreshed_at': refreshed}
    result.update(extra)
    return fw.classify_collection(result, now=NOW)


def policy(*layers):
    return fp.resolve_effective_policy(list(layers), NOW)


MIN_2 = policy({'scope': 'fleet', 'min_version': '2.0'})


def categories(report):
    return {d['device_id']: d['category'] for d in report['devices']}


def test_fresh_device_meeting_minimum_is_verified_compliant():
    report = fc.evaluate_host('h1', collect(dev('a', '2.1', releases=['2.1'])),
                              {'a': MIN_2}, NOW, observed_at=NOW - 60)
    assert categories(report) == {'a': 'verified_compliant'}
    assert report['category'] == 'verified_compliant'
    assert report['observed_at'] == NOW - 60 and report['installed_at'] is None
    assert report['authorizes_firmware_operation'] is False


def test_below_minimum_is_noncompliant_and_update_is_reported():
    upd = dev('a', '1.0', releases=['2.2'])
    report = fc.evaluate_host('h1', collect(dev('a', '1.0'), updates=[upd]),
                              {'a': MIN_2}, NOW)
    (record,) = report['devices']
    assert record['category'] == 'noncompliant'
    assert record['reasons'] == ['below_minimum']
    assert record['update_available'] is True
    assert report['category'] == 'noncompliant'


def test_stale_failed_and_disconnected_evidence_is_never_compliant():
    stale = fc.evaluate_host('h1', collect(dev('a', '2.1', releases=['2.1']),
                                           observed=NOW - 30 * DAY),
                             {'a': MIN_2}, NOW)
    assert categories(stale) == {'a': 'stale_unknown'}
    gone = fc.evaluate_host('h1', collect(dev('a', '2.1', flags=('updatable', 'unreachable'))),
                            {'a': MIN_2}, NOW)
    assert gone['devices'][0]['reasons'] == ['disconnected']
    failed = fw.classify_collection({'tool_present': True, 'exit_code': 1}, now=NOW)
    host = fc.evaluate_host('h1', failed, {'a': MIN_2}, NOW)
    assert host['category'] == 'stale_unknown' and host['devices'] == []
    unknown_updates = collect(dev('a', '2.1'), updates=None)
    assert categories(fc.evaluate_host('h1', unknown_updates, {'a': MIN_2}, NOW)) == {
        'a': 'stale_unknown'}


def test_unrecognised_version_format_is_unknown_not_compliant():
    report = fc.evaluate_host('h1', collect(dev('a', '0x0000001a', releases=['0x0000001a'])),
                              {'a': MIN_2}, NOW)
    (record,) = report['devices']
    assert record['category'] == 'stale_unknown'
    assert record['reasons'] == ['installed_version_unrecognized']


def test_needs_activation_flag_and_pending_update_state_are_pending_activation():
    flagged = dev('a', '1.0', flags=('updatable', 'needs-activation'))
    pending_int = dev('b', '2.5', state=4, releases=['2.5'])        # needs-reboot
    pending_str = dev('c', '2.5', state='pending', releases=['2.5'])
    report = fc.evaluate_host('h1', collect(flagged, pending_int, pending_str),
                              {'a': MIN_2, 'b': MIN_2, 'c': MIN_2}, NOW)
    assert categories(report) == {'a': 'pending_activation', 'b': 'pending_activation',
                                  'c': 'pending_activation'}
    assert report['devices'][0]['reasons'] == ['needs_activation']
    assert report['devices'][1]['reasons'] == ['update_state_needs_reboot']
    assert report['category'] == 'pending_activation'


def test_needs_reboot_capability_flag_alone_is_not_pending():
    # UEFI capsule devices always carry needs-reboot; it says how firmware is
    # applied, not that an update is staged.
    capsule = dev('a', '2.1', flags=('updatable', 'needs-reboot'), releases=['2.1'])
    report = fc.evaluate_host('h1', collect(capsule), {'a': MIN_2}, NOW)
    assert categories(report) == {'a': 'verified_compliant'}


def test_failed_last_update_is_flagged_without_changing_category():
    report = fc.evaluate_host('h1', collect(dev('a', '2.1', state=3, releases=['2.1'])),
                              {'a': MIN_2}, NOW)
    (record,) = report['devices']
    assert record['category'] == 'verified_compliant'
    assert record['last_update_failed'] is True


def test_missing_tool_and_no_devices_are_unsupported_hosts():
    missing = fw.classify_collection({'tool_present': False}, now=NOW)
    assert fc.evaluate_host('h1', missing, {}, NOW)['category'] == 'unsupported'
    empty = fw.classify_collection({'tool_present': True, 'exit_code': 0,
                                    'devices': {'Devices': []}}, now=NOW)
    report = fc.evaluate_host('h1', empty, {}, NOW)
    assert report['category'] == 'unsupported'
    assert report['reasons'][0] == 'no_vendor_support'


def test_non_updatable_device_is_unsupported_and_does_not_hide_compliance():
    report = fc.evaluate_host('h1', collect(dev('a', '2.1', releases=['2.1']),
                                            dev('hub', '1.0', flags=())),
                              {'a': MIN_2, 'hub': MIN_2}, NOW)
    assert categories(report) == {'a': 'verified_compliant', 'hub': 'unsupported'}
    assert report['category'] == 'verified_compliant'
    # The collection's overall status is no_vendor_support here; it must not
    # replace the per-device evaluation.
    assert collect(dev('a', '2.1', releases=['2.1']),
                   dev('hub', '1.0', flags=()))['status'] == 'no_vendor_support'


def test_missing_policy_and_policy_without_requirement_are_no_policy():
    report = fc.evaluate_host('h1', collect(dev('a', '2.1', releases=['2.1']),
                                            dev('b', '2.1', releases=['2.1'])),
                              {'b': policy({'scope': 'fleet'})}, NOW)
    assert categories(report) == {'a': 'no_policy', 'b': 'no_policy'}
    assert report['devices'][1]['reasons'] == ['no_requirement_defined']
    assert report['category'] == 'no_policy'


def test_policy_conflicts_and_foreign_policies_are_conflicts():
    conflicted = policy({'scope': 'fleet', 'min_version': '3.0', 'pin_version': '2.0'})
    report = fc.evaluate_host('h1', collect(dev('a', '3.0', releases=['3.0']),
                                            dev('b', '3.0', releases=['3.0']),
                                            dev('c', '3.0', releases=['3.0'])),
                              {'a': conflicted, 'b': {'min_version': '1.0'},
                               'c': {**MIN_2, 'exception': {'reason': 'x'}}}, NOW)
    assert categories(report) == {'a': 'policy_conflict', 'b': 'policy_conflict',
                                  'c': 'policy_conflict'}
    assert report['devices'][0]['reasons'] == ['conflict_pin_below_minimum']
    assert report['devices'][1]['reasons'] == ['policy_contract_mismatch']
    assert report['devices'][2]['reasons'] == ['policy_malformed']


def test_excluded_excepted_and_deferred_devices_are_exempt():
    excluded = policy({'scope': 'fleet', 'min_version': '2.0'}, {'scope': 'h', 'excluded': True})
    excepted = policy({'scope': 'fleet', 'min_version': '2.0',
                       'exception': {'expires_at': NOW + DAY, 'reason': 'vendor bug'}})
    deferred = policy({'scope': 'fleet', 'min_version': '2.0', 'deferred_until': NOW + DAY})
    report = fc.evaluate_host('h1', collect(dev('a', '1.0'), dev('b', '1.0'), dev('c', '1.0')),
                              {'a': excluded, 'b': excepted, 'c': deferred}, NOW)
    assert categories(report) == {'a': 'exempt', 'b': 'exempt', 'c': 'exempt'}
    assert [d['policy_state'] for d in report['devices']] == ['excluded', 'excepted', 'deferred']
    assert report['category'] == 'exempt'


def test_expired_exception_falls_back_to_noncompliant():
    expired = policy({'scope': 'fleet', 'min_version': '2.0',
                      'exception': {'expires_at': NOW - 1}})
    (record,) = fc.evaluate_host('h1', collect(dev('a', '1.0')), {'a': expired}, NOW)['devices']
    assert record['category'] == 'noncompliant'
    assert record['reasons'] == ['exception_expired', 'below_minimum']


def test_duplicate_device_ids_and_malformed_inputs_fail_closed():
    collection = collect(dev('a', '2.1', releases=['2.1']), dev('a', '2.1', releases=['2.1']))
    report = fc.evaluate_host('h1', collection, {'a': MIN_2}, NOW)
    assert [d['category'] for d in report['devices']] == ['stale_unknown', 'stale_unknown']
    assert all(d['reasons'] == ['duplicate_device_id'] for d in report['devices'])
    assert report['category'] == 'stale_unknown'
    assert fc.evaluate_host('h1', None, {}, NOW)['category'] == 'stale_unknown'
    assert fc.evaluate_host('h1', {'status': 'verified_current', 'devices': 'x'},
                            {}, NOW)['reasons'] == ['collection_malformed']
    bad_policies = fc.evaluate_host('h1', collect(dev('a', '2.1', releases=['2.1'])), [], NOW)
    assert bad_policies['reasons'] == ['policies_malformed']
    assert categories(bad_policies) == {'a': 'no_policy'}
    assert fc.evaluate_device('nope', MIN_2, NOW)['category'] == 'stale_unknown'
    assert fc.evaluate_device({'status': 'made_up'}, MIN_2, NOW)['reasons'] == [
        'device_status_unknown']
    too_many = {'status': 'verified_current',
                'devices': [{'status': 'verified_current'}] * (fc.MAX_DEVICES + 1)}
    assert fc.evaluate_host('h1', too_many, {}, NOW)['reasons'] == ['too_many_devices']


def test_fleet_report_counts_categories_and_coverage_gaps():
    ok = fc.evaluate_host('h1', collect(dev('a', '2.1', releases=['2.1'])), {'a': MIN_2}, NOW)
    bad = fc.evaluate_host('h2', collect(dev('a', '1.0'), dev('hub', '1', flags=())),
                           {'a': MIN_2}, NOW)
    stray = fc.evaluate_host('h9', collect(dev('a', '2.1', releases=['2.1'])), {'a': MIN_2}, NOW)
    fleet = fc.fleet_report([ok, bad, ok, stray, {'host_id': 'h4'}], ['h1', 'h2', 'h3'])
    assert fleet['host_counts']['verified_compliant'] == 1
    assert fleet['host_counts']['noncompliant'] == 1
    assert fleet['host_counts']['stale_unknown'] == 1          # h3 never reported
    assert fleet['device_counts']['verified_compliant'] == 1
    assert fleet['device_counts']['noncompliant'] == 1
    assert fleet['device_counts']['unsupported'] == 1
    assert fleet['coverage'] == {'expected': 3, 'reported': 2, 'missing': ['h3'],
                                 'unexpected': ['h9'], 'duplicates': ['h1'], 'malformed': 1}
    assert fleet['complete'] is False and fleet['reason'] == 'coverage_gaps'
    assert fleet['authorizes_firmware_operation'] is False
    assert {s['code'] for s in fleet['source_limits']} == {
        'fwupd_only', 'version_format', 'observation_time', 'pending_activation'}
    assert set(fleet['host_counts']) == set(fc.CATEGORIES)


def test_fleet_report_complete_only_with_full_coverage_and_bounded_inputs():
    ok = fc.evaluate_host('h1', collect(dev('a', '2.1', releases=['2.1'])), {'a': MIN_2}, NOW)
    fleet = fc.fleet_report([ok], ['h1'])
    assert fleet['complete'] is True and fleet['reason'] is None
    assert fc.fleet_report([ok])['coverage']['expected'] == 1
    assert fc.fleet_report('x')['complete'] is False
    assert fc.fleet_report([ok], [['unhashable']])['complete'] is False
    assert fc.fleet_report([ok] * (fc.MAX_HOSTS + 1))['reason'] == (
        'host_reports_malformed_or_too_many')
    assert fc.fleet_report([{'host_id': {'x': 1}, 'category': 'noncompliant'}])[
        'coverage']['malformed'] == 1


def test_update_state_normalisation_accepts_fwupd_integers_and_names():
    assert [fw.update_state(i) for i in range(6)] == list(fw.UPDATE_STATES)
    assert fw.update_state('Needs-Reboot') == 'needs-reboot'
    assert fw.update_state(6) is None and fw.update_state(True) is None
    assert fw.update_state('bogus') is None and fw.update_state(None) is None
    assert fw.normalize_device(dev('a', '1', state=1))['update_state'] == 'pending'


def test_host_with_a_device_lacking_policy_is_not_verified_compliant():
    report = fc.evaluate_host('h1', collect(dev('a', '2.1', releases=['2.1']),
                                            dev('b', '2.1', releases=['2.1'])),
                              {'a': MIN_2}, NOW)
    assert categories(report) == {'a': 'verified_compliant', 'b': 'no_policy'}
    assert report['category'] == 'no_policy'


def test_fleet_report_is_incomplete_with_duplicate_or_unexpected_reports():
    ok = fc.evaluate_host('h1', collect(dev('a', '2.1', releases=['2.1'])), {'a': MIN_2}, NOW)
    other = fc.evaluate_host('h2', collect(dev('a', '2.1', releases=['2.1'])), {'a': MIN_2}, NOW)
    assert fc.fleet_report([ok, ok], ['h1'])['complete'] is False
    assert fc.fleet_report([ok, other], ['h1'])['complete'] is False
    assert fc.fleet_report([ok, {'host_id': 'h1'}], ['h1'])['complete'] is False
