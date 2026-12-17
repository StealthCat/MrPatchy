from app import firmware_advisories as fa

NOW = 1_800_000_000.0
TRUST = ['trusted-metadata', 'trusted-payload']


def rel(version, issues=None, flags=TRUST, remote='lvfs', **kw):
    r = {'Version': version, 'RemoteId': remote, 'TrustFlags': list(flags)}
    if issues is not None:
        r['Issues'] = issues
    r.update(kw)
    return r


def dev(version='1.0', releases=None, **kw):
    d = {'DeviceId': 'dev1', 'Guid': ['g1'], 'Name': 'UEFI', 'Version': version,
         'VersionFormat': 'pair', 'Flags': ['updatable', 'internal']}
    if releases is not None:
        d['Releases'] = releases
    d.update(kw)
    return d


def result(devices, updates=..., **kw):
    if updates is ...:
        updates = {'Devices': []}
    r = {'tool_present': True, 'exit_code': 0, 'devices': {'Devices': devices},
         'updates': updates, 'observed_at': NOW - 60, 'catalog_refreshed_at': NOW - 60}
    r.update(kw)
    return r


def evaluate(r, **kw):
    return fa.evaluate(r, now=NOW, **kw)


def only(out):
    assert len(out['devices']) == 1
    return out['devices'][0]


def test_reference_kinds():
    assert fa.reference_kind('CVE-2024-12345') == 'cve'
    assert fa.reference_kind('INTEL-SA-00981') == 'vendor'
    assert fa.reference_kind('DSA-5555-1') == 'vendor'
    for bad in ('cve-2024-1', 'CVE-24-1234', 'CVE-2024-123', ' CVE-2024-1234', 'https://x/y',
                '', None, 7, 'A-1', 'X' * 20 + '-1', 'CVE-2024-1234; rm'):
        assert fa.reference_kind(bad) is None


def test_fix_available_from_trusted_offered_release():
    upd = {'Devices': [{'DeviceId': 'dev1', 'Releases': [rel('1.2', ['CVE-2024-0001'], Urgency='high')]}]}
    out = evaluate(result([dev('1.0', [rel('1.0')])], upd))
    d = only(out)
    assert d['coverage'] == 'published' and not d['partial']
    ref, = d['references']
    assert ref == {'id': 'CVE-2024-0001', 'kind': 'cve', 'state': 'exposed_fix_available',
                   'fixed_in': '1.2', 'remote': 'lvfs', 'urgency': 'high', 'reason': None}
    assert out['summary']['exposed_references'] == ['CVE-2024-0001']
    assert out['complete'] is True and out['authorization'] is False


def test_installed_fixing_release_is_fixed_and_lowest_fix_wins():
    catalog = [rel('1.1', ['CVE-2024-0001']), rel('1.3', ['CVE-2024-0001']), rel('1.3')]
    d = only(evaluate(result([dev('1.3', catalog)])))
    ref, = d['references']
    assert ref['state'] == 'fixed_installed' and ref['fixed_in'] == '1.1'


def test_blocked_and_not_offered():
    blocked = {'Devices': [{'DeviceId': 'dev1', 'Releases': [
        rel('1.2', ['CVE-2024-0002'], flags=TRUST + ['blocked-approval'])]}]}
    assert only(evaluate(result([dev('1.0')], blocked)))['references'][0]['state'] == 'exposed_fix_blocked'
    # A fixing release only in history (e.g. another branch) is not an offered fix.
    d = only(evaluate(result([dev('1.0', [rel('1.2', ['CVE-2024-0002'])])])))
    assert d['references'][0]['state'] == 'exposed_fix_not_offered'


def test_absence_is_never_unaffected():
    d = only(evaluate(result([dev('1.0', [rel('1.0')])])))
    assert d['coverage'] == 'no_published_advisories' and d['references'] == []
    d = only(evaluate(result([dev('1.0')])))
    assert d['coverage'] == 'no_release_metadata'
    assert 'unaffected' not in fa.COVERAGE and 'No published advisory' in fa.DISCLAIMER


def test_unverified_metadata_and_untrusted_remote_are_not_published():
    catalog = [rel('1.2', ['CVE-2024-0003'], flags=['trusted-payload'])]
    d = only(evaluate(result([dev('1.0', catalog)])))
    assert d['references'] == [] and d['unverified_references'] == ['CVE-2024-0003']
    assert d['partial'] and d['coverage'] == 'unknown'
    catalog = [rel('1.2', ['CVE-2024-0003'], remote='vendor-x')]
    d = only(evaluate(result([dev('1.0', catalog)]), trusted_remotes=['lvfs']))
    assert d['references'] == [] and d['unverified_references'] == ['CVE-2024-0003']
    d = only(evaluate(result([dev('1.0', catalog)]), trusted_remotes=['vendor-x']))
    assert d['references'][0]['state'] == 'exposed_fix_not_offered'
    for bad in ('lvfs', [''], [None], [' lvfs'], {'lvfs': 1}):
        d = only(evaluate(result([dev('1.0', [rel('1.2', ['CVE-2024-0003'])])]), trusted_remotes=bad))
        assert d['references'] == []
    no_remote = [rel('1.2', ['CVE-2024-0003'], remote=None)]
    d = only(evaluate(result([dev('1.0', no_remote)]), trusted_remotes=['lvfs']))
    assert d['references'] == []


def test_malformed_references_are_rejected_and_mark_partial():
    catalog = [rel('1.2', ['CVE-2024-0004', 'not a cve', None, 'CVE-1-2']), rel('1.3', 'CVE-2024-9')]
    d = only(evaluate(result([dev('1.0', catalog)])))
    assert [r['id'] for r in d['references']] == ['CVE-2024-0004']
    assert d['rejected_references'] == 4 and d['partial'] and d['coverage'] == 'published'
    out = evaluate(result([dev('1.0', catalog)]))
    assert out['complete'] is False
    # Only rejected entries: never reported as having no published advisories.
    d = only(evaluate(result([dev('1.0', [rel('1.2', ['bogus'])])])))
    assert d['coverage'] == 'unknown' and d['references'] == []


def test_unordered_versions_are_unknown():
    catalog = [rel('1.2', ['CVE-2024-0005'])]
    for kw in ({'VersionFormat': 'plain'}, {'VersionFormat': 'hex'}, {'Version': 'A1B'}):
        args = {'version': kw.pop('Version', '1.0')}
        d = only(evaluate(result([dev(args['version'], catalog, **kw)])))
        assert d['references'][0]['state'] == 'unknown'
    d = only(evaluate(result([dev('1.0', [rel('beta', ['CVE-2024-0005'])])])))
    assert d['references'][0]['state'] == 'unknown' and d['references'][0]['fixed_in'] is None
    mixed = [rel('1.2', ['CVE-2024-0005']), rel('x', ['CVE-2024-0005'])]
    d = only(evaluate(result([dev('5.0', mixed)])))
    assert d['references'][0]['state'] == 'unknown'


def test_failed_stale_disconnected_and_unknown_updates_never_claim_fixed():
    catalog = [rel('1.0', ['CVE-2024-0006'])]
    cases = [
        result([dev('1.0', catalog)], observed_at=NOW - 10 * 86400),
        result([dev('1.0', catalog, Flags=['updatable', 'unreachable'])]),
        result([dev('1.0', catalog)], updates=None),
        result([dev('1.0', catalog)], updates={'Devices': 'x'}),
        result([dev('1.0', catalog)], exit_code=1),
        result([dev('1.0', 'junk')]),
    ]
    for r in cases:
        out = evaluate(r)
        assert out['complete'] is False
        for d in out['devices']:
            assert d['coverage'] == 'unknown'
            assert all(ref['state'] == 'unknown' for ref in d['references'])
        assert out['summary']['reference_states']['fixed_installed'] == 0
        assert out['summary']['coverage']['no_published_advisories'] == 0
    for bad in (None, 'x', {'tool_present': False}):
        out = evaluate(bad)
        assert out['devices'] == [] and out['complete'] is False and out['authorization'] is False


def test_duplicate_device_ids_and_unsupported_devices():
    catalog = [rel('1.0', ['CVE-2024-0007'])]
    out = evaluate(result([dev('1.0', catalog), dev('1.0', catalog)]))
    assert [d['coverage'] for d in out['devices']] == ['unknown', 'unknown']
    assert all('duplicate_device_id' in d['reasons'] for d in out['devices'])
    d = only(evaluate(result([dev('1.0', catalog, Flags=['internal'])])))
    assert d['coverage'] == 'no_provider_coverage' and d['references'] == []


def test_fixed_reference_does_not_hide_other_exposure():
    catalog = [rel('1.1', ['CVE-2024-0008']), rel('1.0')]
    upd = {'Devices': [{'DeviceId': 'dev1', 'Releases': [rel('1.4', ['CVE-2024-0009', 'INTEL-SA-00981'])]}]}
    out = evaluate(result([dev('1.1', catalog)], upd))
    states = {r['id']: r['state'] for r in only(out)['references']}
    assert states == {'CVE-2024-0008': 'fixed_installed', 'CVE-2024-0009': 'exposed_fix_available',
                      'INTEL-SA-00981': 'exposed_fix_available'}
    assert out['summary']['exposed_references'] == ['CVE-2024-0009', 'INTEL-SA-00981']


def test_inputs_are_not_mutated_and_output_is_deterministic():
    import copy
    r = result([dev('1.0', [rel('1.2', ['CVE-2024-0010', 'CVE-2024-0001'])])])
    snapshot = copy.deepcopy(r)
    assert evaluate(r) == evaluate(r)
    assert r == snapshot
    assert [x['id'] for x in only(evaluate(r))['references']] == ['CVE-2024-0001', 'CVE-2024-0010']


def assert_incomplete(out):
    assert out['complete'] is False and out['authorization'] is False
    for d in out['devices']:
        assert d['partial'] and 'malformed_release_rows' in d['reasons']
        assert d['coverage'] != 'no_published_advisories'
        assert all(r['state'] == 'unknown' for r in d['references'])
    assert out['summary']['reference_states']['fixed_installed'] == 0
    assert out['summary']['coverage']['no_published_advisories'] == 0


def test_malformed_release_rows_are_never_dropped_silently():
    # #2321: a non-object member of Releases or of the update Devices list hid
    # a coverage gap and gave complete no_published_advisories or fixed_installed.
    out = evaluate(result([dev('1.0', [rel('1.0'), None])]))
    assert_incomplete(out)
    assert only(out)['coverage'] == 'unknown'
    out = evaluate(result([dev('1.0', [rel('1.0', ['CVE-2024-0001']), None])]))
    assert_incomplete(out)
    ref, = only(out)['references']
    assert ref['id'] == 'CVE-2024-0001' and 'malformed' in ref['reason']
    out = evaluate(result([dev('1.0', [rel('1.0')])], {'Devices': [None]}))
    assert_incomplete(out)
    assert only(out)['coverage'] == 'unknown'


def test_malformed_and_truncated_rows_in_both_listings():
    good = [rel('1.0', ['CVE-2024-0011'])]
    offered = {'DeviceId': 'dev1', 'Releases': [rel('1.2', ['CVE-2024-0012'])]}
    cases = [
        # Malformed release member in the update listing for this device.
        result([dev('1.0', good)], {'Devices': [{'DeviceId': 'dev1', 'Releases': [7]}]}),
        # Update rows whose device cannot be identified.
        result([dev('1.0', good)], {'Devices': [offered, 'x']}),
        result([dev('1.0', good)], {'Devices': [{'Releases': [rel('1.2')]}]}),
        result([dev('1.0', good)], {'Devices': [{'DeviceId': ' ', 'Releases': []}]}),
        # Catalog row without an identifiable device next to a valid device.
        result([dev('1.0', good), {'Name': 'x', 'Releases': [rel('1.0')]}]),
        # Truncated release and device lists.
        result([dev('1.0', good + [rel('0.9')] * fa.firmware_inventory.MAX_RELEASES)]),
        result([dev('1.0', good)], {'Devices': [{'DeviceId': 'other'}]
                                    * (fa.firmware_inventory.MAX_DEVICES + 1)}),
    ]
    for r in cases:
        out = evaluate(r)
        assert_incomplete(out)
        assert any(d['device_id'] == 'dev1' for d in out['devices'])
    # A malformed row for another device leaves this device's evidence intact.
    upd = {'Devices': [{'DeviceId': 'other', 'Releases': [None]}, offered]}
    out = evaluate(result([dev('1.0', good)], upd))
    d = only(out)
    assert not d['partial'] and out['complete'] is True
    assert {r['id']: r['state'] for r in d['references']} == {
        'CVE-2024-0011': 'fixed_installed', 'CVE-2024-0012': 'exposed_fix_available'}


def test_valid_empty_updates_and_no_references_stay_complete():
    out = evaluate(result([dev('1.0', [rel('1.0')])], {'Devices': []}))
    assert only(out)['coverage'] == 'no_published_advisories' and out['complete'] is True
    upd = {'Devices': [{'DeviceId': 'dev1', 'Releases': []}]}
    out = evaluate(result([dev('1.0', [rel('1.0')])], upd))
    d = only(out)
    assert d['coverage'] == 'no_published_advisories' and not d['partial'] and d['reasons'] == []
    assert out['complete'] is True and out['authorization'] is False


def test_duplicate_update_rows_do_not_certify_absence_of_advisories():
    upd = {'Devices': [{'DeviceId': 'dev1'}, {'DeviceId': 'dev1', 'Releases': []}]}
    out = evaluate(result([dev('1.0', [rel('1.0')])], upd))
    assert not out['complete'] and only(out)['coverage'] == 'unknown'


def test_unidentified_rows_without_releases_and_null_releases_are_gaps():
    # Coordinator review on #2315 (#2321): a row with no usable DeviceId was
    # skipped when it had no Releases, and an explicit null was treated as an
    # omitted field.
    good = [rel('1.0', ['CVE-2024-0011'])]
    cases = [
        result([dev('1.0', good)], {'Devices': [{'Name': 'unknown'}]}),
        result([dev('1.0', good)], {'Devices': [{'DeviceId': None, 'Releases': None}]}),
        result([dev('1.0', good)], {'Devices': [{'DeviceId': 'dev1', 'Releases': None}]}),
        result([dev('1.0', good), {'Name': 'unknown'}]),
        result([dev('1.0', None, Releases=None)]),
    ]
    for r in cases:
        out = evaluate(r)
        assert_incomplete(out)
        assert any(d['device_id'] == 'dev1' for d in out['devices'])
    # An identified row that omits Releases keeps the accepted result.
    out = evaluate(result([dev('1.0', good)], {'Devices': [{'DeviceId': 'dev1'}]}))
    d = only(out)
    assert out['complete'] is True and not d['partial'] and d['reasons'] == []
    assert d['references'][0]['state'] == 'fixed_installed'


def test_other_branch_fix_never_decides_the_active_branch():
    # #2323: a beta-branch release listing a fix must not make a stable device
    # fixed_installed or exposed by comparing dotted versions across branches.
    fix = 'CVE-2024-0001'
    alt = TRUST + ['is-alternate-branch']
    cases = [
        result([dev('2.0', [rel('1.0', [fix], Branch='beta', flags=alt)], Branch='stable')]),
        result([dev('2.0', [rel('1.0', [fix], Branch='beta')], Branch='stable')]),
        result([dev('2.0', [rel('1.0', [fix], flags=alt)])]),
        result([dev('2.0', [rel('1.0', [fix], Branch='beta')])]),
        result([dev('2.0', [rel('1.0', [fix])], Branch='stable')]),
        result([dev('2.0', [rel('1.0', [fix], Branch='stable')], Branch=7)]),
        result([dev('2.0', [rel('1.0', [fix], Branch=7)], Branch='stable')]),
        result([dev('1.0', [], Branch='stable')], {'Devices': [{'DeviceId': 'dev1', 'Releases': [
            rel('3.0', [fix], Branch='beta', flags=alt)]}]}),
    ]
    for r in cases:
        out = evaluate(r)
        d = only(out)
        ref, = d['references']
        assert ref['state'] == 'unknown' and 'branch' in ref['reason'], (r, ref)
        assert 'other_branch_references' in d['reasons']
        assert out['summary']['reference_states']['fixed_installed'] == 0
        assert out['summary']['exposed_references'] == []
        assert out['authorization'] is False
    # Same-branch and default-branch controls keep their results, and an
    # alternate release beside a same-branch fix is ignored.
    same = evaluate(result([dev('2.0', [rel('1.0', [fix], Branch='stable')], Branch='stable')]))
    assert only(same)['references'][0]['state'] == 'fixed_installed'
    assert 'other_branch_references' not in only(same)['reasons']
    default = evaluate(result([dev('2.0', [rel('1.0', [fix])])]))
    assert only(default)['references'][0]['state'] == 'fixed_installed'
    mixed = evaluate(result([dev('1.0', [rel('0.9', [fix], Branch='beta', flags=alt)])],
                            {'Devices': [{'DeviceId': 'dev1', 'Releases': [rel('1.5', [fix])]}]}))
    ref, = only(mixed)['references']
    assert ref['state'] == 'exposed_fix_available' and ref['fixed_in'] == '1.5'
    # Trust checks still apply on the active branch.
    untrusted = evaluate(result([dev('2.0', [rel('1.0', [fix], flags=['is-alternate-branch'])])]))
    assert only(untrusted)['references'] == [] and only(untrusted)['unverified_references'] == [fix]
