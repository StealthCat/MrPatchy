from app import firmware_inventory as fw

NOW = 1_800_000_000.0


def dev(**kw):
    base = {'DeviceId': 'abc', 'Guid': ['g1'], 'Name': 'UEFI', 'Version': '1.0',
            'Flags': ['updatable', 'internal'], 'Serial': 'SN123'}
    base.update(kw)
    return base


def result(devices, updates=None, **kw):
    r = {'tool_present': True, 'exit_code': 0, 'devices': {'Devices': devices},
         'updates': updates, 'observed_at': NOW - 60, 'catalog_refreshed_at': NOW - 60}
    r.update(kw)
    return r


def classify(r):
    return fw.classify_collection(r, now=NOW)


def test_missing_tool_and_malformed_are_never_healthy():
    assert classify({'tool_present': False})['status'] == 'missing_tool'
    assert classify({'tool_present': True, 'exit_code': 0, 'devices': None})['status'] == 'collection_failed'
    assert classify({'tool_present': True, 'exit_code': 0, 'devices': {'Devices': 'x'}})['status'] == 'collection_failed'
    assert classify('junk')['status'] == 'collection_failed'
    for r in (classify({'tool_present': False}), classify(result([]))):
        assert r['status'] not in fw.HEALTHY_STATUSES


def test_empty_device_list_is_no_vendor_support():
    assert classify(result([], updates={'Devices': []}))['status'] == 'no_vendor_support'


def test_update_available_from_update_listing_only():
    hist = {'Releases': [{'Version': '2.0'}]}  # historical, not an upgrade
    r = classify(result([dev(**hist)], updates={'Devices': []}))
    assert r['status'] == 'no_matching_release'
    up = {'Devices': [dev(Releases=[{'Version': '2.0', 'Checksum': ['sha1']}])]}
    r = classify(result([dev()], updates=up))
    assert r['status'] == 'update_available'
    assert r['devices'][0]['status'] == 'update_available'


def test_verified_current_requires_fresh_catalog_listing_installed_version():
    cur = dev(Releases=[{'Version': '1.0'}])
    assert classify(result([cur], updates={'Devices': []}))['status'] == 'verified_current'
    stale = result([cur], updates={'Devices': []}, catalog_refreshed_at=NOW - 10**8)
    assert classify(stale)['status'] == 'no_matching_release'
    unknown_updates = result([cur], updates=None)
    assert classify(unknown_updates)['status'] == 'stale_unknown'


def test_blocked_requirements_and_stale_and_unreachable():
    up = {'Devices': [dev(Releases=[{'Version': '2.0', 'Flags': ['blocked-version']}])]}
    assert classify(result([dev()], updates=up))['status'] == 'blocked_requirements'
    assert classify(result([dev()], updates=up, observed_at=NOW - 10**8))['status'] == 'stale_unknown'
    assert classify(result([dev(Flags=['unreachable'])], updates={'Devices': []}))['status'] == 'disconnected'
    assert classify(result([dev(Flags=['internal'])], updates={'Devices': []}))['status'] == 'no_vendor_support'


def test_unknown_fields_ignored_and_bounds_applied():
    d = fw.normalize_device(dev(Surprise={'x': 1}, Guid=['g'] * 100 + [f'h{i}' for i in range(100)]))
    assert 'Surprise' not in d and len(d['guids']) <= fw.MAX_GUIDS
    assert fw.normalize_device({'Name': 'no identity'}) is None
    assert fw.normalize_device('x') is None
    assert fw.normalize_release({'Summary': 'no version'}) is None


def test_incomplete_or_ambiguous_inventory_never_looks_current():
    current = dev(Releases=[{'Version': '1.0'}])
    for rows in ([current, current], [current, None], [dev(DeviceId=None)], [dev(DeviceId=' abc')],
                 [dev(Releases=[{'Version': '1.0'}, {}])], [dev(Releases=None)],
                 [dev(Releases=[{'Version': '1.0'}] * (fw.MAX_RELEASES + 1))],
                 [dev(DeviceId=str(i)) for i in range(fw.MAX_DEVICES + 1)]):
        state = classify(result(rows, updates={'Devices': []}))
        assert state['status'] == 'collection_failed'
        assert all(row['status'] == 'collection_failed' for row in state['devices'])


def test_invalid_offers_cannot_overwrite_or_hide_updates():
    current = dev(Releases=[{'Version': '1.0'}])
    offer = dev(Releases=[{'Version': '2.0'}])
    blocked = dev(Releases=[{'Version': '2.0', 'Flags': ['blocked-version']}])
    for rows in ([offer, blocked], [blocked, offer], [offer, None], [offer, dev()],
                 [dict(offer, DeviceId=None)], [dict(offer, DeviceId='other')],
                 [dict(offer, Releases=[{'Version': '2', 'Flags': ['safe'] * 64 + ['blocked-version']}])],
                 [dict(offer, Releases=[{'Version': '2', 'ReleaseId': 'x' * (fw.MAX_TEXT + 1)}])],
                 [dict(offer, Version='0.8')], [dict(offer, Guid=['unrelated'])],
                 [dict(offer, Releases=[{}, {'Version': '2.0'}])],
                 [dict(offer, Releases=[{'Version': '2.0'}] * (fw.MAX_RELEASES + 1))]):
        state = classify(result([current], updates={'Devices': rows}))
        assert state['status'] == 'stale_unknown'
        assert state['devices'][0]['available_releases'] == []


def test_matching_id_does_not_override_conflicting_offer_evidence():
    current = dev(Vendor='A', Protocol=['alpha', 'beta'], VersionFormat='pair')
    offer = dict(current, Releases=[{'Version': '2.0'}])
    for invalid in (dict(offer, Vendor='B'), dict(offer, VersionFormat='quad'),
                    dict(offer, Protocol=['other']), dict(offer, Vendor='A' * (fw.MAX_TEXT + 1))):
        state = classify(result([current], updates={'Devices': [invalid]}))
        assert state['status'] == 'stale_unknown'
        assert not state['devices'][0]['available_releases']
    for protocol in (['beta'], ['other', 'alpha'], None):
        state = classify(result([current], updates={'Devices': [dict(offer, Protocol=protocol)]}))
        assert state['devices'][0]['available_releases']


def test_serial_redacted_by_default():
    assert 'serial' not in fw.normalize_device(dev())
    assert fw.normalize_device(dev(), include_private=True)['serial'] == 'SN123'


def test_reconcile_does_not_transfer_identity():
    devices = [fw.normalize_device(dev(DeviceId='new'))]
    assert fw.reconcile_disconnected({'abc'}, devices) == {'abc'}


def test_capabilities_explicit():
    caps = fw.provider_capabilities('fwupd')
    assert set(caps) == set(fw.OPERATIONS)
    assert caps['enumerate'] and not caps['execute'] and not caps['settings']
    assert not any(fw.provider_capabilities('unknown').values())


def test_non_list_releases_classifies_conservatively_without_raising():
    for bad in ({'Version': '1.0'}, 'x', 5):
        device = fw.normalize_device(dev(Releases=bad))
        assert device['malformed'] is True and device['releases'] == []
        r = classify(result([dev(Releases=bad)], updates={'Devices': []}))
        assert r['status'] == 'collection_failed'
        assert r['status'] not in fw.HEALTHY_STATUSES
    # A malformed update listing never yields update_available or healthy.
    upd = {'Devices': [dev(Releases={'Version': '2.0'})]}
    r = classify(result([dev(Releases=[{'Version': '1.0'}])], updates=upd))
    assert r['devices'][0]['status'] == 'stale_unknown'


def test_nonzero_or_missing_exit_code_is_never_healthy():
    current = [dev(Releases=[{'Version': '1.0'}])]
    assert classify(result(current, updates={'Devices': []}))['status'] == 'verified_current'
    for code in (1, 2, -1, None, '0', True):
        r = classify(result(current, updates={'Devices': []}, exit_code=code))
        assert r['status'] == 'collection_failed', code
        assert r['devices'] == []
    r = classify(result(current, updates={'Devices': []}, exit_code=1, error='boom'))
    assert r['reason'] == 'boom'


def test_device_blockers_precede_available_and_current_but_not_stale_or_pending():
    for fields in ({'Flags': ['updatable', 'locked']}, {'Problems': ['require-ac-power']}):
        device = dev(Releases=[{'Version': '1.0'}], **fields)
        for offers in ([], [dev(Releases=[{'Version': '2.0'}])]):
            data = result([device], updates={'Devices': offers})
            row = classify(data)
            assert row['status'] == row['devices'][0]['status'] == 'blocked_requirements'
            assert len(row['devices'][0]['available_releases']) == len(offers)
        assert classify(dict(data, observed_at=0))['status'] == 'stale_unknown'
        device['UpdateState'] = 'pending'
        assert classify(data)['status'] == 'pending_activation'
        device['Flags'].append('unreachable')
        assert classify(data)['status'] == 'disconnected'
