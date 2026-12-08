from app import firmware_policy as fp

NOW = 1_000_000.0


def layers(*ls):
    return list(ls)


def test_narrower_scope_wins_and_sources_recorded():
    p = fp.resolve_effective_policy(layers(
        {'scope': 'fleet', 'min_version': '1.2'},
        {'scope': 'host:a', 'min_version': '1.5'}), NOW)
    assert p['min_version'] == '1.5' and p['sources']['min_version'] == 'host:a'


def test_exclusion_is_sticky_and_unknown_version_never_meets_minimum():
    p = fp.resolve_effective_policy(layers(
        {'scope': 'fleet', 'excluded': True},
        {'scope': 'host', 'excluded': False}), NOW)
    assert fp.evaluate_device(p, '9.9', NOW)['state'] == 'excluded'
    q = fp.resolve_effective_policy(layers({'scope': 'f', 'min_version': '1.0'}), NOW)
    assert fp.evaluate_device(q, 'weird-build', NOW)['state'] == 'unknown_version'
    assert fp.evaluate_device(q, None, NOW)['compliant'] is False
    assert fp.evaluate_device(q, '1.0.0', NOW)['compliant'] is True
    assert fp.evaluate_device(q, '0.9.9', NOW)['reasons'] == ['below_minimum']


def test_no_requirement_and_conflicts_are_never_compliant():
    assert fp.evaluate_device(fp.resolve_effective_policy([], NOW), '1.0', NOW)['compliant'] is False
    p = fp.resolve_effective_policy(layers(
        {'scope': 'f', 'min_version': '2.0', 'pin_version': '1.0'}), NOW)
    assert 'pin_below_minimum' in p['conflicts']
    assert fp.evaluate_device(p, '2.0', NOW)['compliant'] is False


def test_exceptions_must_expire_and_deferral_expires():
    p = fp.resolve_effective_policy(layers(
        {'scope': 'f', 'min_version': '2.0', 'exception': {'reason': 'x'}}), NOW)
    assert p['exception'] is None
    live = fp.resolve_effective_policy(layers(
        {'scope': 'f', 'min_version': '2.0',
         'exception': {'expires_at': NOW + 10, 'reason': 'vendor bug'}}), NOW)
    assert fp.evaluate_device(live, '1.0', NOW)['state'] == 'excepted'
    assert fp.evaluate_device(live, '1.0', NOW + 11)['reasons'][0] == 'exception_expired'
    d = fp.resolve_effective_policy(layers(
        {'scope': 'f', 'min_version': '2.0', 'deferred_until': NOW + 5}), NOW)
    assert fp.evaluate_device(d, '1.0', NOW)['state'] == 'deferred'
    assert fp.evaluate_device(d, '1.0', NOW + 6)['state'] == 'noncompliant'


def _opt(**kw):
    base = {'enabled': True, 'devices': ['d1'], 'actions': ['install'],
            'releases': ['r1'], 'expires_at': NOW + 100}
    base.update(kw)
    return base


def test_unattended_requires_bounded_unexpired_scope_and_is_not_inherited():
    pol = fp.resolve_effective_policy(layers({'scope': 'f', 'unattended': _opt()}), NOW)
    assert fp.authorize_unattended(pol, 'd1', 'install', 'r1', NOW)['allowed']
    for args, blocker in ((('d2', 'install', 'r1'), 'device_not_in_scope'),
                          (('d1', 'stage', 'r1'), 'action_not_in_scope'),
                          (('d1', 'install', 'r2'), 'release_not_in_scope')):
        assert blocker in fp.authorize_unattended(pol, *args, NOW)['blockers']
    assert 'opt_in_expired' in fp.authorize_unattended(pol, 'd1', 'install', 'r1', NOW + 200)['blockers']
    for bad in (_opt(devices=[]), _opt(releases=[]), _opt(expires_at=None), _opt(actions=['flash'])):
        p = fp.resolve_effective_policy(layers({'scope': 'f', 'unattended': bad}), NOW)
        assert not fp.authorize_unattended(p, 'd1', 'install', 'r1', NOW)['allowed']
    # an explicit empty opt-in on the narrowest layer disables a broader one
    off = fp.resolve_effective_policy(layers(
        {'scope': 'f', 'unattended': _opt()}, {'scope': 'h', 'unattended': {}}), NOW)
    assert not fp.authorize_unattended(off, 'd1', 'install', 'r1', NOW)['allowed']


def test_reboot_forbid_excluded_and_conflicts_block_unattended():
    p = fp.resolve_effective_policy(layers(
        {'scope': 'f', 'unattended': _opt(), 'reboot_rule': 'forbid'}), NOW)
    assert 'reboot_forbidden' in fp.authorize_unattended(p, 'd1', 'install', 'r1', NOW)['blockers']
    assert fp.resolve_effective_policy(layers({'scope': 'f', 'reboot_rule': 'bogus'}), NOW)['reboot_rule'] == 'manual'
    assert fp.parse_version('1.0') == fp.parse_version('1.0.0') and fp.parse_version('x') is None


def _allowed(policy_layers, device='d1', release='r1', now=NOW):
    pol = fp.resolve_effective_policy(policy_layers, NOW)
    return fp.authorize_unattended(pol, device, 'install', release, now)


def test_overlong_scope_ids_are_rejected_not_truncated():
    # #507 review: truncation let an opt-in for a long ID authorize its 128-char prefix.
    long_dev, long_rel = 'd' * 128 + '-host-A', 'r' * 132
    for opt, dev, rel in ((_opt(devices=[long_dev]), 'd' * 128, 'r1'),
                          (_opt(devices=[long_dev]), long_dev, 'r1'),
                          (_opt(releases=[long_rel]), 'd1', 'r' * 128),
                          (_opt(releases=[long_rel]), 'd1', long_rel)):
        r = _allowed(layers({'scope': 'f', 'unattended': opt}), dev, rel)
        assert not r['allowed']
        assert r['blockers'][0] in ('devices_overlong_id', 'releases_overlong_id')
    exact = 'd' * 128
    assert _allowed(layers({'scope': 'f', 'unattended': _opt(devices=[exact])}), exact)['allowed']


def test_malformed_or_oversized_scope_lists_fail_closed():
    too_many = [f'd{i}' for i in range(fp.MAX_ITEMS)] + ['extra']
    for opt, reason in ((_opt(devices=too_many), 'devices_too_many_ids'),
                        (_opt(devices=['d1', 7]), 'devices_malformed_ids'),
                        (_opt(releases='r1'), 'releases_malformed_ids'),
                        ({k: v for k, v in _opt().items() if k != 'actions'}, 'unbounded_scope')):
        assert _allowed(layers({'scope': 'f', 'unattended': opt}))['blockers'] == [reason]
    p = fp.resolve_effective_policy(layers({'scope': 'f', 'approved_channels': ['x' * 129]}), NOW)
    assert 'approved_channels_overlong_id' in p['conflicts']


def test_non_finite_opt_in_expiry_is_rejected():
    for bad in (float('nan'), float('inf'), float('-inf')):
        r = _allowed(layers({'scope': 'f', 'unattended': _opt(expires_at=bad)}), now=NOW + 1e12)
        assert not r['allowed'] and r['blockers'] == ['expired_or_missing_expiry']
    p = fp.resolve_effective_policy(layers(
        {'scope': 'f', 'min_version': '2.0', 'exception': {'expires_at': float('inf')}}), NOW)
    assert p['exception'] is None


def test_malformed_deferral_and_exclusion_block_instead_of_being_dropped():
    for value in ('2099-01-01T00:00:00Z', float('nan'), float('inf'), True):
        r = _allowed(layers({'scope': 'f', 'unattended': _opt(), 'deferred_until': value}))
        assert not r['allowed'] and 'policy_conflict' in r['blockers']
        pol = fp.resolve_effective_policy(layers(
            {'scope': 'f', 'min_version': '1.0', 'deferred_until': value}), NOW)
        assert pol['conflicts'] == ['deferred_until_invalid']
        assert fp.evaluate_device(pol, '1.0', NOW)['compliant'] is False
    for value in ('true', 1, 'yes'):
        r = _allowed(layers({'scope': 'f', 'unattended': _opt(), 'excluded': value}))
        assert not r['allowed'] and 'policy_conflict' in r['blockers']
    assert _allowed(layers({'scope': 'f', 'unattended': _opt(), 'excluded': False}))['allowed']


def test_broader_opt_in_is_not_inherited_by_a_silent_narrower_layer():
    pol = fp.resolve_effective_policy(layers(
        {'scope': 'fleet', 'unattended': _opt()}, {'scope': 'host:a', 'min_version': '1.0'}), NOW)
    assert pol['unattended_source'] is None and pol['unattended']['enabled'] is False
    assert fp.authorize_unattended(pol, 'd1', 'install', 'r1', NOW)['blockers'] == ['not_opted_in']
    own = fp.resolve_effective_policy(layers(
        {'scope': 'fleet', 'unattended': _opt(devices=['d9'])}, {'scope': 'host:a', 'unattended': _opt()}), NOW)
    assert own['unattended_source'] == 'host:a'
    assert fp.authorize_unattended(own, 'd1', 'install', 'r1', NOW)['allowed']


def _over_cap(*narrow):
    broad = [{'scope': f'broad{i}'} for i in range(fp.MAX_LAYERS - 1)]
    return broad + list(narrow)


def test_over_cap_layers_fail_closed_instead_of_dropping_narrow_layers():
    # 15 broad layers + group opt-in + silent device layer = 17 > MAX_LAYERS
    pol = fp.resolve_effective_policy(_over_cap(
        {'scope': 'group', 'unattended': _opt()}, {'scope': 'device:d1'}), NOW)
    assert 'too_many_layers' in pol['conflicts']
    assert pol['unattended']['enabled'] is False
    assert pol['unattended']['reason'] == 'too_many_layers'
    result = fp.authorize_unattended(pol, 'd1', 'install', 'r1', NOW)
    assert not result['allowed'] and 'policy_conflict' in result['blockers']
    # even the narrowest layer's own valid opt-in is not honored over the cap
    own = fp.resolve_effective_policy(_over_cap(
        {'scope': 'group'}, {'scope': 'device:d1', 'unattended': _opt()}), NOW)
    assert not fp.authorize_unattended(own, 'd1', 'install', 'r1', NOW)['allowed']


def test_over_cap_layers_keep_narrow_and_broad_exclusions_sticky():
    pol = fp.resolve_effective_policy(_over_cap(
        {'scope': 'group'}, {'scope': 'device:d1', 'excluded': True}), NOW)
    assert pol['excluded'] is True and 'device:d1' in pol['excluded_by']
    assert 'too_many_layers' in pol['conflicts']
    assert fp.evaluate_device(pol, '9.9', NOW)['state'] == 'excluded'
    broad = [{'scope': 'fleet', 'excluded': True}] + [
        {'scope': f's{i}'} for i in range(fp.MAX_LAYERS + 2)]
    p = fp.resolve_effective_policy(broad, NOW)
    assert p['excluded'] is True and p['excluded_by'] == ['fleet']
    assert 'excluded' in fp.authorize_unattended(p, 'd1', 'install', 'r1', NOW)['blockers']


def test_exactly_max_layers_is_not_a_conflict():
    pol = fp.resolve_effective_policy(
        [{'scope': f's{i}'} for i in range(fp.MAX_LAYERS - 1)]
        + [{'scope': 'device:d1', 'unattended': _opt()}], NOW)
    assert 'too_many_layers' not in pol['conflicts']
    assert fp.authorize_unattended(pol, 'd1', 'install', 'r1', NOW)['allowed']


def test_integers_beyond_float_range_are_invalid_not_overflow():
    # #2423: math.isfinite() on such an int raised OverflowError instead of failing closed.
    for value in (10**400, -10**400):
        r = _allowed(layers({'scope': 'f', 'unattended': _opt(expires_at=value)}))
        assert not r['allowed'] and r['blockers'] == ['expired_or_missing_expiry']
        p = fp.resolve_effective_policy(layers(
            {'scope': 'f', 'min_version': '2.0', 'exception': {'expires_at': value}}), NOW)
        assert p['exception'] is None
        pol = fp.resolve_effective_policy(layers(
            {'scope': 'f', 'min_version': '1.0', 'deferred_until': value}), NOW)
        assert pol['conflicts'] == ['deferred_until_invalid']
        assert fp.evaluate_device(pol, '1.0', NOW)['compliant'] is False
    big = 10**15  # an int within float range still counts as a valid expiry
    assert _allowed(layers({'scope': 'f', 'unattended': _opt(expires_at=big)}))['allowed']
