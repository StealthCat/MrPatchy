"""Pure package patch deferral contract (#2332, part of #340)."""
import copy

from app import patch_deferrals as pd

DAY = 86400.0
T0 = 1_800_000_000.0


def make(package='openssl', version='3.0.2-1', server_ids=None, owner='alice', reason='vendor regression',
         created=T0, expires=T0 + 7 * DAY):
    result = pd.create_deferral(package, version, [] if server_ids is None else server_ids, owner, reason, created, expires)
    assert result['ok'], result
    return result['deferral']


def pkg(name='openssl', candidate='3.0.2-1', priority='normal'):
    return {'name': name, 'candidate': candidate, 'priority': priority}


def test_create_records_canonical_digest_and_sorted_scope():
    d = make(server_ids=['h2', 'h1', 'h2'])
    assert d['server_ids'] == ['h1', 'h2']
    assert d['digest'] == pd.digest(d) and len(d['digest']) == 64
    assert pd.valid(d)
    assert pd.created_history(d) == {'action': 'created', 'actor': 'alice', 'at': T0, 'before': None, 'after': d['digest']}


def test_create_refuses_bad_input_with_reason():
    cases = [
        ('', None, [], 'a', 'r', T0, T0 + DAY),
        ('bad name', None, [], 'a', 'r', T0, T0 + DAY),
        ('pkg', 'v 1', [], 'a', 'r', T0, T0 + DAY),
        ('pkg', None, 'h1', 'a', 'r', T0, T0 + DAY),
        ('pkg', None, [''], 'a', 'r', T0, T0 + DAY),
        ('pkg', None, ['x'] * 501, 'a', 'r', T0, T0 + DAY),
        ('pkg', None, [], ' ', 'r', T0, T0 + DAY),
        ('pkg', None, [], 'a', '', T0, T0 + DAY),
        ('pkg', None, [], 'a', 'r' * 201, T0, T0 + DAY),
        ('pkg', None, [], 'a', 'r', T0, None),
        ('pkg', None, [], 'a', 'r', T0, T0),
        ('pkg', None, [], 'a', 'r', T0, T0 - 1),
        ('pkg', None, [], 'a', 'r', T0, T0 + 90 * DAY + 1),
        ('pkg', None, [], 'a', 'r', T0, float('inf')),
        ('pkg', None, [], 'a', 'r', True, T0),
        ('pkg', None, [], 'a', 'r', 'now', T0),
    ]
    for args in cases:
        result = pd.create_deferral(*args)
        assert result['ok'] is False and result['reason'], args


def test_ninety_days_exactly_is_allowed():
    assert pd.create_deferral('pkg', None, [], 'a', 'r', T0, T0 + 90 * DAY)['ok']


def test_active_deferral_defers_matching_package_only():
    d = make()
    result = pd.apply([pkg(), pkg('bash', '5.2')], [d], 'h1', T0 + DAY)
    assert [p['name'] for p in result['eligible']] == ['bash']
    assert result['deferred'][0]['package']['name'] == 'openssl'
    assert result['deferred'][0]['until'] == d['expires_at']
    assert result['authorizes_dispatch'] is False


def test_scope_limits_deferral_to_listed_servers():
    d = make(server_ids=['h1'])
    assert pd.apply([pkg()], [d], 'h1', T0 + DAY)['deferred']
    other = pd.apply([pkg()], [d], 'h2', T0 + DAY)
    assert other['eligible'] == [pkg()] and not other['deferred'] and other['unused'] == []


def test_newer_candidate_than_pinned_version_is_eligible():
    d = make(version='3.0.2-1')
    result = pd.apply([pkg(candidate='3.0.2-2')], [d], 'h1', T0 + DAY)
    assert result['eligible'] and not result['deferred']
    assert result['findings'][0]['state'] == 'superseded'


def test_any_version_deferral_covers_any_candidate():
    d = make(version=None)
    assert pd.apply([pkg(candidate='9.9')], [d], 'h1', T0 + DAY)['deferred']


def test_expired_deferral_reenters_normal_scheduling():
    d = make()
    result = pd.apply([pkg()], [d], 'h1', d['expires_at'])
    assert result['eligible'] == [pkg()] and not result['deferred']
    assert result['findings'][0]['state'] == 'expired'
    assert result['requires_review'] is False


def test_future_deferral_does_not_apply_yet():
    d = make()
    result = pd.apply([pkg()], [d], 'h1', T0 - 1)
    assert result['eligible'] and result['findings'][0]['state'] == 'pending'


def test_tampered_deferral_is_invalid_and_never_applies():
    d = make(server_ids=['h1'])
    for field, value in [('expires_at', d['expires_at'] + DAY), ('server_ids', []), ('package', 'bash'),
                         ('version', None), ('owner', 'mallory'), ('review', {'actor': 'bob', 'at': T0})]:
        bad = dict(d, **{field: value})
        assert not pd.valid(bad), field
        result = pd.apply([pkg(), pkg('bash')], [bad], 'h1', T0 + DAY)
        assert not result['deferred'], field
        assert any(f['state'] == 'invalid' for f in result['findings'])
        assert result['requires_review'] is True
    assert not pd.valid(None) and not pd.valid({})
    result = pd.apply([pkg()], ['junk'], 'h1', T0)
    assert result['eligible'] == [pkg()] and result['findings'][0]['state'] == 'invalid'


def test_invalid_deferral_with_forged_matching_digest_but_bad_fields_rejected():
    bad = make()
    bad['expires_at'] = bad['created_at'] + 100 * DAY
    bad['digest'] = pd.digest(bad)
    assert not pd.valid(bad)
    assert not pd.apply([pkg()], [bad], 'h1', T0 + DAY)['deferred']


def test_critical_package_needs_second_person_review():
    d = make()
    critical = pkg(priority='critical')
    result = pd.apply([critical], [d], 'h1', T0 + DAY)
    assert result['eligible'] == [critical]
    assert result['findings'][0]['state'] == 'requires_review' and result['requires_review']
    assert pd.revise(d, 'reviewed', 'ALICE ', T0 + 1)['ok'] is False
    reviewed = pd.revise(d, 'reviewed', 'bob', T0 + 1)
    assert reviewed['ok'] and reviewed['history']['before'] == d['digest']
    assert reviewed['history']['after'] == reviewed['deferral']['digest']
    assert pd.apply([critical], [reviewed['deferral']], 'h1', T0 + DAY)['deferred']
    # High priority needs no extra review.
    assert pd.apply([pkg(priority='high')], [d], 'h1', T0 + DAY)['deferred']


def test_forged_self_review_does_not_unlock_critical():
    d = make()
    d['review'] = {'actor': 'alice', 'at': T0}
    d['digest'] = pd.digest(d)
    assert pd.valid(d)
    assert not pd.apply([pkg(priority='critical')], [d], 'h1', T0 + DAY)['deferred']


def test_extension_is_bounded_from_revision_time_and_clears_review():
    d = pd.revise(make(), 'reviewed', 'bob', T0 + 1)['deferral']
    at = T0 + 5 * DAY
    assert not pd.revise(d, 'extended', 'alice', at, at + 90 * DAY + 1)['ok']
    assert not pd.revise(d, 'extended', 'alice', at, d['expires_at'])['ok']
    assert not pd.revise(d, 'extended', 'alice', at, None)['ok']
    extended = pd.revise(d, 'extended', 'alice', at, at + 90 * DAY)
    assert extended['ok'] and pd.valid(extended['deferral'])
    assert extended['deferral']['expires_at'] == at + 90 * DAY and extended['deferral']['review'] is None
    assert extended['history']['action'] == 'extended'
    assert not pd.apply([pkg(priority='critical')], [extended['deferral']], 'h1', at + DAY)['deferred']


def test_revoked_deferral_never_applies_and_cannot_change():
    d = make()
    revoked = pd.revise(d, 'revoked', 'carol', T0 + 1)
    assert revoked['ok'] and revoked['deferral']['revoked'] is True
    result = pd.apply([pkg()], [revoked['deferral']], 'h1', T0 + DAY)
    assert result['eligible'] and result['findings'][0]['state'] == 'revoked'
    assert not pd.revise(revoked['deferral'], 'extended', 'alice', T0 + 2, T0 + 30 * DAY)['ok']


def test_revise_refuses_bad_requests():
    d = make()
    assert not pd.revise(d, 'created', 'bob', T0)['ok']
    assert not pd.revise(d, 'deleted', 'bob', T0)['ok']
    assert not pd.revise(d, 'reviewed', '', T0)['ok']
    assert not pd.revise(d, 'reviewed', 'bob', d['expires_at'])['ok']
    assert not pd.revise(dict(d, owner='x'), 'reviewed', 'bob', T0)['ok']


def test_expiring_soon_and_unused_are_reported():
    soon = make(expires=T0 + 4 * DAY)
    idle = make(package='bash')
    elsewhere = make(package='curl', server_ids=['h9'])
    result = pd.apply([pkg()], [soon, idle, elsewhere], 'h1', T0 + 2 * DAY)
    assert result['expiring_soon'] == [0]
    assert result['unused'] == [1]
    assert result['requires_review'] is True


def test_apply_does_not_mutate_inputs_and_never_adds_packages():
    d = make()
    packages = [pkg(), pkg('bash')]
    before = copy.deepcopy((packages, [d]))
    result = pd.apply(packages, [d], 'h1', T0 + DAY)
    assert (packages, [d]) == before
    assert len(result['eligible']) + len(result['deferred']) == len(packages)
    assert pd.apply([], [d], 'h1', T0 + DAY)['eligible'] == []


BAD_TIMES = [float('nan'), float('inf'), float('-inf'), 1e100, -1.0, 10**400, -(10**400),
             pd.MAX_TIMESTAMP + 1, '1800000000', None, True]


def test_unusable_evaluation_time_never_applies_a_deferral():
    # A NaN time made both expiry comparisons false and kept an expired deferral active.
    expired = make(created=T0, expires=T0 + DAY)
    active = make(package='curl', version=None)
    packages = [pkg(), pkg('curl', '8.0')]
    for now in BAD_TIMES:
        out = pd.apply(packages, [expired, active], 'h1', now)
        assert out['deferred'] == [] and out['eligible'] == packages, repr(now)
        assert out['findings'][0]['state'] == 'invalid_now'
        assert out['requires_review'] is True and out['authorizes_dispatch'] is False
    control = pd.apply(packages, [expired, active], 'h1', T0 + 2 * DAY)
    assert [item['package']['name'] for item in control['deferred']] == ['curl']


def test_unusable_times_are_refused_without_raising():
    for bad in BAD_TIMES:
        assert pd.create_deferral('pkg', None, [], 'a', 'r', bad, T0 + DAY)['ok'] is False, repr(bad)
        assert pd.create_deferral('pkg', None, [], 'a', 'r', T0, bad)['ok'] is False, repr(bad)
        d = make()
        assert pd.revise(d, 'reviewed', 'bob', bad)['ok'] is False, repr(bad)
        assert pd.revise(d, 'extended', 'alice', T0 + DAY, expires_at=bad)['ok'] is False, repr(bad)
        forged = dict(make(), created_at=bad)
        forged['digest'] = 'x' * 64
        assert pd.valid(forged) is False


def test_integer_times_and_range_edge_still_work():
    d = make(created=int(T0), expires=int(T0 + DAY))
    assert d['created_at'] == T0 and pd.valid(d)
    assert len(pd.apply([pkg()], [d], 'h1', int(T0 + 60))['deferred']) == 1
    edge = pd.create_deferral('pkg', None, [], 'a', 'r', pd.MAX_TIMESTAMP - DAY, pd.MAX_TIMESTAMP)
    assert edge['ok'] is True
