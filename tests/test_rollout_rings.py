import pytest

from app import rollout_rings as r

INV = {f'h{i}': {'service': 'web' if i < 4 else 'db', 'site': 'a' if i % 2 else 'b'} for i in range(6)}


def definition(**over):
    d = {'version': 1, 'rings': [
        {'name': 'canary', 'canary': True, 'hosts': ['h0'], 'soak_seconds': 600},
        {'name': 'main', 'hosts': ['h1', 'h2', 'h3', 'h4', 'h5'], 'max_parallel': 3, 'max_failures': 1}],
        'limits': [{'scope': 'service', 'name': 'web', 'max_unavailable': 2}]}
    d.update(over)
    return d


@pytest.mark.parametrize('bad', [
    {'version': 2, 'rings': []},
    {'version': 1, 'rings': []},
    {'version': 1, 'rings': [{'name': 'a', 'hosts': ['h0']}, {'name': 'a', 'hosts': ['h1']}]},
    {'version': 1, 'rings': [{'name': 'a', 'hosts': ['h0']}, {'name': 'b', 'hosts': ['h0']}]},
    {'version': 1, 'rings': [{'name': 'a', 'hosts': ['h0']}, {'name': 'b', 'canary': True, 'hosts': ['h1']}]},
    {'version': 1, 'rings': [{'name': 'a', 'hosts': ['h0'], 'max_parallel': 0}]},
    {'version': 1, 'rings': [{'name': 'a', 'hosts': ['h0'], 'max_parallel': True}]},
    {'version': 1, 'rings': [{'name': 'a', 'hosts': ['h0'], 'soak_seconds': 10**9}]},
    {'version': 1, 'rings': [{'name': 'a', 'hosts': ['bad host']}]},
    {'version': 1, 'rings': [{'name': 'a', 'hosts': ['h0']}], 'limits': [{'scope': 'zone', 'name': 'x', 'max_unavailable': 1}]},
])
def test_validate_rejects(bad):
    with pytest.raises(r.RingError):
        r.validate(bad)


def test_plan_is_exact_and_digest_stable():
    a, b = r.plan(definition(), INV), r.plan(definition(), INV)
    assert a['digest'] == b['digest']
    assert a['members']['h4'] == {'service': 'db', 'site': 'b'}
    assert r.plan(definition(limits=[]), INV)['digest'] != a['digest']
    with pytest.raises(r.RingError, match='not in inventory'):
        r.plan(definition(), {'h0': {}})


def test_canary_first_then_soak_then_advance():
    p = r.plan(definition(), INV)
    s = r.admit(p, {'ring': 0}, 100)
    assert (s['action'], s['hosts']) == ('start', ['h0'])
    assert r.admit(p, {'ring': 0, 'in_flight': ['h0']}, 100)['action'] == 'wait'
    done = {'ring': 0, 'done': ['h0']}
    assert 'ring_finished_at' in r.admit(p, done, 100)['reason']
    assert r.admit(p, {**done, 'ring_finished_at': 100}, 400)['reason'].endswith('300s remaining')
    assert r.admit(p, {**done, 'ring_finished_at': 100}, 700)['action'] == 'wait'  # no health yet (#2492)
    healthy = {'h0': {'state': 'healthy', 'observed_at': 700}}
    assert r.admit(p, {**done, 'ring_finished_at': 100, 'health': healthy}, 700)['action'] == 'advance'
    assert r.admit(p, {'ring': 2}, 0)['action'] == 'complete'


def test_availability_budget_counts_existing_outages_and_other_rollouts():
    p = r.plan(definition(), INV)
    s = r.admit(p, {'ring': 1}, 0)
    assert s['hosts'] == ['h1', 'h2', 'h4']  # web budget 2; db host h4 unconstrained
    assert any('h3' in b for b in s['blocked'])
    s = r.admit(p, {'ring': 1, 'done': [], 'unavailable': ['h0']}, 0)  # outage outside the ring uses budget
    assert s['hosts'] == ['h1', 'h4', 'h5']
    s = r.admit(p, {'ring': 1, 'unavailable': ['h1']}, 0)  # already-down pending host adds no new outage
    assert s['hosts'][:2] == ['h1', 'h2']
    s = r.admit(p, {'ring': 1, 'unavailable': ['h2', 'h3']}, 0)  # budget already spent
    assert s['hosts'] == ['h2', 'h3', 'h4']  # h1 would be a third outage


def test_budget_blocks_all_is_visible():
    p = r.plan(definition(limits=[{'scope': 'service', 'name': 'web', 'max_unavailable': 0}], rings=[
        {'name': 'a', 'hosts': ['h1', 'h2']}]), INV)
    s = r.admit(p, {}, 0)
    assert s['action'] == 'wait' and len(s['blocked']) == 2


def test_failures_halt_and_failed_hosts_keep_capacity():
    p = r.plan(definition(), INV)
    assert r.admit(p, {'ring': 1, 'failed': ['h4', 'h5']}, 0)['action'] == 'halt'
    s = r.admit(p, {'ring': 1, 'failed': ['h1']}, 0)  # within threshold; h1 still consumes budget
    assert 'h2' in s['hosts'] and 'h3' not in s['hosts']


def test_uncertain_outcome_blocks_new_work():
    p = r.plan(definition(), INV)
    s = r.admit(p, {'ring': 1, 'uncertain': ['h4']}, 0)
    assert s['action'] == 'wait' and 'uncertain' in s['reason']


def test_parallelism_and_state_validation():
    p = r.plan(definition(), INV)
    assert r.admit(p, {'ring': 1, 'in_flight': ['h4', 'h5', 'h1']}, 0)['reason'] == 'ring parallelism is full'
    with pytest.raises(r.RingError):
        r.admit(p, {'ring': 1, 'done': 'h1'}, 0)
    with pytest.raises(r.RingError):
        r.admit(p, {'ring': 9}, 0)
    with pytest.raises(r.RingError):
        r.admit(p, {'ring': 0, 'done': ['h0'], 'ring_finished_at': 500}, 100)


def test_external_host_outage_consumes_same_service_budget():
    d=definition(rings=[{'name':'only','hosts':['h0']}],
        limits=[{'scope':'service','name':'web','max_unavailable':1}])
    p=r.plan(d,{**INV,'external':{'service':'web','site':'a'}})
    assert r.admit(p,{'unavailable':['external']},100)['action']=='wait'
    assert 'external' not in p['members']


@pytest.mark.parametrize('bad',[float('nan'),float('inf'),float('-inf')])
def test_nonfinite_soak_evidence_never_advances(bad):
    p=r.plan(definition(),INV)
    with pytest.raises(r.RingError):r.admit(p,{'done':['h0'],'ring_finished_at':bad},100)
    with pytest.raises(r.RingError):r.admit(p,{},bad)


def test_unknown_limited_scope_membership_requires_current_inventory():
    with pytest.raises(r.RingError):r.plan(definition(),{**INV,'external':{'site':'a'}})


def test_strict_definition_rejects_unknown_fields_and_newline_names():
    with pytest.raises(r.RingError):r.validate({**definition(),'soakSeconds':100})
    with pytest.raises(r.RingError):r.validate(definition(rings=[{'name':'ring\n','hosts':['h0']}]))


@pytest.mark.parametrize('huge', [10**400, -10**400])
def test_integer_times_beyond_float_range_raise_ring_error(huge):
    # #2423: math.isfinite() on such an int raised OverflowError instead of RingError.
    p = r.plan(definition(), INV)
    with pytest.raises(r.RingError, match='finite current time'):
        r.admit(p, {'ring': 0}, huge)
    with pytest.raises(r.RingError, match='ring_finished_at'):
        r.admit(p, {'ring': 0, 'done': ['h0'], 'ring_finished_at': huge}, 100)
    late = {'h0': {'state': 'healthy', 'observed_at': 10**15}}
    assert r.admit(p, {'ring': 0, 'done': ['h0'], 'ring_finished_at': 100, 'health': late}, 10**15)['action'] == 'advance'
    with pytest.raises(r.RingError, match='finite current time'):
        r.admit(p, {'ring': 0, 'done': ['h0'], 'ring_finished_at': 100, 'health': {'h0': {'state': 'healthy', 'observed_at': huge}}}, huge)
    assert r.admit(p, {'ring': 0, 'done': ['h0'], 'ring_finished_at': 100,
                       'health': {'h0': {'state': 'healthy', 'observed_at': huge}}}, 10**6)['action'] == 'wait'


# #2492: a finished ring advances only after fresh post-soak application health.
SOAK = {'ring': 0, 'done': ['h0'], 'ring_finished_at': 100}  # canary soak ends at 700


def _obs(state, at):
    return {'state': state, 'observed_at': at}


def _gate(health, now=800, **kw):
    return r.admit(r.plan(definition(), INV), {**SOAK, 'health': health}, now, **kw)


@pytest.mark.parametrize('cursor,recovered', [(0, 'advance'), (1, 'start'), (2, 'complete')])
def test_current_outage_overrides_prior_success_until_recovery(cursor, recovered):
    plan = r.plan(definition(), INV)
    state = {**SOAK, 'ring': cursor, 'health': {'h0': _obs('healthy', 795)}}
    decision = r.admit(plan, {**state, 'unavailable': ['h0']}, 800)
    assert decision['action'] == 'wait'
    assert decision['blocked'] == ['h0']
    assert r.admit(plan, state, 800)['action'] == recovered


def test_outage_does_not_mask_unhealthy_soak_or_exceeded_failure_threshold():
    plan = r.plan(definition(), INV)
    state = {**SOAK, 'unavailable': ['h0'], 'health': {'h0': _obs('unhealthy', 795)}}
    assert r.admit(plan, state, 800)['action'] == 'halt'
    assert r.admit(plan, {**state, 'ring': 1, 'failed': ['h4', 'h5']}, 800)['action'] == 'halt'


def test_fresh_post_soak_health_advances():
    s = _gate({'h0': _obs('healthy', 700)})
    assert (s['action'], s['blocked']) == ('advance', [])
    assert 'application health passed' in s['reason']


@pytest.mark.parametrize('health,reason', [
    ({}, 'no health observation'),
    ({'h0': _obs('unknown', 750)}, 'health is unknown'),
    ({'h0': _obs('healthy', 699)}, 'before the soak ended'),
    ({'h0': _obs('healthy', 99)}, 'before the ring finished'),
    ({'h0': _obs('healthy', 801)}, 'in the future'),
    ({'h0': _obs('healthy', float('nan'))}, 'malformed'),
    ({'h0': _obs('healthy', float('inf'))}, 'malformed'),
    ({'h0': _obs('healthy', 10**400)}, 'malformed'),
    ({'h0': _obs('healthy', -1)}, 'malformed'),
    ({'h0': _obs('healthy', True)}, 'malformed'),
    ({'h0': _obs('Healthy', 750)}, 'malformed'),
    ({'h0': {'state': 'healthy'}}, 'malformed'),
    ({'h0': {**_obs('healthy', 750), 'extra': 1}}, 'malformed'),
    ({'h0': 'healthy'}, 'malformed'),
    ({'h1': _obs('healthy', 750)}, 'no health observation'),
])
def test_missing_or_untrusted_health_never_advances(health, reason):
    s = _gate(health)
    assert s['action'] == 'wait'
    assert 'fresh post-soak application health is required' in s['reason']
    assert len(s['blocked']) == 1 and s['blocked'][0].startswith('h0: ') and reason in s['blocked'][0]


def test_stale_health_waits_with_bounded_max_age():
    assert _gate({'h0': _obs('healthy', 700)}, now=1600)['action'] == 'advance'  # exactly 900s old
    s = _gate({'h0': _obs('healthy', 700)}, now=1601)
    assert s['action'] == 'wait' and 'older than 900s' in s['blocked'][0]
    assert _gate({'h0': _obs('healthy', 700)}, now=1601, health_max_age=1000)['action'] == 'advance'
    for bad in (0, -1, 86401, True, 1.5, float('nan')):
        with pytest.raises(r.RingError, match='health_max_age'):
            _gate({'h0': _obs('healthy', 700)}, health_max_age=bad)


def test_unhealthy_after_finish_halts_even_mid_soak():
    s = _gate({'h0': _obs('unhealthy', 300)}, now=400)  # canary fails during its soak
    assert s['action'] == 'halt' and s['blocked'] == ['h0: unhealthy after the ring finished']
    assert _gate({'h0': _obs('unhealthy', 750)})['action'] == 'halt'
    # A report from before the ring finished is not evidence about the rollout.
    assert _gate({'h0': _obs('unhealthy', 50)}, now=400)['reason'].endswith('300s remaining')
    assert _gate({'h0': _obs('healthy', 300)}, now=400)['reason'].endswith('300s remaining')


def test_every_completed_host_needs_health_and_failed_hosts_are_not_required():
    d = definition(rings=[{'name': 'main', 'hosts': ['h1', 'h2', 'h4'], 'max_failures': 1}], limits=[])
    p = r.plan(d, INV)
    base = {'ring': 0, 'done': ['h1', 'h2'], 'failed': ['h4'], 'ring_finished_at': 100}
    one = {'h1': _obs('healthy', 150)}
    s = r.admit(p, {**base, 'health': one}, 200)
    assert s['action'] == 'wait' and s['blocked'] == ['h2: no health observation']
    both = {**one, 'h2': _obs('healthy', 150)}
    assert r.admit(p, {**base, 'health': both}, 200)['action'] == 'advance'
    mixed = {**both, 'h2': _obs('unhealthy', 150)}
    assert r.admit(p, {**base, 'health': mixed}, 200)['action'] == 'halt'


@pytest.mark.parametrize('bad', [[], 'healthy', [('h0', {})], None])
def test_health_must_be_a_mapping(bad):
    with pytest.raises(r.RingError, match='health must be a mapping'):
        r.admit(r.plan(definition(), INV), {**SOAK, 'health': bad}, 800)


@pytest.mark.parametrize('cursor', [0, 1, 2])
def test_no_healthy_canary_cannot_advance_even_when_failure_is_allowed(cursor):
    d = definition()
    d['rings'][0]['max_failures'] = 1
    p = r.plan(d, INV)
    decision = r.admit(p, {'ring': cursor, 'failed': ['h0'], 'ring_finished_at': 100}, 800)
    assert decision['action'] == 'halt' and not decision['hosts']


@pytest.mark.parametrize('cursor', [1, 2])
@pytest.mark.parametrize('status', ['in_flight', 'uncertain'])
def test_advancing_cursor_cannot_bypass_unresolved_canary(cursor, status):
    p = r.plan(definition(), INV)
    decision = r.admit(p, {'ring': cursor, status: ['h0']}, 800)
    assert decision['action'] == 'wait' and decision['blocked'] == ['h0']
    assert decision['hosts'] == []


def test_unrelated_outcomes_keep_using_availability_and_conflicts_halt():
    p = r.plan(definition(), {**INV, 'outside': {'service': 'db', 'site': 'a'}})
    assert r.admit(p, {'uncertain': ['outside']}, 800)['action'] == 'start'
    assert r.admit(p, {'ring': 1, 'failed': ['h1'], 'done': ['h1']}, 800)['action'] == 'halt'
