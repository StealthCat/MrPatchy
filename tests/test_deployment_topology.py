import pytest

from app import deployment_topology as t

NOW=10000
def c(id,host,kind='worker',source='registration',conf='verified',at=NOW-10,**k):
    return dict(id=id,kind=kind,host_identity=host,source=source,confidence=conf,observed_at=at,**k)

def test_colocated_workers_are_not_independent():
    rows=t.classify([c('w1','h1'),c('w2','h1')],NOW)
    r=t.redundancy(rows,'worker')
    assert not r['independent'] and r['domains']==[['w1','w2']]

def test_distinct_hosts_are_independent():
    rows=t.classify([c('w1','h1'),c('w2','h2')],NOW)
    assert t.redundancy(rows,'worker')['independent']

def test_shared_storage_merges_domains():
    rows=t.classify([c('d1','h1','db',storage_id='san'),c('d2','h2','db',storage_id='san')],NOW)
    assert not t.redundancy(rows,'db')['independent']

def test_name_match_stale_and_missing_never_proven():
    rows=t.classify([c('w1','h1',source='config',conf='declared'),c('w2','h2',at=NOW-9999),c('w3',None)],NOW)
    assert [r['state'] for r in rows]==['unverified','stale','unknown']
    r=t.redundancy(rows,'worker')
    assert not r['independent'] and r['unproven']==['w1','w2','w3'] and r['reason']=='no proven placement'

def test_manual_cannot_override_fresh_conflicting_proof():
    rows=t.classify([c('w1','h1'),c('w1','h2',source='manual',conf='declared')],NOW)
    assert rows[0]['host_identity']=='h1' and rows[0]['conflict']
    rows=t.classify([c('w1','h1',at=NOW-9999),c('w1','h2',source='manual',conf='declared')],NOW)
    assert rows[0]['host_identity']=='h2' and rows[0]['state']=='unverified'

def test_future_timestamp_and_bad_input():
    assert t.classify([c('w1','h1',at=NOW+99999)],NOW)[0]['state']=='stale'
    with pytest.raises(ValueError):t.classify([c('','h1')],NOW)
    with pytest.raises(ValueError):t.classify([c('w1','h1'),c('w1','h2')],NOW)


INVALID_NUMBERS = [
    pytest.param(float('nan'), id='nan'),
    pytest.param(float('inf'), id='positive-infinity'),
    pytest.param(-float('inf'), id='negative-infinity'),
    pytest.param(10**1000, id='huge-integer'),
    pytest.param(-(10**1000), id='huge-negative-integer'),
    pytest.param(True, id='boolean'),
    pytest.param(None, id='missing'),
    pytest.param('not-a-time', id='text'),
]


def assert_unproven(rows):
    assert [row['state'] for row in rows] == ['unknown', 'unknown']
    assert t.failure_domains(rows) == []
    verdict = t.redundancy(rows, 'worker')
    assert not verdict['independent'] and verdict['unproven'] == ['w1', 'w2']


@pytest.mark.parametrize('invalid', INVALID_NUMBERS)
def test_invalid_observation_time_cannot_prove_host_independence(invalid):
    rows = t.classify([c('w1', 'h1', at=invalid), c('w2', 'h2', at=invalid)], NOW)
    assert_unproven(rows)


@pytest.mark.parametrize('invalid', INVALID_NUMBERS)
def test_invalid_current_time_cannot_prove_host_independence(invalid):
    assert_unproven(t.classify([c('w1', 'h1'), c('w2', 'h2')], invalid))


@pytest.mark.parametrize('invalid', INVALID_NUMBERS + [pytest.param(False, id='false'), pytest.param(-1, id='negative-window')])
def test_invalid_freshness_window_cannot_prove_host_independence(invalid):
    assert_unproven(t.classify([c('w1', 'h1', at=NOW), c('w2', 'h2', at=NOW)], NOW, invalid))


def test_nan_freshness_cannot_revive_stale_proof():
    components = [c('w1', 'h1', at=NOW-9999), c('w2', 'h2', at=NOW-9999)]
    assert [row['state'] for row in t.classify(components, NOW)] == ['stale', 'stale']
    assert_unproven(t.classify(components, NOW, float('nan')))


def test_invalid_automatic_timestamp_is_not_conflicting_verified_proof():
    rows = t.classify([c('w1', 'auto-host', at=float('nan')),
                       c('w1', 'declared-host', source='manual', conf='declared')], NOW)
    assert rows[0]['source'] == 'manual' and rows[0]['host_identity'] == 'declared-host'
    assert rows[0]['state'] == 'unverified' and not rows[0].get('conflict')
    assert not t.redundancy(rows, 'worker')['independent']


def test_valid_zero_window_keeps_only_exact_current_observations():
    rows = t.classify([c('w1', 'h1', at=NOW), c('w2', 'h2', at=NOW)], NOW, 0)
    assert t.redundancy(rows, 'worker')['independent']
    old = t.classify([c('w1', 'h1', at=NOW-1), c('w2', 'h2', at=NOW+1)], NOW, 0)
    assert [row['state'] for row in old] == ['stale', 'stale']
    assert not t.redundancy(old, 'worker')['independent']


def test_large_finite_clock_and_window_remain_supported():
    rows = t.classify([c('w1', 'h1', at=1e100), c('w2', 'h2', at=1e100)], 1e100, 1e90)
    assert t.redundancy(rows, 'worker')['independent']
