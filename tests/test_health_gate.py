import time

import pytest

from app import freeze_reviews, health_gate, health_trends, worker
from app.db import Audit, Host, Job, Package, Session
from tests.test_patch_preflight import telemetry, add_host
from tests.test_route_roles import session_for

URL = '/api/hosts/pre/patch-preflight'
ON = {'enabled': True, 'expected_revision': 0, 'reason': 'reviewed clock evidence'}


def sample(**kwargs):
    data = telemetry(collected=time.time(), **kwargs)
    for key, (source, scope) in health_trends.SOURCES.items():
        data[key].update(collected=data['collected'], source=source, scope=scope, applicability='supported')
    return data


@pytest.mark.parametrize('field', ['disk', 'inodes', 'memory', 'synchronized'])
def test_threshold_and_clock(field):
    assert not health_gate.blockers(sample(), time.time())
    assert health_gate.blockers(sample(**{field: False if field == 'synchronized' else (100, 10)}), time.time())


def test_stale_or_mixed_evidence():
    data = sample()
    assert health_gate.blockers(data, time.time()+1800)
    assert health_gate.blockers(data, time.time()-1800)
    for name in health_trends.SOURCES:
        for field in ('collected', 'source', 'scope', 'applicability'):
            data = sample()
            del data[name][field]
            assert health_gate.blockers(data, time.time())


def test_admin_revision_and_admission(admin):
    add_host('pre', sample(synchronized=False))
    with Session() as s:
        s.get(Host, 'pre').last_repo = time.time()
        s.commit()
    operator = session_for(admin, 'operator')
    assert operator.get(URL).json()['gate']['enabled'] is False
    assert operator.put(URL, json=ON).status_code == 403
    for bad in [{'enabled': 1}, {'reason': '  '}, {'expected_revision': False}, {'override': True}]:
        assert admin.put(URL, json={**ON, **bad}).status_code == 422
    result = admin.put(URL, json=ON).json()
    assert result['gate']['reasons'] and result['gate']['revision'] == 1
    assert admin.put(URL, json=ON).status_code == 409
    res = operator.post('/api/hosts/pre/patch', json={'packages': ['demo']})
    assert res.status_code == 409 and 'Patch health policy' in res.text
    with Session() as s:
        assert not s.query(Job).count()
        assert ON['reason'] in s.query(Audit).filter_by(action='patch-health-policy').one().detail
    assert not admin.put(URL, json={**ON, 'enabled': False, 'expected_revision': 1}).json()['gate']['enabled']


@pytest.mark.parametrize('reboot', [False, True])
def test_fresh_when_queued_but_unhealthy_before_dispatch(admin, monkeypatch, reboot):
    add_host('pre', sample())
    assert not admin.put(URL, json=ON).json()['gate']['reasons']
    policy = {'reboot': reboot, 'rollback': False}
    with Session() as s:
        s.get(Host, 'pre').last_repo = time.time()
        s.add(Package(id='pre:demo', host_id='pre', name='demo', installed='1', candidate='2'))
        s.add(Job(id='one', host_id='pre', action='patch', payload={'packages': ['demo=2'], '_recovery_policy': policy}))
        s.commit()
    calls = []
    def call(host, request, **kwargs):
        calls.append(request['action'])
        if request['action'] == 'health':
            return {'failed_units': '', 'collector_active': True, 'reboot_required': False}
        return {}
    monkeypatch.setattr(worker.ssh, 'call', call)
    monkeypatch.setattr(worker, 'save_inventory', lambda *args: None)
    monkeypatch.setattr(worker.operations, 'recovery_policy', lambda *args: policy)
    def late_change(s, job):
        s.get(Host, 'pre').telemetry = sample(disk=(100, 1))
        s.commit()
    monkeypatch.setattr(freeze_reviews, 'before_change', late_change)
    worker.execute('one')
    assert calls == (['inventory', 'health'] if reboot else ['inventory'])
    with Session() as s:
        job = s.get(Job, 'one')
        assert job.state == 'failed' and 'Patch health policy' in job.output
