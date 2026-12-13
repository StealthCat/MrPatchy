import json
import time

import pytest

from sqlalchemy import select

from app import freezes, freeze_reviews, scheduling, operations, worker
from app.db import Session, Setting, Job, Audit
from test_patch_deferral_store import login, add_hosts

URL = '/api/operations/freezes/reviews'


def setup_review(admin, operation='patch'):
    add_hosts('a', 'b')
    now = int(time.time())
    freeze = dict(start=now-10, end=now+600, reason='Test freeze', owner='ops')
    with Session() as s:
        s.add(Setting(key=freezes.KEY, value={'freezes': [freeze]}))
        s.commit()
    digest = admin.get(URL).json()['active'][0]['digest']
    request = dict(action='request', minutes=60, host_id='a', operation=operation, digest=digest, note='Emergency')
    assert admin.post(URL, json={**request, 'minutes': 1441}).status_code == 422
    assert admin.post(URL, json={**request, 'digest': '0'*64}).status_code == 409
    pending = admin.post(URL, json=request).json()['records'][0]
    assert pending['status'] == 'pending' and pending['expires_at'] == freeze['end']
    decision = dict(action='approve', digest=pending['digest'], note='Confirmed')
    assert admin.post(URL, json=decision).status_code == 400
    with Session() as s:
        assert freeze_reviews.dispatch(s, 'a', operation, now+5)[0]
    reviewer = login('checker')
    approved = reviewer.post(URL, json=decision).json()['records'][0]
    assert approved['status'] == 'approved' and approved['decided_by'] == 'checker'
    assert reviewer.post(URL, json=decision).status_code == 409
    return approved, freeze


def test_review_rechecked_for_scope_overlap_window_and_revocation(admin):
    approved, freeze = setup_review(admin)
    now = time.time()
    policy = {'critical': {'bypass_window': True}}
    with Session() as s:
        assert scheduling.allow_window(s, 'a', policy, 'critical', now)
        assert not scheduling.allow_window(s, 'b', policy, 'critical', now)
        assert operations.eligible(s, Job(host_id='a', action='patch', payload={}))
        assert not operations.eligible(s, Job(host_id='a', action='repair', payload={}))
        assert not operations.eligible(s, Job(host_id='a', action='release-upgrade', payload={}))
        assert freeze_reviews.preview(s, 'a', [freeze], now)[0] == []
        assert freeze_reviews.dispatch(s, 'a', 'patch', now,
                {'*freeze':[freeze, dict(freeze, reason='Another')]})[0]
        s.add(Setting(key='window:a', value={'windows':[{'days':[], 'start':0, 'end':1}]}))
        s.commit()
        assert not operations.eligible(s, Job(host_id='a', action='patch', payload={}))
    revoke = dict(action='revoke', digest=approved['digest'], note='Incident resolved')
    assert admin.post(URL, json=revoke).json()['records'][0]['status'] == 'revoked'
    with Session() as s:
        assert not scheduling.allow_window(s, 'a', policy, 'critical', time.time())
        actions = set(s.scalars(select(Audit.action)))
        assert {'freeze exception request','freeze exception approve','freeze exception revoke'} <= actions


def test_calendar_edit_clears_approval_and_malformed_reviews_never_apply(admin):
    setup_review(admin, 'release_upgrade')
    with Session() as s:
        assert not freeze_reviews.dispatch(s, 'a', 'release-upgrade', time.time())[0]
    url = '/api/operations/freezes'
    response = admin.put(url, json={'expected_revision':admin.get(url).json()['revision'], 'freezes':[]})
    assert response.status_code == 200
    assert admin.get(URL).json()['records'] == []
    with Session() as s:
        s.add(Setting(key=freeze_reviews.KEY, value={'records':[{}]}))
        s.commit()
        assert freeze_reviews.dispatch(s, 'a', 'repair', time.time(), {'*freeze':[{'start':0,'end':time.time()+90}]})[0]
    assert not admin.get(URL).json()['valid']


def test_exception_usage_audited_at_worker_claim(admin, monkeypatch):
    approved, _ = setup_review(admin)
    with Session() as s:
        from app.db import Host
        s.add(Job(id='queued', host_id='a', action='patch', payload={
            '_host_revision':s.get(Host, 'a').lifecycle_revision, 'packages':['fixture=2']}))
        s.commit()
    def stop(*args, **kwargs):
        raise ValueError('Fixture stops before remote operations')
    monkeypatch.setattr(worker.ssh, 'call', stop)
    worker.execute('queued')
    with Session() as s:
        event = s.scalar(select(Audit).where(Audit.action == 'freeze exceptions used'))
        assert json.loads(event.detail)['exceptions'] == [approved['id']]


def test_viewer_cannot_review(admin):
    viewer = login('read-only', 'viewer')
    assert viewer.get(URL).status_code == 403
    assert viewer.post(URL, json={'action':'approve','digest':'0'*64,'note':'x'}).status_code == 403


def test_revocation_during_preflight_and_expiry_boundary(admin):
    approved, freeze = setup_review(admin, 'repair')
    with Session() as s:
        retained = s.get(Setting, freeze_reviews.KEY)
        job = Job(id='repair-job', action='repair', host_id='a', payload={})
        assert operations.eligible(s, job)
        assert freeze_reviews.dispatch(s, 'a', 'repair', approved['expires_at'], {'*freeze':[freeze]})[0]
        s.commit()
        body = dict(action='revoke', digest=approved['digest'], note='Withdrawn')
        assert admin.post(URL, json=body).status_code == 200
        with pytest.raises(ValueError, match='Change freeze'):
            freeze_reviews.before_change(s, job)
        assert retained.value['records'][0]['state'] == 'revoked'


def test_release_preflight_does_not_submit_through_a_new_freeze(admin, monkeypatch):
    from app import releases, ssh
    from test_releases import release_job
    with Session() as s:
        host, _, job = release_job(s)
        def status(host, request, **kwargs):
            assert request['action'] == 'release-status'
            now = time.time()
            with Session() as other:
                other.add(Setting(key=freezes.KEY, value={'freezes':[
                    dict(start=now-1, end=now+600, reason='Late freeze', owner='ops')]}))
                other.commit()
            return {'state':'absent'}
        monkeypatch.setattr(ssh, 'call', status)
        with pytest.raises(releases.Refused, match='Change freeze'):
            releases.execute(s, host, job)
        assert '_release_submitted' not in job.payload
