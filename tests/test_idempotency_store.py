"""Durable Idempotency-Key replay on host queue actions (#2478, part of #337)."""
import threading
import time
import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select

from app import idempotency_store, worker
from app.db import Audit, Host, Job, Session
from app.idempotency_store import IdempotencyRecord


def create(admin, name, pinned=True):
    response = admin.post('/api/hosts', json={'name': name, 'address': '192.0.2.31'})
    assert response.status_code == 200, response.text
    identifier = response.json()['id']
    if pinned:
        with Session() as s:
            s.get(Host, identifier).fingerprint = 'SHA256:' + 'C' * 43
            s.commit()
    return identifier


def jobs(identifier, action='refresh'):
    with Session() as s:
        return list(s.scalars(select(Job.id).where(Job.host_id == identifier, Job.action == action)))


def audits(identifier, action='queue refresh'):
    with Session() as s:
        return s.scalar(select(func.count()).select_from(Audit).where(Audit.action == action, Audit.detail == identifier))


def refresh(admin, identifier, key=None):
    headers = {idempotency_store.HEADER: key} if key is not None else {}
    return admin.post('/api/hosts/' + identifier + '/actions/refresh', json={}, headers=headers)


def key():
    return 'retry-' + uuid.uuid4().hex


def test_keyed_retry_returns_the_original_job_without_queuing_or_auditing_again(admin):
    identifier = create(admin, 'Idempotent refresh')
    value = key()
    first = refresh(admin, identifier, value)
    assert first.status_code == 200, first.text
    assert idempotency_store.REPLAYED_HEADER not in first.headers
    again = refresh(admin, identifier, value)
    assert again.status_code == 200, again.text
    assert again.json() == first.json()
    assert again.headers[idempotency_store.REPLAYED_HEADER] == 'true'
    assert jobs(identifier) == [first.json()['job_id']]
    assert audits(identifier) == 1
    with Session() as s:
        stored = s.scalars(select(IdempotencyRecord)).all()
        assert all(value not in (row.id + row.identity + row.fingerprint) for row in stored)


def test_requests_without_a_key_keep_queuing_each_submission(admin):
    identifier = create(admin, 'Unkeyed refresh')
    assert refresh(admin, identifier).status_code == 200
    assert refresh(admin, identifier).status_code == 200
    assert len(jobs(identifier)) == 2


def test_reusing_a_key_for_another_server_or_action_is_rejected(admin):
    identifier = create(admin, 'Idempotent original')
    other = create(admin, 'Idempotent other')
    value = key()
    assert refresh(admin, identifier, value).status_code == 200
    moved = refresh(admin, other, value)
    assert moved.status_code == 422 and 'different request' in moved.json()['detail']
    deploy = admin.post('/api/hosts/' + identifier + '/actions/deploy', json={}, headers={idempotency_store.HEADER: value})
    assert deploy.status_code == 422
    assert jobs(other) == [] and jobs(identifier, 'deploy') == [] and len(jobs(identifier)) == 1


@pytest.mark.parametrize('value', ['short', 'x' * 129, 'has space here', '-leading-dash', 'bad/slash-key'])
def test_malformed_keys_are_rejected_without_echo_or_work(admin, value):
    identifier = create(admin, 'Idempotent malformed')
    response = refresh(admin, identifier, value)
    assert response.status_code == 422 and value not in response.text
    assert jobs(identifier) == []


def test_rejected_submission_stores_nothing_so_a_retry_is_evaluated_again(admin):
    identifier = create(admin, 'Idempotent unpinned', pinned=False)
    value = key()
    assert refresh(admin, identifier, value).status_code == 400
    with Session() as s:
        s.get(Host, identifier).fingerprint = 'SHA256:' + 'D' * 43
        s.commit()
    accepted = refresh(admin, identifier, value)
    assert accepted.status_code == 200 and idempotency_store.REPLAYED_HEADER not in accepted.headers
    assert jobs(identifier) == [accepted.json()['job_id']]


def test_expired_record_is_replaced_by_a_new_submission(admin):
    identifier = create(admin, 'Idempotent expiry')
    value = key()
    first = refresh(admin, identifier, value).json()['job_id']
    with Session() as s:
        for row in s.scalars(select(IdempotencyRecord)):
            row.expires = time.time() - 1
        s.commit()
    second = refresh(admin, identifier, value)
    assert second.status_code == 200 and idempotency_store.REPLAYED_HEADER not in second.headers
    assert second.json()['job_id'] != first and len(jobs(identifier)) == 2
    with Session() as s:
        assert s.scalar(select(func.count()).select_from(IdempotencyRecord).where(IdempotencyRecord.expires <= time.time())) == 0


def test_concurrent_duplicate_rolls_back_its_job_and_returns_the_winner(admin):
    identifier = create(admin, 'Idempotent race')
    request = idempotency_store.prepare('user:race', key(), 'host-action:refresh', [identifier])

    def losing(before_commit):
        with Session() as s:
            def record(session, result):
                # The competing submission commits its own job and record first.
                with Session() as other:
                    winner = worker.stage_job(other, identifier, 'refresh', {})
                    idempotency_store.stage(other, request, {'job_id': winner})
                    other.commit()
                before_commit(session, result)
            return {'job_id': worker.enqueue(s, identifier, 'refresh', before_commit=record)}

    result, replayed = idempotency_store.run(request, losing)
    assert replayed and jobs(identifier) == [result['job_id']]


def test_records_are_scoped_to_the_authenticated_identity():
    targets = ['host']
    alice = idempotency_store.prepare('user:alice', 'shared-key-1', 'host-action:refresh', targets)
    bob = idempotency_store.prepare('user:bob', 'shared-key-1', 'host-action:refresh', targets)
    assert alice['id'] != bob['id'] and alice['fingerprint'] != bob['fingerprint']
    with Session() as s:
        idempotency_store.stage(s, alice, {'job_id': 'alice-job'})
        s.commit()
    with Session() as s:
        assert idempotency_store.replayed(s, alice) == {'job_id': 'alice-job'}
        assert idempotency_store.replayed(s, bob) is None
    with pytest.raises(HTTPException) as error:
        with Session() as s:
            idempotency_store.replayed(s, idempotency_store.prepare('user:alice', 'shared-key-1', 'host-action:deploy', targets))
    assert error.value.status_code == 422


def test_own_expired_record_is_replaced_beyond_the_prune_batch(monkeypatch):
    monkeypatch.setattr(idempotency_store, 'PRUNE_BATCH', 0)
    request = idempotency_store.prepare('user:batch', 'batch-key-1', 'host-action:refresh', ['host'])
    with Session() as s:
        idempotency_store.stage(s, request, {'job_id': 'old'}, now=time.time() - idempotency_store.TTL - 5)
        s.commit()
    with Session() as s:
        assert idempotency_store.replayed(s, request) is None
        idempotency_store.stage(s, request, {'job_id': 'new'})
        s.commit()
    with Session() as s:
        assert idempotency_store.replayed(s, request) == {'job_id': 'new'}


def test_two_threads_racing_one_key_queue_exactly_one_job(admin):
    """Both pass the pre-check before either commits; the duplicate key decides the winner."""
    identifier = create(admin, 'Idempotent threads')
    request = idempotency_store.prepare('user:threads', key(), 'host-action:refresh', [identifier])
    barrier = threading.Barrier(2, timeout=30)
    outcomes, errors = [], []

    def queue(before_commit):
        barrier.wait()
        with Session() as s:
            return {'job_id': worker.enqueue(s, identifier, 'refresh', before_commit=before_commit)}

    def submit():
        try:
            outcomes.append(idempotency_store.run(request, queue))
        except Exception as error:  # surfaced below with the thread's exception
            errors.append(error)

    threads = [threading.Thread(target=submit) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert not errors, errors
    assert sorted(replayed for _, replayed in outcomes) == [False, True]
    assert outcomes[0][0] == outcomes[1][0] and jobs(identifier) == [outcomes[0][0]['job_id']]


def test_replay_rechecks_server_status_pin_and_queue_without_losing_receipt(admin):
    identifier = create(admin, 'Recheck replay')
    value = key()
    first = refresh(admin, identifier, value)
    assert first.status_code == 200
    with Session() as s:
        host = s.get(Host, identifier)
        pin = host.fingerprint
        host.enabled = False
        s.commit()
    assert refresh(admin, identifier, value).status_code == 409
    with Session() as s:
        host = s.get(Host, identifier)
        host.enabled = True
        host.fingerprint = ''
        s.commit()
    assert refresh(admin, identifier, value).status_code == 400
    with Session() as s:
        s.get(Host, identifier).fingerprint = pin
        extra = [Job(id=str(uuid.uuid4()), host_id=identifier, action='repair', state='queued', payload={}) for _ in range(49)]
        s.add_all(extra)
        s.commit()
    assert refresh(admin, identifier, value).status_code == 429
    with Session() as s:
        s.scalar(select(Job).where(Job.host_id == identifier, Job.action == 'repair')).state = 'complete'
        s.commit()
    retry = refresh(admin, identifier, value)
    assert retry.status_code == 200 and retry.json() == first.json()
    assert retry.headers[idempotency_store.REPLAYED_HEADER] == 'true'
    assert len(jobs(identifier)) == audits(identifier) == 1
