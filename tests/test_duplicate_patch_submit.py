"""A selection already in an open patch operation is refused instead of queued twice (#3357)."""
import time

from app.db import Host, Job, Package, Session


def ready_host(admin, name, packages=('curl', 'vim')):
    host_id = admin.post('/api/hosts', json={'name': name, 'address': '192.0.2.1', 'fingerprint': 'SHA256:' + 'A' * 43}).json()['id']
    with Session() as s:
        host = s.get(Host, host_id)
        host.last_repo = time.time(); host.state = 'online'; host.last_seen = time.time(); host.inventory = {'package_manager': 'apt'}
        for package in packages:
            s.add(Package(id=host_id + ':' + package, host_id=host_id, name=package, installed='1.0', candidate='1.1', available_since=time.time()))
        s.commit()
    return host_id


def patch_jobs(host_id):
    with Session() as s:
        return [(job.state, job.payload['packages']) for job in s.query(Job).filter(Job.host_id == host_id, Job.action == 'patch').order_by(Job.created)]


def test_patch_refuses_a_selection_that_is_already_queued(admin):
    host_id = ready_host(admin, 'h1')
    body = {'packages': ['curl'], 'expected_versions': {'curl': '1.1'}}
    first = admin.post(f'/api/hosts/{host_id}/patch', json=body)
    assert first.status_code == 200
    second = admin.post(f'/api/hosts/{host_id}/patch', json=body)
    assert second.status_code == 409 and 'curl' in second.json()['detail']
    assert patch_jobs(host_id) == [('queued', ['curl=1.1'])]
    # A different package on the same server is unaffected.
    assert admin.post(f'/api/hosts/{host_id}/patch', json={'packages': ['vim']}).status_code == 200
    # Overlap with an open operation refuses the whole submission.
    assert admin.post(f'/api/hosts/{host_id}/patch', json={'packages': ['vim', 'curl']}).status_code == 409
    assert len(patch_jobs(host_id)) == 2


def test_patch_is_accepted_again_after_the_earlier_operation_ended(admin):
    host_id = ready_host(admin, 'h1')
    body = {'packages': ['curl']}
    job_id = admin.post(f'/api/hosts/{host_id}/patch', json=body).json()['job_id']
    with Session() as s:
        s.get(Job, job_id).state = 'running'; s.commit()
    assert admin.post(f'/api/hosts/{host_id}/patch', json=body).status_code == 409
    with Session() as s:
        s.get(Job, job_id).state = 'cancelled'; s.commit()
    accepted = admin.post(f'/api/hosts/{host_id}/patch', json=body)
    assert accepted.status_code == 200
    with Session() as s:
        job = s.get(Job, accepted.json()['job_id'])
        assert job.payload['packages'] == ['curl=1.1'] and job.payload['_host_revision'] == s.get(Host, host_id).lifecycle_revision
        assert job.payload['_actor'] and job.payload['_recovery_policy'] == {'reboot': False, 'rollback': False}


def test_rollout_refuses_a_queued_selection_and_queues_nothing(admin):
    first, second = ready_host(admin, 'canary'), ready_host(admin, 'follower')
    assert admin.post(f'/api/hosts/{second}/patch', json={'packages': ['curl']}).status_code == 200
    refused = admin.post('/api/operations/rollouts', json={'hosts': [first, second], 'packages': ['curl']})
    assert refused.status_code == 409 and 'curl' in refused.json()['detail'] and 'follower' in refused.json()['detail']
    assert patch_jobs(first) == [] and len(patch_jobs(second)) == 1
    accepted = admin.post('/api/operations/rollouts', json={'hosts': [first, second], 'packages': ['vim']})
    assert accepted.status_code == 200 and len(accepted.json()['jobs']) == 2


def test_running_patch_names_the_conflict_without_bypassing_the_host_hold(admin):
    first, second = ready_host(admin, 'first'), ready_host(admin, 'second')
    body = {'packages': ['curl']}
    job_id = admin.post(f'/api/hosts/{second}/patch', json=body).json()['job_id']
    with Session() as s:
        s.get(Job, job_id).state = 'running'
        s.commit()
    single = admin.post(f'/api/hosts/{second}/patch', json=body)
    assert single.status_code == 409 and 'curl' in single.json()['detail']
    rollout = admin.post('/api/operations/rollouts', json={**body, 'hosts': [first, second]})
    assert rollout.status_code == 409 and 'curl' in rollout.json()['detail'] and 'second' in rollout.json()['detail']
    other = admin.post(f'/api/hosts/{second}/patch', json={'packages': ['vim']})
    assert other.status_code == 409 and 'running or unreconciled' in other.json()['detail']
    assert patch_jobs(first) == [] and patch_jobs(second) == [('running', ['curl=1.1'])]
    with Session() as s:
        s.get(Job, job_id).state = 'complete'
        s.commit()
    assert admin.post(f'/api/hosts/{second}/patch', json=body).status_code == 200
