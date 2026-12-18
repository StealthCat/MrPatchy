"""Job lock, controller connectivity and retained recovery evidence."""
import socket
from types import SimpleNamespace

import paramiko
import pytest

from app import ai_admission, host_lifecycle, ssh, worker
from app.db import Host, Job, Session, Setting


@pytest.mark.parametrize('stage', ['lookup', 'begin', 'end'])
def test_worker_can_resubmit_after_error(admin, monkeypatch, stage):
    with Session() as s:
        s.add(Host(id='test', name='test', address='192.0.2.1', fingerprint='test'))
        s.commit()
        s.add(Job(id='one', host_id='test', action='security-plan', state='queued', payload={}))
        s.commit()

    def fail(*args):
        raise RuntimeError(stage)

    pool = SimpleNamespace(submit=lambda fn, *args: fn(*args))
    job = SimpleNamespace(id='one', host_id='test')
    monkeypatch.setattr(worker, 'execute_locked', lambda identifier: None)
    with monkeypatch.context() as m:
        if stage == 'lookup':
            m.setattr(worker, 'Session', fail)
        else:
            if stage == 'end':
                m.setattr(ai_admission, 'begin_scope', lambda: None)
            m.setattr(ai_admission, stage + '_scope', fail)
        lock = worker.host_lock('test')
        assert lock.acquire(False)
        with pytest.raises(RuntimeError, match=stage):
            worker.execute('one', lock)
    assert worker.submit_job(pool, job, {}, set())


def create(admin):
    return admin.post('/api/hosts', json={'name':'web','address':'192.0.2.1',
                      'fingerprint':'SHA256:'+'A'*43}).json()['id']


def pending(identifier, output):
    with Session() as s:
        s.add(Job(id='pending', host_id=identifier, action='patch', payload={},
                  state='recovery_required', output=output))
        s.commit()


def reconcile(admin):
    return admin.post('/api/operations/jobs/pending/reconcile', json={'verified_target_state':True})


@pytest.mark.parametrize('error,expected', [(socket.timeout,502), (host_lifecycle.Busy,409),
                                            (host_lifecycle.Inactive,409)])
def test_management_connection_errors(admin, monkeypatch, error, expected):
    def refuse(*args, **kwargs):
        raise error('private error text')

    if expected == 502:
        monkeypatch.setattr(paramiko.SSHClient, 'connect', refuse)
    else:
        monkeypatch.setattr(ssh, 'call', refuse)
    identifier = create(admin)
    with Session() as s:
        before = s.get(Host, identifier).baseline
    responses = [admin.put('/api/operations/'+identifier+'/'+name, json=body) for name, body in [
        ('recovery', {'reboot':False,'rollback':False}), ('observability',{'ebpf':True}),
        ('spool',{'batch_limit_bytes':65536})]]
    pending(identifier, 'reason')
    responses.append(reconcile(admin))
    for response in responses:
        assert response.status_code == expected, response.text
        if expected == 502:
            assert 'could not be contacted' in response.text and 'private error' not in response.text
    with Session() as s:
        assert s.get(Host, identifier).baseline == before
        assert all(s.get(Setting, key+identifier) is None for key in ('spool:', 'recovery:', 'rollback-check:'))
        assert s.get(Job, 'pending').state == 'recovery_required'


def test_missing_reboot_capability(admin, monkeypatch):
    identifier = create(admin)
    monkeypatch.setattr(ssh, 'call', lambda *a, **kw: {})
    result = admin.put('/api/operations/'+identifier+'/recovery', json={'reboot':True,'rollback':False})
    assert result.status_code == 409 and 'systemd' in result.text


@pytest.mark.parametrize('output', ['', 'failed\nPatch receipt: packages changed', 'failed\n'+'列'*15997])
def test_reconciliation_keeps_reason_and_note(admin, monkeypatch, output):
    pending(create(admin), output)
    monkeypatch.setattr(ssh, 'call', lambda *a, **kw: {'busy':False})
    assert reconcile(admin).status_code == 200
    with Session() as s:
        job = s.get(Job, 'pending')
        assert job.state == 'interrupted'
        note = 'Operator reviewed target after worker interruption; operation was not automatically replayed'
        assert len(job.output.encode()) <= 48000
        if len(output) < 100:
            assert job.output == (output+'\n' if output else '') + note
        else:
            assert job.output.startswith(output[:15900]) and job.output.endswith('\n'+note)
